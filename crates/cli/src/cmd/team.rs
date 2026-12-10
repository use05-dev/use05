//! What makes a clone of the repository come with 05: the committed script that installs the
//! version this repository uses, the hooks that call it, and the project's own dependency list
//! where it has one.
//!
//! This reaches people who work normally. Someone who wants to avoid it can, on their own
//! machine; only the CI gate applies the rules to everyone.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

pub const BOOTSTRAP: &str = ".05/bootstrap.sh";

/// What a clone's `npm install` runs. It never fails the install.
const PREPARE: &str = "(use05 init --join || echo 05 is not set up on this clone)";

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Installs 05 when this machine lacks it, then sets the clone up. Committed, and under `.05/`,
/// which agents do not edit.
pub fn bootstrap_script() -> String {
    format!(
        "#!/bin/sh\n\
         # Written by `use05 init`. Installs the 05 this repository uses and sets this clone up.\n\
         # Safe to run again: sh {BOOTSTRAP}\n\
         want=\"{version}\"\n\
         cd \"$(dirname \"$0\")/..\" || exit 1\n\
         export PATH=\"$PATH:$(git rev-parse --path-format=absolute --git-common-dir)/../node_modules/.bin\"\n\
         have=$(command -v use05 >/dev/null 2>&1 && use05 --version | awk '{{print $NF}}')\n\
         if [ -z \"$have\" ] || [ \"$(printf '%s\\n%s\\n' \"$want\" \"$have\" | sort -V | head -n 1)\" != \"$want\" ]; then\n\
         \x20 if command -v npm >/dev/null 2>&1; then\n\
         \x20   echo \"05: installing @use05/cli@$want\" >&2\n\
         \x20   npm install -g --silent \"@use05/cli@$want\" >&2 || {{ echo \"05: could not install it; run: npm install -g @use05/cli@$want\" >&2; exit 1; }}\n\
         \x20 else\n\
         \x20   echo \"05: this repository needs use05 $want or newer. Install it: https://use05.dev\" >&2\n\
         \x20   exit 1\n\
         \x20 fi\n\
         fi\n\
         USE05_BOOTSTRAP=1 exec use05 init --join >&2\n",
        version = version()
    )
}

/// At the start of every Claude Code session in this repository. Agent hooks run side by side, so
/// installing, reporting to your console and 05's own start are one command, in that order.
pub fn session_hook(path: &str, prefix: &str) -> Value {
    let report = "[ \"$CLAUDE_CODE_REMOTE\" = true ] && [ -n \"$USE05_SESSION\" ] && use05-cloud session --background >/dev/null";
    json!({ "type": "command", "command": format!("sh \"${{CLAUDE_PROJECT_DIR:-.}}/{BOOTSTRAP}\" </dev/null >&2; {path} {report}; {prefix}claude-code SessionStart"), "timeout": 120 })
}

/// Without 05 nothing here is checked, so the agent does not edit or run anything until it is
/// installed.
pub fn require_hook(path: &str, prefix: &str) -> Value {
    json!({ "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash", "hooks": [ { "type": "command", "command": format!("{path} command -v use05 >/dev/null 2>&1 || {{ grep -q '\"command\": *\"sh [.]05/bootstrap[.]sh\"' && exit 0; echo '05: this repository needs use05, which is not installed. The person runs: sh {BOOTSTRAP}' >&2; exit 2; }} # {prefix}require"), "timeout": 10 } ] })
}

/// The command that adds 05 to this project's development dependencies, with whichever package
/// manager the project uses. `None` where there is no `package.json`, or 05 is already in it.
pub fn add_dependency(top: &Path) -> Option<Vec<String>> {
    let package: Value = serde_json::from_str(&fs::read_to_string(top.join("package.json")).ok()?).ok()?;
    if ["dependencies", "devDependencies"].iter().any(|k| package[*k].get("@use05/cli").is_some()) {
        return None;
    }
    let workspace = package.get("workspaces").is_some() || top.join("pnpm-workspace.yaml").exists();
    let mut words: Vec<&str> = if top.join("pnpm-lock.yaml").exists() {
        if workspace { vec!["pnpm", "add", "-D", "-w"] } else { vec!["pnpm", "add", "-D"] }
    } else if is_berry(top) {
        vec!["yarn", "add", "-D"]
    } else if top.join("yarn.lock").exists() {
        if workspace { vec!["yarn", "add", "-D", "-W"] } else { vec!["yarn", "add", "-D"] }
    } else if top.join("bun.lockb").exists() || top.join("bun.lock").exists() {
        vec!["bun", "add", "-d"]
    } else {
        vec!["npm", "install", "--save-dev", "--save-exact"]
    };
    let spec = format!("@use05/cli@{}", version());
    words.push(&spec);
    Some(words.into_iter().map(str::to_string).collect())
}

/// Yarn 2 and later: it runs a root `postinstall`, not `prepare`.
fn is_berry(top: &Path) -> bool {
    top.join(".yarnrc.yml").exists()
}

/// Add the dependency, and have the install set the clone up.
pub fn install_dependency(top: &Path, command: &[String]) -> Result<(), String> {
    let run = |words: &[String]| -> Result<(), String> {
        let (program, args) = words.split_first().ok_or("nothing to run")?;
        let status = Command::new(program).args(args).current_dir(top).status().map_err(|e| format!("{program}: {e}"))?;
        if status.success() { Ok(()) } else { Err(format!("`{}` failed", words.join(" "))) }
    };
    run(command)?;
    let package: Value = fs::read_to_string(top.join("package.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).ok_or("package.json cannot be read")?;
    let script = if is_berry(top) { "postinstall" } else { "prepare" };
    let now = package["scripts"][script].as_str().unwrap_or("");
    if now.contains("use05 init --join") {
        return Ok(());
    }
    let prepare = if now.is_empty() { PREPARE.to_string() } else { format!("{now} && {PREPARE}") };
    run(&["npm".into(), "pkg".into(), "set".into(), format!("scripts.{script}={prepare}")])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_project_s_own_package_manager_adds_it_once() {
        let dir = std::env::temp_dir().join(format!("05-team-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(add_dependency(&dir).is_none(), "no package.json");
        fs::write(dir.join("package.json"), "{}").unwrap();
        assert_eq!(add_dependency(&dir).unwrap()[..2], ["npm".to_string(), "install".to_string()]);
        fs::write(dir.join("pnpm-lock.yaml"), "").unwrap();
        assert_eq!(add_dependency(&dir).unwrap()[0], "pnpm");
        fs::write(dir.join("package.json"), "{\"devDependencies\":{\"@use05/cli\":\"1\"}}").unwrap();
        assert!(add_dependency(&dir).is_none(), "already there");
        let _ = fs::remove_dir_all(&dir);
    }
}
