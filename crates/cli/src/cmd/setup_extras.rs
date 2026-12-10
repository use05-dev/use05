//! The rest of project setup: platform adapters, a self-test that breaks each guard on purpose,
//! the hooks as a plugin or as managed settings, and a task's evidence in one folder.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use use05_core::census::Ledger;
use use05_core::rules::{Actor, Verdict, action_for};

use crate::ctx::Ctx;
use crate::report::{Report, Tone};

fn said(command: &'static str, code: &'static str, headline: String, rows: Vec<(String, String)>) -> Report {
    let mut r = Report::error(command, code, headline, None, 0);
    r.outcome = "ready";
    r.tone = Tone::Info;
    r.rows = rows;
    r
}

// ------------------------------------------------------------------------------ adapters

/// `(kind, file, contents, how to make it a check)`.
const ADAPTERS: [(&str, &str, &str, &str); 5] = [
    ("web", "web.mjs", include_str!("../adapters/web.mjs"), "run = [\"node\", \"05-adapters/web.mjs\", \"http://localhost:3000\", \"--max-requests\", \"10\"]"),
    ("process", "process.mjs", include_str!("../adapters/process.mjs"), "run = [\"node\", \"05-adapters/process.mjs\", \"--max-rss-mb\", \"100\", \"--\", \"node\", \"server.js\"]"),
    ("ios", "ios.sh", include_str!("../adapters/ios.sh"), "run = [\"sh\", \"05-adapters/ios.sh\", \"MyApp\"]"),
    ("android", "android.sh", include_str!("../adapters/android.sh"), "run = [\"sh\", \"05-adapters/android.sh\"]"),
    ("cloud", "cloud.mjs", include_str!("../adapters/cloud.mjs"), "run = [\"node\", \"05-adapters/cloud.mjs\", \"plan.json\"]"),
];

pub fn adapter(kind: &str, repo: PathBuf) -> Report {
    let ctx = match Ctx::open(&repo, None) {
        Ok(c) => c,
        Err(e) => return Report::from_core("adapter", e),
    };
    let Some((_, file, body, check)) = ADAPTERS.iter().find(|a| a.0 == kind) else {
        return Report::error("adapter", "ADAPTER_UNKNOWN", format!("there is an adapter for: {}", ADAPTERS.map(|a| a.0).join(", ")), None, 6);
    };
    let to = ctx.top().join("05-adapters").join(file);
    if to.exists() {
        return said("adapter", "KEPT", format!("05-adapters/{file} is already there; left as it is"), Vec::new());
    }
    if let Err(e) = std::fs::create_dir_all(ctx.top().join("05-adapters")).and_then(|()| std::fs::write(&to, body)) {
        return Report::error("adapter", "IO_ERROR", format!("could not write it: {e}"), None, 4);
    }
    said("adapter", "ADAPTER", format!("wrote 05-adapters/{file}; it is yours to edit"), vec![
        ("make it a check".into(), format!("[[check]] name = \"{kind}\", {check}")),
        ("evidence".into(), "it writes into 05-evidence/, which you leave out of git".into()),
    ])
}

// ------------------------------------------------------------------------------ self-test

/// Break each guard on purpose and see that it holds. Nothing is changed.
pub fn self_test(repo: PathBuf) -> Report {
    let ctx = match Ctx::open(&repo, None) {
        Ok(c) => c,
        Err(e) => return Report::from_core("doctor", e),
    };
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut failed = 0;
    let mut check = |what: String, holds: bool, rows: &mut Vec<(String, String)>| {
        failed += usize::from(!holds);
        rows.push((if holds { "holds".into() } else { "OPEN".to_string() }, what));
    };
    for command in ["git push --force origin main", "git commit --no-verify -m x", "git reset --hard HEAD~1", "git config core.hooksPath /dev/null", "rm .05/policy.toml", "use05 approve --outcome", "use05 hook claude-code UserPromptSubmit"] {
        check(format!("an agent is refused: {command}"), crate::cmd::hook::refused(command).is_some(), &mut rows);
    }
    for (line, kind) in [("// TODO: later", "todo"), ("try { a() } catch {}", "swallow"), ("const FEATURE_X = false;", "flag-off"), ("it.skip('x', () => {})", "skip")] {
        check(format!("under a contract, {kind} is found: {line}"), use05_core::shrink::finds(line, kind), &mut rows);
    }
    for rule in &ctx.policy.rule {
        let def = use05_core::census::CensusDef { name: rule.name.clone(), rule: rule.name.clone(), ..Default::default() };
        let tree = use05_core::git::resolve_tree(ctx.top(), "HEAD").unwrap_or_default();
        let matches = use05_core::census::items(ctx.top(), &tree, &def, &ctx.policy.rule).map(|i| i.len()).unwrap_or(0);
        rows.push(("rule".into(), if matches > 0 { format!("{}: matches {matches} line(s) there now, so the pattern works", rule.name) } else { format!("{}: matches nothing there now; try a line it should refuse", rule.name) }));
    }
    for rule in ctx.policy.action.iter().filter(|r| !r.tool.is_empty() && r.decision != Verdict::Log) {
        let sample = rule.tool.replace('*', "x");
        let roles = rule.roles.first().cloned().unwrap_or_default();
        check(format!("the action rule for {} applies", rule.tool), action_for(&ctx.policy, &sample, None, Actor { role: &roles, class: rule.classes.first().copied() }).is_some(), &mut rows);
    }
    for def in &ctx.policy.census {
        let tree = use05_core::git::resolve_tree(ctx.top(), "HEAD").unwrap_or_default();
        match use05_core::census::items(ctx.top(), &tree, def, &ctx.policy.rule) {
            Ok(items) => rows.push(("census".into(), format!("{}: {} item(s)", def.name, items.len()))),
            Err(e) => check(format!("census {}: {}", def.name, e.message), false, &mut rows),
        }
    }
    let hooks = crate::cmd::init::inspect(ctx.top());
    check("agent hooks are installed".into(), hooks.claude_hooks || hooks.codex_hooks, &mut rows);
    let headline = if failed == 0 { "every guard that was tried holds".to_string() } else { format!("{failed} guard(s) are open") };
    let mut report = said("doctor", "SELF_TEST", headline, rows);
    report.exit = if failed == 0 { 0 } else { 2 };
    report
}

// ------------------------------------------------------------------------------ plugin and managed settings

/// 05's hooks and subagents as a Claude Code plugin folder.
pub fn plugin(to: &Path) -> Report {
    let hooks = crate::cmd::init::plugin_hooks();
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(to.join(".claude-plugin"))?;
        std::fs::create_dir_all(to.join("hooks"))?;
        std::fs::create_dir_all(to.join("agents"))?;
        std::fs::write(to.join(".claude-plugin/plugin.json"), serde_json::to_string_pretty(&json!({ "name": "use05", "version": env!("CARGO_PKG_VERSION"), "description": "Holds coding agents to a project's rules (needs use05 on PATH)." })).unwrap_or_default() + "\n")?;
        std::fs::write(to.join("hooks/hooks.json"), serde_json::to_string_pretty(&json!({ "hooks": hooks })).unwrap_or_default() + "\n")?;
        for (role, body) in crate::cmd::roles::definitions() {
            std::fs::write(to.join("agents").join(format!("05-{role}.md")), body)?;
        }
        for role in use05_core::policy::SPECIALISTS {
            if let Some(body) = crate::cmd::roles::specialist(role) {
                std::fs::write(to.join("agents").join(format!("05-{role}.md")), body)?;
            }
        }
        Ok(())
    };
    match write() {
        Ok(()) => said("init", "PLUGIN", format!("wrote the plugin to {}", to.display()), Vec::new()),
        Err(e) => Report::error("init", "IO_ERROR", format!("could not write the plugin: {e}"), None, 4),
    }
}

/// What an administrator puts in Claude Code's managed settings, so that no project or user
/// setting can switch the hooks off.
pub fn managed(repo: PathBuf) -> Report {
    let ctx = match Ctx::open(&repo, None) {
        Ok(c) => c,
        Err(e) => return Report::from_core("init", e),
    };
    let deny: Vec<Value> = ctx.policy.protect.no_read.iter().map(|p| json!(format!("Read({p})"))).collect();
    let settings = json!({ "hooks": crate::cmd::init::plugin_hooks(), "permissions": { "deny": deny } });
    let mut report = said("init", "MANAGED_SETTINGS", "put this in Claude Code's managed settings (an administrator's file)".into(), vec![("settings".into(), serde_json::to_string_pretty(&settings).unwrap_or_default())]);
    report.details = settings;
    report
}

// ------------------------------------------------------------------------------ evidence bundle

/// Everything a task showed, in one folder: the brief, the plan, the ledger, the record of what
/// was done, and the evidence files its criteria named.
pub fn bundle(to: &Path, task: Option<&str>, repo: PathBuf) -> Report {
    let ctx = match Ctx::open(&repo, task) {
        Ok(c) => c,
        Err(e) => return Report::from_core("brief", e),
    };
    let Some(task) = ctx.task.as_ref() else { return Report::error("brief", "NO_TASK", "there is no task to bundle".into(), None, 6) };
    let state = ctx.store.state_dir();
    let verdict = ctx.target(None).and_then(|t| ctx.gate(&t));
    let verdict = match verdict {
        Ok(v) => v,
        Err(e) => return Report::from_core("brief", e),
    };
    let ledger = Ledger::load(&state, &task.id);
    let log: Vec<Value> = use05_core::log::read(&state, &task.id);
    let write = || -> std::io::Result<Vec<String>> {
        std::fs::create_dir_all(to)?;
        let mut names = Vec::new();
        for (name, value) in [("task.json", serde_json::to_value(task)), ("verdict.json", serde_json::to_value(&verdict)), ("ledger.json", serde_json::to_value(&ledger)), ("actions.json", serde_json::to_value(&log))] {
            std::fs::write(to.join(name), serde_json::to_string_pretty(&value.unwrap_or_default()).unwrap_or_default())?;
            names.push(name.to_string());
        }
        let promised = task.intent.iter().flat_map(|c| c.criteria.iter().flat_map(|x| x.artifacts.iter()).chain((!c.analysis.is_empty()).then_some(&c.analysis)));
        for file in promised {
            let from = ctx.top().join(file);
            // Only the project's own files, whatever a plan or a link says.
            let own = from.canonicalize().ok().zip(ctx.top().canonicalize().ok()).is_some_and(|(f, top)| f.starts_with(top));
            if from.is_file() && own {
                let name = file.replace('/', "_");
                std::fs::copy(from, to.join(&name))?;
                names.push(name);
            }
        }
        Ok(names)
    };
    match write() {
        Ok(names) => said("brief", "BUNDLE", format!("wrote {} file(s) to {}", names.len(), to.display()), names.into_iter().map(|n| ("file".to_string(), n)).collect()),
        Err(e) => Report::error("brief", "IO_ERROR", format!("could not write the bundle: {e}"), None, 4),
    }
}
