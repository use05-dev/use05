//! Agent hooks. `use05 hook <agent> <event>` reads the agent's JSON from stdin and answers in
//! that agent's format. `generic` is for any other agent (D73): the same input fields and event
//! names, and a plain answer, `{decision, reason, context}`, or nothing when there is nothing to say. These are advisory: an agent's hooks fail open by design, so a crash
//! here never stops work. It warns loudly and records that enforcement was skipped (D34).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Value, json};
use use05_core::gate::Effect;
use use05_core::intent::is_protected;
use use05_core::policy::{IntentMode, Middle, OnError, Severity};
use use05_core::{git, log, task::Task};

use crate::ctx::Ctx;

fn read_stdin() -> Result<Value, String> {
    let mut raw = String::new();
    std::io::stdin().take(1_000_000).read_to_string(&mut raw).map_err(|e| format!("could not read the hook input: {e}"))?;
    serde_json::from_str(&raw).map_err(|_| "the hook input was not JSON".to_string())
}

fn deny(reason: &str) -> Value {
    json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason } })
}

fn ask(reason: &str) -> Value {
    json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": reason } })
}

/// Files a tool call is about to write: `file_path`, a notebook, or paths named in a patch.
fn paths_in(tool_input: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["file_path", "notebook_path", "path"] {
        if let Some(p) = tool_input.get(key).and_then(Value::as_str) {
            out.push(p.to_string());
        }
    }
    for key in ["input", "patch", "command"] {
        if let Some(text) = tool_input.get(key).and_then(Value::as_str) {
            for line in text.lines() {
                for marker in ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "] {
                    if let Some(p) = line.strip_prefix(marker) {
                        out.push(p.trim().to_string());
                    }
                }
            }
        }
    }
    out
}

/// Make a path relative to the repository, or `None` if it is outside it.
fn relative(top: &Path, cwd: &Path, path: &str) -> Option<String> {
    let abs = if Path::new(path).is_absolute() { PathBuf::from(path) } else { cwd.join(path) };
    let mut parts: Vec<String> = Vec::new();
    for c in abs.components() {
        match c {
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(n) => parts.push(n.to_string_lossy().to_string()),
            _ => {}
        }
    }
    // Compare real locations: a path reported through a symlink (macOS keeps /var -> /private/var)
    // must not look like it is outside the repository, or a protected file would go unguarded.
    let names = |p: &Path| -> Vec<String> { p.components().filter_map(|c| match c { std::path::Component::Normal(n) => Some(n.to_string_lossy().to_string()), _ => None }).collect() };
    let lexical = PathBuf::from("/").join(parts.join("/"));
    let candidates = [(top.to_path_buf(), lexical.clone()), (resolve(top), resolve(&lexical))];
    for (top_path, path) in candidates {
        let (top_parts, parts) = (names(&top_path), names(&path));
        if parts.len() >= top_parts.len() && parts[..top_parts.len()] == top_parts[..] {
            return Some(parts[top_parts.len()..].join("/"));
        }
    }
    None
}

/// Resolve symlinks in the deepest part of `path` that exists; the rest (a file about to be
/// created) is kept as written.
fn resolve(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        if let Ok(real) = std::fs::canonicalize(&current) {
            return rest.iter().rev().fold(real, |acc, part| acc.join(part));
        }
        match (current.file_name().map(|n| n.to_os_string()), current.parent().map(Path::to_path_buf)) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                current = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Split a shell command into words, honouring quotes. Pattern-based and conservative: this is a
/// guard against mistakes, not a sandbox, and it says so.
fn words(command: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let (mut current, mut word) = (Vec::new(), String::new());
    let mut quote: Option<char> = None;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => quote = Some(c),
            (None, '\\') => {
                if let Some(n) = chars.next() {
                    word.push(n);
                }
            }
            (None, ' ' | '\t') => {
                if !word.is_empty() {
                    current.push(std::mem::take(&mut word));
                }
            }
            (None, ';' | '\n' | '|' | '&' | '(' | ')' | '`') => {
                if !word.is_empty() {
                    current.push(std::mem::take(&mut word));
                }
                if !current.is_empty() {
                    commands.push(std::mem::take(&mut current));
                }
            }
            (None, c) => word.push(c),
        }
    }
    if !word.is_empty() {
        current.push(word);
    }
    if !current.is_empty() {
        commands.push(current);
    }
    commands
}

/// Every way a shell command runs `use05`, as the words after the program: `use05 …` by name or
/// by a path ending in `/use05`, after variable assignments (`FOO=1 use05`), through `command`,
/// `exec`, `env` or `npx`, and inside `sh -c '…'` or `bash -c "…"`. Word-based and conservative,
/// like the rest of this file: the hook catches mistakes. The real backstop is `use05` itself,
/// which refuses what only a person may do under an agent or without a terminal, and the
/// person's key, which an agent does not have.
fn use05_runs(command: &str) -> Vec<Vec<String>> {
    runs_of(command, "use05")
}

/// Every way a shell command runs `program`, found as [`use05_runs`] finds `use05`.
fn runs_of(command: &str, program_name: &str) -> Vec<Vec<String>> {
    fn walk(command: &str, name: &str, depth: usize, out: &mut Vec<Vec<String>>) {
        for w in words(command) {
            let mut rest: &[String] = &w;
            // After a wrapper, its own flags (`npx --yes`, `env -i`) come before the program.
            let mut wrapped = false;
            loop {
                let Some(first) = rest.first().map(String::as_str) else { break };
                let assignment = first.split_once('=').is_some_and(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
                let wrapper = ["command", "exec", "env", "npx", "sudo", "timeout", "nice", "nohup", "xargs", "time", "setsid", "stdbuf", "script", "caffeinate", "ionice", "flock"].contains(&first);
                // `timeout 60`, `nice -n 5`: a wrapper's own number comes before the program.
                let number = wrapped && first.starts_with(|c: char| c.is_ascii_digit());
                if assignment || wrapper || number || (wrapped && first.starts_with('-')) {
                    wrapped |= wrapper;
                    rest = &rest[1..];
                } else {
                    break;
                }
            }
            // Wrappers take values of their own (`env -u X`, `script -q /dev/null`), which no list
            // of flags keeps up with: past a wrapper, the program is looked for wherever it is.
            let is_it = |w: &String| w == name || w.ends_with(&format!("/{name}"));
            if wrapped && !rest.first().is_some_and(is_it) {
                if let Some(at) = rest.iter().position(is_it) {
                    rest = &rest[at..];
                }
            }
            let Some(program) = rest.first().map(String::as_str) else { continue };
            let shell = ["sh", "bash", "zsh", "dash"].contains(&program.rsplit('/').next().unwrap_or(program));
            if shell && depth < 3 {
                if let Some(at) = rest.iter().position(|a| a == "-c" || (a.starts_with('-') && !a.starts_with("--") && a.contains('c'))) {
                    if let Some(script) = rest.get(at + 1) {
                        walk(script, name, depth + 1, out);
                    }
                }
                continue;
            }
            if program == "eval" && depth < 3 {
                walk(&rest[1..].join(" "), name, depth + 1, out);
                continue;
            }
            if program == name || program.ends_with(&format!("/{name}")) {
                out.push(rest[1..].to_vec());
            }
        }
    }
    let mut out = Vec::new();
    walk(command, program_name, 0, &mut out);
    out
}

/// Every `git push` a shell command runs, as the words after `push`. git's own options come before
/// its subcommand: `git -C dir push`, `git -c k=v push`.
fn git_pushes(command: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for args in runs_of(command, "git") {
        let mut i = 0;
        while i < args.len() && args[i].starts_with('-') {
            i += if ["-C", "-c"].contains(&args[i].as_str()) { 2 } else { 1 };
        }
        if args.get(i).map(String::as_str) == Some("push") {
            out.push(args[i + 1..].to_vec());
        }
    }
    out
}

/// The remote a `git push` names, from the words after `push`: its first word that is neither an
/// option nor an option's value, or `--repo`. `None`: it names none, so git pushes to the
/// branch's own remote.
fn push_remote(rest: &[String]) -> Option<String> {
    let mut skip = false;
    for a in rest {
        if std::mem::take(&mut skip) {
            continue;
        }
        match a.as_str() {
            "--repo" | "-o" | "--push-option" | "--receive-pack" | "--exec" => skip = true,
            a if a.starts_with("--repo=") => return Some(a["--repo=".len()..].to_string()),
            a if a.starts_with('-') => {}
            a => return Some(a.to_string()),
        }
    }
    None
}

/// The remote `git push` with none named goes to, as git chooses it: the branch's push remote,
/// the repository's, the branch's own, else origin.
fn default_push_remote(top: &Path) -> String {
    let branch = git::current_branch(top);
    let get = |key: String| git::text(top, &["config", &key]).ok().filter(|v| !v.is_empty());
    branch.as_ref().and_then(|b| get(format!("branch.{b}.pushRemote"))).or_else(|| get("remote.pushDefault".into())).or_else(|| branch.as_ref().and_then(|b| get(format!("branch.{b}.remote")))).unwrap_or_else(|| "origin".to_string())
}

/// `git push` by an agent to a remote `[push] agent` leaves out (D93): for a person. A remote is
/// matched by its name, or by its URL when the command gives one. `allowed` says whether an
/// agent may push to a remote (by name and URL); its `Err` lists those it may.
fn push_to_unlisted(command: &str, default: impl Fn() -> String, url_of: impl Fn(&str) -> String, allowed: impl Fn(&str, &str) -> Result<(), Vec<String>>) -> Option<String> {
    for rest in git_pushes(command) {
        let remote = push_remote(&rest).unwrap_or_else(&default);
        if let Err(listed) = allowed(&remote, &url_of(&remote)) {
            let f = crate::cmd::gate::remote_held(&remote, &listed);
            return Some(format!("{} ({}): {}. Locally this is advisory: the pre-push hook holds it too, and `git push --no-verify` skips that.", f.message, f.code, f.next.unwrap_or_default()));
        }
    }
    None
}

/// `git push` that deletes an environment's branch or one the policy keeps (`git push origin
/// :prod`, `git push origin --delete prod`, `-d`): that is for a person. The pre-push hook holds
/// it too, unless a person pushes at a terminal. `kept` says whether a branch is kept, by every
/// policy that may name it (see `gate::kept_anywhere`).
fn deletes_kept_branch(kept: impl Fn(&str) -> bool, command: &str) -> Option<String> {
    for rest in git_pushes(command) {
        let rest = &rest[..];
        let deleting = rest.iter().any(|a| a == "--delete" || a == "-d");
        let positional: Vec<&str> = rest.iter().map(String::as_str).filter(|a| !a.starts_with('-')).collect();
        let named: Vec<&str> = positional.iter().skip(1).filter_map(|r| if deleting { Some(*r) } else { r.strip_prefix(':') }).collect();
        if let Some(branch) = named.iter().map(|r| r.trim_start_matches("refs/heads/")).find(|b| kept(b)) {
            return Some(format!("deleting {branch} is for a person: it is an environment's branch or one the policy keeps. Ask the user."));
        }
    }
    None
}

/// The command without its heredoc bodies (data the program reads, not commands the shell runs; a
/// body fed to a shell is a script, so it stays), without comments, and without the escaped quotes
/// inside double quotes. What is left, [`words`] and [`redirect_targets`] cannot misread: a stray
/// quote would otherwise hide the redirect after it.
fn without_heredocs(command: &str) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    // Bodies still to skip, in the order their heredocs were opened.
    let mut pending: Vec<String> = Vec::new();
    for line in command.split_inclusive('\n') {
        if let Some(end) = pending.first() {
            if line.trim() == end {
                pending.remove(0);
            }
            continue;
        }
        let from = out.len();
        let chars: Vec<char> = line.chars().collect();
        let mut opened = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let start = i;
            match (quote, chars[i]) {
                (Some('"'), '\\') if matches!(chars.get(i + 1), Some('"' | '\\')) => {
                    i += 2;
                    continue;
                }
                (Some(q), c) if c == q => quote = None,
                (Some(_), _) => {}
                (None, c @ ('\'' | '"')) => quote = Some(c),
                (None, '\\') => i += 1,
                (None, '#') if i == 0 || matches!(chars[i - 1], ' ' | '\t' | ';' | '|' | '&' | '(') => {
                    if line.ends_with('\n') {
                        out.push('\n');
                    }
                    break;
                }
                // `<<<` is a here-string: it has no body.
                (None, '<') if chars.get(i + 1) == Some(&'<') && chars.get(i + 2) == Some(&'<') => i += 2,
                // Inside `$((…))`, `<<` shifts a number.
                (None, '<') if chars.get(i + 1) == Some(&'<') && out[from..].matches("((").count() > out[from..].matches("))").count() => i += 1,
                (None, '<') if chars.get(i + 1) == Some(&'<') => {
                    let word: String = chars[i + 2..]
                        .iter()
                        .skip_while(|c| matches!(c, '-' | ' ' | '\t' | '\'' | '"' | '\\'))
                        .take_while(|c| c.is_alphanumeric() || **c == '_')
                        .collect();
                    // `$((1<<2))` is a shift, not a heredoc.
                    if word.starts_with(|c: char| c.is_alphabetic() || c == '_') {
                        opened.push(word);
                    }
                    i += 1;
                }
                _ => {}
            }
            i += 1;
            out.extend(&chars[start..i.min(chars.len())]);
        }
        let feeds_a_shell = words(&out[from..]).iter().any(|w| w.iter().any(|p| ["sh", "bash", "zsh"].contains(&p.rsplit('/').next().unwrap_or(p))));
        if !feeds_a_shell {
            pending = opened;
        }
    }
    out
}

/// The files a command writes by redirection: the targets of unquoted `>`, `>>`, `>|`, `2>` and
/// `&>`. Copying one descriptor to another (`2>&1`) names no file.
fn redirect_targets(command: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut quote: Option<char> = None;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '\\') => {
                chars.next();
            }
            (None, '>') => {
                while chars.next_if(|c| matches!(c, '>' | '|')).is_some() {}
                let copies = chars.next_if_eq(&'&').is_some();
                while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
                let mut word = String::new();
                let mut inner: Option<char> = None;
                while let Some(&n) = chars.peek() {
                    if inner.is_none() && matches!(n, ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | ')' | '<' | '>' | '`') {
                        break;
                    }
                    chars.next();
                    match (inner, n) {
                        (Some(q), n) if n == q => inner = None,
                        (None, '\'' | '"') => inner = Some(n),
                        _ => word.push(n),
                    }
                }
                let descriptor = copies && word.chars().all(|c| c.is_ascii_digit() || c == '-');
                if !word.is_empty() && !descriptor {
                    targets.push(word);
                }
            }
            _ => {}
        }
    }
    targets
}

/// The arguments one command changes, given its words from the program on. Redirections are not
/// arguments: [`redirect_targets`] reads those.
fn written(words: &[String]) -> Vec<&str> {
    let Some(program) = words.first() else { return Vec::new() };
    let mut args = Vec::new();
    let mut rest = words[1..].iter();
    while let Some(word) = rest.next() {
        let operator = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        if operator.starts_with('>') {
            // `> file` names its target in the next word; `>file` carries it.
            if operator.trim_start_matches(['>', '|']).is_empty() {
                rest.next();
            }
            continue;
        }
        args.push(word.as_str());
    }
    let into = args.iter().enumerate().find_map(|(i, a)| a.strip_prefix("--target-directory=").or_else(|| (*a == "-t").then(|| args.get(i + 1).copied()).flatten()));
    let in_place = args.iter().any(|a| a.starts_with("--in-place") || (a.starts_with('-') && !a.starts_with("--") && a.contains('i')));
    args.retain(|a| !a.starts_with('-'));
    match program.as_str() {
        "rm" | "mv" | "unlink" | "truncate" | "chmod" | "ln" | "touch" | "tee" => args,
        "cp" => into.map_or_else(|| args.pop().into_iter().collect(), |dir| vec![dir]),
        "sed" if in_place => args,
        _ => Vec::new(),
    }
}

/// One of 05's own files, or a git hook.
fn is_05_file(path: &str) -> bool {
    path.split('/').any(|part| part == ".05") || path.contains(".git/hooks") || path.contains(".git/05") || path.contains(".claude/agents/05-")
}

/// The built-in refusals, for `policy check` and the self-test.
pub fn refused(command: &str) -> Option<(&'static str, String)> {
    risky(command)
}

/// Commands an agent should not run unobserved: the rule that refuses it (recorded), and the
/// reason with a safer alternative (said to the agent).
/// Does this text hold a reply that would approve or reject: the words, in any spelling `reply`
/// reads, followed by a code?
fn says_reply(text: &str) -> bool {
    let words: Vec<String> = text.split(|c: char| c.is_whitespace() || "'\"`\\".contains(c)).filter(|w| !w.is_empty()).map(str::to_ascii_lowercase).collect();
    words.windows(3).any(|w| w[0] == "05" && (((w[1] == "approve" || w[1] == "reject") && w[2].len() == 6 && w[2].bytes().all(|b| b.is_ascii_hexdigit())) || (w[1] == "answer" && w[2].bytes().all(|b| b.is_ascii_digit()))))
}

/// Any string anywhere in a tool's input holding such a reply.
fn carries_reply(input: &Value) -> bool {
    match input {
        Value::String(s) => says_reply(s),
        Value::Array(list) => list.iter().any(carries_reply),
        Value::Object(map) => map.values().any(carries_reply),
        _ => false,
    }
}

fn risky(command: &str) -> Option<(&'static str, String)> {
    // A person's reply reaches 05 through the agent app's own hooks: an agent that runs a hook, or
    // starts an agent with the reply as its prompt, would be answering for the person.
    if says_reply(command) && ["claude", "codex"].iter().any(|agent| !runs_of(command, agent).is_empty()) {
        return Some(("person only", "a reply that approves is typed by the person, never sent by an agent".into()));
    }
    let command = &without_heredocs(command);
    for args in use05_runs(command) {
        let sub = args.first().map(String::as_str).unwrap_or("");
        if sub == "ask" && args.iter().any(|a| a == "--answer" || a.starts_with("--answer=")) {
            return Some(("person only", "the answer to a question is the user's to give".into()));
        }
        if sub == "skills" && args.get(1).is_some_and(|a| a == "add") {
            return Some(("person only", "adding a skill is the user's to do".into()));
        }
        if sub == "hook" {
            return Some(("person only", "05's hooks are run by your agent app, never by you".into()));
        }
        if ["approve", "bypass", "uninstall"].contains(&sub) || (sub == "key" && args.iter().any(|a| a == "--approver")) {
            return Some(("person only", format!("`use05 {sub}` is for a person: it needs the approver passphrase. Ask the user to run it.")));
        }
    }
    let own_files = || Some(("05 files", "05's rules and git hooks are protected; changing them needs a person's approval".to_string()));
    if redirect_targets(command).iter().any(|t| is_05_file(t)) {
        return own_files();
    }
    for words in words(command) {
        let w: Vec<&str> = words.iter().map(String::as_str).collect();
        let program = w.first().copied().unwrap_or("");
        let has = |s: &str| w.iter().any(|x| *x == s);
        let sub = w.get(1).copied().unwrap_or("");
        if program == "git" {
            let has_force = w.iter().any(|x| x.starts_with("--force") || *x == "-f" || x.starts_with('+'));
            if sub == "push" && has_force {
                return Some(("force push", "a force push can destroy others' work; use a normal push, or ask the user".into()));
            }
            if sub == "reset" && has("--hard") {
                return Some(("reset hard", "`git reset --hard` discards uncommitted work; use `git stash` instead".into()));
            }
            if sub == "clean" && w.iter().any(|x| x.starts_with("-") && x.contains('f')) {
                return Some(("git clean", "`git clean -f` deletes untracked files for good; list them first with `git clean -n`".into()));
            }
            if has("--no-verify") {
                return Some(("skip hooks", "skipping git hooks defeats the checks; fix what the hook reports, or ask the user".into()));
            }
            if sub == "config" && w.iter().any(|x| x.contains("hooksPath")) {
                return Some(("hooks path", "changing core.hooksPath would switch off the repository's hooks".into()));
            }
        }
        if written(&words).iter().any(|p| is_05_file(p)) {
            return own_files();
        }
    }
    None
}

/// `use05 promote <env>` that would move an environment the policy keeps for people
/// (`agent = false`, by default the last rung). Checking it (`--check`) is anyone's.
fn promote_for_people(policy: &use05_core::policy::Policy, command: &str) -> Option<String> {
    for args in use05_runs(command) {
        if args.first().map(String::as_str) != Some("promote") {
            continue;
        }
        let rest = &args[1..];
        // Checking and confirming move nothing a person keeps: anyone's. (Under an agent, a
        // confirmation that fails reverts nothing where people promote.)
        if rest.iter().any(|a| ["--check", "--confirm", "--help", "-h"].contains(&a.as_str())) {
            continue;
        }
        let rolling_back = rest.iter().any(|a| a == "--rollback");
        let back = rest.iter().any(|a| a == "--back");
        // The environment: the first word that is neither a flag nor a flag's value.
        let mut name = None;
        let mut skip = false;
        for a in rest {
            if std::mem::take(&mut skip) {
                continue;
            }
            match a.as_str() {
                "--repo" => skip = true,
                a if a.starts_with('-') => {}
                a => {
                    name = Some(a);
                    break;
                }
            }
        }
        // A destination kept for people (`agent` unset or false): only a person promotes to it.
        if let Some(d) = name.and_then(|n| policy.destination_named(n)).filter(|d| !policy.agent_may_promote(*d)) {
            return Some(format!("promoting to the destination {} is for a person here (the policy keeps it for people). Check it with `use05 promote {} --check`, then ask the user to run `use05 promote {}`.", d.name, d.name, d.name));
        }
        let Some(env) = name.and_then(|n| policy.environment_named(n)) else { continue };
        if !policy.agent_may_promote(env) && back {
            return Some(format!("merging back into {} is for a person here (the policy keeps it for people). Check it with `use05 promote {} --back --check`, then ask the user to run `use05 promote {} --back`.", env.name, env.name, env.name));
        }
        if !policy.agent_may_promote(env) && rolling_back {
            return Some(format!("rolling back {} is for a person here (the policy keeps it for people). Ask the user to run `use05 promote {} --rollback`.", env.name, env.name));
        }
        if !policy.agent_may_promote(env) {
            return Some(format!("promoting into {} is for a person here (the policy keeps it for people). Check it with `use05 promote {} --check`, then ask the user to run `use05 promote {}`.", env.name, env.name, env.name));
        }
    }
    None
}

struct Decision {
    output: Option<Value>,
    /// What to record in the action log; `Null` records nothing (reads are not logged).
    log: Value,
}

const READ_TOOLS: [&str; 4] = ["Read", "Grep", "Glob", "NotebookRead"];

/// A path a no-read rule covers, including the folder a `dir/**` rule names.
fn unreadable(policy: &use05_core::policy::Policy, path: &str) -> bool {
    policy.protect.is_no_read(path) || policy.protect.no_read.iter().any(|p| p.strip_suffix("/**") == Some(path))
}

/// Path rules (D79) broken by a shell command: reading a no-read file, changing a locked one,
/// rewriting an existing append-only one, or deleting a no-delete one. Word-based and
/// conservative, like `risky`: a guard against mistakes, not a sandbox.
fn path_rule_in_command(ctx: &Ctx, cwd: &Path, command: &str) -> Option<String> {
    let rules = &ctx.policy.protect;
    let top = ctx.top();
    let command = &without_heredocs(command);
    let changing = |rel: &str| {
        if rules.is_locked(rel) {
            Some(format!("{rel} is locked: it is never changed here. Leave it as it is; unlocking is a change to .05/policy.toml that a person approves first."))
        } else if rules.is_append_only(rel) && top.join(rel).exists() {
            Some(format!("{rel} is in an append-only area: existing files are never edited, renamed or deleted. Add a new file instead."))
        } else {
            None
        }
    };
    if let Some(reason) = redirect_targets(command).iter().filter_map(|t| relative(top, cwd, t)).find_map(|rel| changing(&rel)) {
        return Some(reason);
    }
    for w in words(command) {
        // `git rm` and `git mv` are judged as `rm` and `mv`.
        let w = if w.first().is_some_and(|p| p == "git") { &w[1..] } else { &w[..] };
        let program = w.first().map(String::as_str).unwrap_or("");
        let reads = ["cat", "head", "tail", "less", "more", "grep", "rg", "awk", "sed", "cp", "base64", "xxd", "strings", "source", ".", "open"].contains(&program);
        let deletes = ["rm", "mv", "unlink"].contains(&program);
        let writes = written(w);
        for arg in w.iter().skip(1).filter(|a| !a.starts_with('-')) {
            let Some(rel) = relative(top, cwd, arg.trim_start_matches('>')) else { continue };
            if reads && unreadable(&ctx.policy, &rel) {
                return Some(format!("{rel} is not to be read by agents here. Ask the user if you need something from it."));
            }
            if writes.contains(&arg.as_str()) {
                if let Some(reason) = changing(&rel) {
                    return Some(reason);
                }
            }
            if deletes && rules.is_no_delete(&rel) {
                return Some(format!("{rel} may be edited but never deleted."));
            }
        }
    }
    None
}

/// What the role a subagent was started as may not do. `agent_type` is empty for the main agent.
fn role_rule(ctx: &Ctx, cwd: &Path, agent_type: &str, tool: &str, input: &Value) -> Option<String> {
    let role = ours(agent_type).unwrap_or("");
    // Only the checking role records its own verdict: the agent that did the work does not.
    if let Some(command) = input.get("command").and_then(Value::as_str) {
        for args in use05_runs(&without_heredocs(command)) {
            if args.first().is_some_and(|a| a == "review") && !args.iter().any(|a| a == "--help") {
                let claimed = args.iter().position(|a| a == "--as").and_then(|i| args.get(i + 1)).map(String::as_str).or_else(|| args.iter().find_map(|a| a.strip_prefix("--as="))).unwrap_or("");
                if claimed != role {
                    return Some(format!("05: a sign-off as {claimed} is recorded by the 05-{claimed} subagent, not by you. Run that subagent."));
                }
            }
        }
    }
    // An executor does its part; the plan is not its to change.
    if role == "executor" {
        if let Some(command) = input.get("command").and_then(Value::as_str) {
            if use05_runs(&without_heredocs(command)).iter().any(|a| a.first().is_some_and(|s| s == "start" || s == "finish")) {
                return Some("05: the plan is the main agent's to declare and finish; report what you did to it".into());
            }
        }
    }
    if !["Edit", "Write", "MultiEdit", "NotebookEdit", "apply_patch"].contains(&tool) {
        return None;
    }
    match role {
        "planner" | "verifier" | "reviewer" | "ui" | "perf" | "db" | "cloud" | "security" => Some(format!("05: the {role} does not edit; report what you found")),
        "test-author" => {
            let source = paths_in(input).iter().filter_map(|p| relative(ctx.top(), cwd, p)).find(|p| use05_core::weakening::classify(p) != use05_core::weakening::Class::Tests);
            source.map(|p| format!("05: the test author edits test files only, and {p} is not one"))
        }
        _ => None,
    }
}

/// What the policy keeps for itself about how an agent uses git and the database.
fn project_command(ctx: &Ctx, command: &str) -> Option<(&'static str, String)> {
    let git = &ctx.policy.git;
    if !git.commit.is_empty() || !git.protected.is_empty() {
        for args in runs_of(&without_heredocs(command), "git") {
            let Some(args) = git_subcommand(&args, "commit") else { continue };
            if let Ok(branch) = git::run(ctx.top(), &["symbolic-ref", "--short", "HEAD"]) {
                let branch = String::from_utf8_lossy(&branch).trim().to_string();
                if git.protected.iter().any(|p| use05_core::glob::matches(p, &branch)) {
                    return Some(("protected branch", format!("agents do not commit on {branch}: make a working branch first")));
                }
            }
            let message = commit_subject(command, args);
            if let (Some(first), Ok(wanted)) = (message, regex::Regex::new(&git.commit)) {
                if !git.commit.is_empty() && !wanted.is_match(&first) {
                    return Some(("commit message", format!("a commit message here matches {} and {first:?} does not", git.commit)));
                }
            }
        }
    }
    // Where schema changes are migrations, they are not typed at the database. Only what is sent to
    // it is read: its arguments, a script it is given, and a heredoc fed to it.
    if !ctx.policy.database.migrations.is_empty() {
        let mut sent = String::new();
        for program in ["psql", "mysql", "mariadb", "sqlite3"] {
            for args in runs_of(command, program) {
                sent.push_str(&args.join(" "));
                sent.push('\n');
                let script = args.iter().position(|a| a == "-f" || a == "--file" || a == "<").and_then(|i| args.get(i + 1)).map(String::as_str).or_else(|| args.iter().find_map(|a| a.strip_prefix("--file=")));
                if let Some(text) = script.and_then(|f| std::fs::read_to_string(ctx.top().join(f)).ok()) {
                    sent.push_str(&text);
                }
            }
            if command.lines().any(|l| l.contains("<<") && !runs_of(l, program).is_empty()) {
                sent.push_str(command);
            }
        }
        let lower = sent.to_lowercase();
        let ddl = ["create table", "alter table", "drop table", "drop column", "truncate ", "drop database", "drop schema", "create index", "drop index"];
        if ddl.iter().any(|d| lower.contains(d)) {
            return Some(("direct schema change", "the schema changes through a migration here, not a command at the database".into()));
        }
    }
    None
}

/// The words after `git`'s subcommand when it is `wanted`, past git's own options.
fn git_subcommand<'a>(args: &'a [String], wanted: &str) -> Option<&'a [String]> {
    let mut i = 0;
    while let Some(word) = args.get(i) {
        if ["-C", "-c", "--git-dir", "--work-tree", "--namespace"].contains(&word.as_str()) {
            i += 2;
        } else if word.starts_with('-') {
            i += 1;
        } else {
            return (word == wanted).then(|| &args[i + 1..]);
        }
    }
    None
}

/// The first line of the message a `git commit` is given, where the command says it.
fn commit_subject(command: &str, args: &[String]) -> Option<String> {
    let given = args.iter().enumerate().find_map(|(i, a)| {
        if a == "--message" || (a.starts_with('-') && !a.starts_with("--") && a.ends_with('m')) {
            return args.get(i + 1).cloned();
        }
        a.strip_prefix("--message=").or_else(|| a.strip_prefix("-m").filter(|r| !r.is_empty())).map(str::to_string)
    })?;
    // `-m "$(cat <<'EOF' …` : the message is the heredoc's body.
    if given.starts_with("$(") || given.starts_with('$') {
        let mut lines = command.lines().skip_while(|l| !l.contains("<<"));
        lines.next();
        return lines.map(str::trim).find(|l| !l.is_empty()).map(str::to_string);
    }
    given.lines().next().map(str::to_string)
}

/// A perf or audit-fix task writes down the whole before it changes any of it.
fn analysis_first(ctx: &Ctx, task: &Task, touched: &[String]) -> Option<String> {
    let card = task.intent.as_ref()?;
    let class = card.class.filter(|c| c.needs_analysis())?;
    let source: Vec<&String> = touched.iter().filter(|p| !p.ends_with(".md") && **p != card.analysis && use05_core::weakening::classify(p) != use05_core::weakening::Class::Tests).collect();
    let first = source.first()?;
    let text = (!card.analysis.is_empty()).then(|| std::fs::read(ctx.top().join(&card.analysis)).ok()).flatten().unwrap_or_default();
    if text.is_empty() {
        let file = if card.analysis.is_empty() { "a file you name with `use05 start --analysis <file>`" } else { &card.analysis };
        return Some(format!("05: a {} task writes its analysis of the whole before changing {first}: what repeats, what can be merged, the risks, in {file}", class.word()));
    }
    let reviewed = use05_core::census::Ledger::load(&ctx.store.state_dir(), &task.id).analysis_ok == use05_core::census::reply_code(&String::from_utf8_lossy(&text), "analysis");
    let claude = task.agent.as_ref().is_some_and(|a| a.kind == "claude-code");
    if ctx.policy.done.review_analysis && claude && !reviewed && ctx.top().join(".claude/agents/05-reviewer.md").exists() {
        return Some("05: the analysis is reviewed before the work starts: run the 05-reviewer subagent on it (it records `use05 review --as reviewer --analysis`)".into());
    }
    None
}

fn pre_tool_use(ctx: &Ctx, task: &Task, cwd: &Path, tool: &str, input: &Value) -> Decision {
    let top = ctx.top();
    if READ_TOOLS.contains(&tool) {
        let read: Vec<String> = ["file_path", "notebook_path", "path"].iter().filter_map(|k| input.get(*k).and_then(Value::as_str)).filter_map(|p| relative(top, cwd, p)).collect();
        // Allowed reads are not recorded; a refused one is, with the path and not its contents.
        return match read.iter().find(|p| unreadable(&ctx.policy, p)) {
            Some(p) => Decision {
                output: Some(deny(&format!("05: {p} is not to be read by agents here. Ask the user if you need something from it."))),
                log: json!({ "event": "tool", "tool": tool, "paths": [p], "decision": "deny", "why": "do not read" }),
            },
            None => Decision { output: None, log: Value::Null },
        };
    }
    let mut log = json!({ "event": "tool", "tool": tool });

    // A connector's arguments name things somewhere else, and a skill's name a skill: neither is
    // read as files or shell. Both are recorded, and held to the policy's rules.
    if tool.starts_with("mcp__") || tool == "Skill" {
        return connector_use(ctx, task, tool, input, log);
    }
    // A patch sent as the command (Codex) is not a shell script: its paths are judged below.
    let command = input.get("command").and_then(Value::as_str);
    if let Some(command) = command.filter(|c| !c.trim_start().starts_with("*** Begin Patch")) {
        if let Some((rule, reason)) = risky(command) {
            log["decision"] = json!("deny");
            log["why"] = json!(rule);
            return Decision { output: Some(deny(&format!("05: {reason}"))), log };
        }
        // Kept by this checkout's policy, the branch's own or origin's default branch's (read from
        // git, no network); when none can be read, held.
        let kept = |b: &str| crate::cmd::gate::kept_anywhere(ctx.top(), b, Some(&ctx.policy), None).unwrap_or(true);
        if let Some(reason) = promote_for_people(&ctx.policy, command).or_else(|| deletes_kept_branch(kept, command)) {
            log["decision"] = json!("deny");
            log["why"] = json!("promotion for people");
            return Decision { output: Some(deny(&format!("05: {reason}"))), log };
        }
        // Where an agent may push (`[push] agent`, D93): by this checkout's policy and origin's
        // default branch's, read from git with no network.
        let url_of = |r: &str| crate::cmd::destination::urls_of(top, r).into_iter().next().unwrap_or_else(|| r.to_string());
        let allowed = |name: &str, url: &str| crate::cmd::gate::agent_may_push(top, Some(&ctx.policy), name, url);
        if let Some(reason) = push_to_unlisted(command, || default_push_remote(top), url_of, allowed) {
            log["decision"] = json!("deny");
            log["why"] = json!("remote not allowed");
            return Decision { output: Some(deny(&format!("05: {reason}"))), log };
        }
        if let Some((why, reason)) = project_command(ctx, command) {
            log["decision"] = json!("deny");
            log["why"] = json!(why);
            return Decision { output: Some(deny(&format!("05: {reason}"))), log };
        }
        if let Some(reason) = path_rule_in_command(ctx, cwd, command) {
            log["decision"] = json!("deny");
            log["why"] = json!("path rule");
            return Decision { output: Some(deny(&format!("05: {reason}"))), log };
        }
    }

    // The policy's own rules for commands and tools. An `ask` waits until nothing refuses.
    let ruled = use05_core::rules::action_for(&ctx.policy, tool, command, actor(task, input));
    let ruled = ruled.as_deref();
    if let Some(rule) = ruled.filter(|r| r.decision == use05_core::rules::Verdict::Deny) {
        return by_rule(rule, log);
    }
    let touched: Vec<String> = paths_in(input).iter().filter_map(|p| relative(top, cwd, p)).collect();
    log["paths"] = json!(touched);
    if touched.is_empty() {
        let shell: Vec<String> = command.map(|c| {
            let c = without_heredocs(c);
            let mut targets = redirect_targets(&c);
            targets.extend(words(&c).iter().flat_map(|w| written(w).into_iter().map(str::to_string)));
            targets.iter().filter_map(|p| relative(top, cwd, p)).filter(|p| top.join(p).is_file()).collect()
        }).unwrap_or_default();
        if let Some(reason) = analysis_first(ctx, task, &shell) {
            log["decision"] = json!("deny");
            log["why"] = json!("analysis first");
            return Decision { output: Some(deny(&reason)), log };
        }
        return match ruled {
            Some(rule) => by_rule(rule, log),
            None => Decision { output: None, log },
        };
    }

    // Path rules (D79): locks, append-only areas and files that may not be deleted. No approval
    // route is offered: a lock is lifted by changing the policy, not by asking.
    if command.is_none_or(|c| c.contains("*** Begin Patch")) {
        let rules = &ctx.policy.protect;
        let deleted: Vec<String> = ["input", "patch", "command"]
            .iter()
            .filter_map(|k| input.get(*k).and_then(Value::as_str))
            .flat_map(|t| t.lines().filter_map(|l| l.strip_prefix("*** Delete File: ")).map(|p| p.trim().to_string()).collect::<Vec<_>>())
            .filter_map(|p| relative(top, cwd, &p))
            .collect();
        let refusal = touched.iter().find_map(|p| {
            if rules.is_locked(p) {
                Some(format!("05: {p} is locked: it is never changed here. Leave it as it is; unlocking is a change to .05/policy.toml that a person approves first."))
            } else if rules.is_append_only(p) && top.join(p).exists() {
                Some(format!("05: {p} is in an append-only area: existing files are never edited, renamed or deleted. Add a new file instead."))
            } else if rules.is_no_delete(p) && deleted.contains(p) {
                Some(format!("05: {p} may be edited but never deleted."))
            } else {
                None
            }
        });
        if let Some(reason) = refusal {
            log["decision"] = json!("deny");
            log["why"] = json!("path rule");
            return Decision { output: Some(deny(&reason)), log };
        }
    }

    // 05's record of this machine's tasks (the ledger, the retry count) is not the agent's to write.
    if touched.iter().any(|p| p.starts_with(".git/05")) {
        log["decision"] = json!("deny");
        log["why"] = json!("05 files");
        return Decision { output: Some(deny("05: its own record of this task is not for editing; use `use05` commands")), log };
    }

    let by_shell: Vec<String> = command.filter(|c| !c.contains("*** Begin Patch")).map(|c| {
        let c = without_heredocs(c);
        let mut targets = redirect_targets(&c);
        targets.extend(words(&c).iter().flat_map(|w| written(w).into_iter().map(str::to_string)));
        targets.iter().filter_map(|p| relative(top, cwd, p)).filter(|p| top.join(p).is_file()).collect()
    }).unwrap_or_default();
    let changed_here = if by_shell.is_empty() { &touched } else { &by_shell };
    if let Some(reason) = analysis_first(ctx, task, changed_here) {
        log["decision"] = json!("deny");
        log["why"] = json!("analysis first");
        return Decision { output: Some(deny(&reason)), log };
    }

    // The checking subagents judge this work, so the work does not rewrite them.
    if touched.iter().any(|p| p.starts_with(".claude/agents/05-")) {
        log["decision"] = json!("deny");
        log["why"] = json!("05 files");
        return Decision { output: Some(deny("05: the checking subagents are not for editing; `use05 init` writes them")), log };
    }

    // 05's own files need an approved intent that covers them before they are edited: an agent does
    // not rewrite its own rules, and a policy not committed yet is read from the working copy. Other
    // protected paths are edited freely and held by the gate when the change is finished, unless the
    // policy asks for plans to be approved.
    let plan_approval = ctx.policy.intent.mode == IntentMode::Always;
    let protected: Vec<&String> = touched.iter().filter(|p| is_protected(&ctx.policy, p) && (plan_approval || is_05_file(p))).collect();
    if !protected.is_empty() {
        let covered = ctx.intent_approved() && task.intent.as_ref().is_some_and(|c| protected.iter().all(|p| c.allows(p) && c.has_scope()));
        if !covered {
            log["decision"] = json!("deny");
            log["why"] = json!("protected path");
            return Decision {
                output: Some(deny(&format!(
                    "05: {} is protected. A person must approve the intent first: ask the user to run `use05 approve --intent` (it needs their approver passphrase).",
                    protected[0]
                ))),
                log,
            };
        }
    }

    // Outside the declared scope: severity comes from policy.
    if let Some(card) = task.intent.as_ref().filter(|c| c.has_scope() || !c.scope.exclude.is_empty()) {
        let outside: Vec<&String> = touched.iter().filter(|p| !card.allows(p)).collect();
        if let Some(path) = outside.first() {
            let msg = format!("05: {path} is outside the declared scope ({}). Say so to the user, or widen the intent.", card.scope.include.join(", "));
            match ctx.policy.drift.scope {
                Severity::Deny | Severity::Approval => {
                    log["decision"] = json!("deny");
                    log["why"] = json!("outside scope");
                    return Decision { output: Some(deny(&msg)), log };
                }
                Severity::Warn => {
                    log["decision"] = json!("ask");
                    log["why"] = json!("outside scope");
                    return Decision { output: Some(ask(&msg)), log };
                }
                Severity::Allow => {}
            }
        }
    }
    if let Some(rule) = ruled.filter(|r| r.decision == use05_core::rules::Verdict::Ask) {
        return by_rule(rule, log);
    }
    // Inside another task's reservation, or a file another session edited lately: tell this one,
    // or ask a person.
    if ctx.policy.drift.overlap != Severity::Allow {
        let res = use05_core::overlap::reservations(&ctx.store, &task.id, ctx.policy.drift.reservation_idle_hours as u64 * 3600, use05_core::time::now_secs());
        if let Some((path, r)) = touched.iter().find_map(|p| use05_core::overlap::reserved(&res, p).filter(|r| !r.yields_to(task, p)).map(|r| (p, r))) {
            let msg = format!("05: {}. Stay out of it, or coordinate with the user.", r.describe(path));
            log["overlap"] = json!([format!("{}:{path}", r.task)]);
            match ctx.policy.drift.overlap {
                Severity::Deny => {
                    log["decision"] = json!("deny");
                    log["why"] = json!("overlap");
                    return Decision { output: Some(deny(&msg)), log };
                }
                Severity::Approval => {
                    log["decision"] = json!("ask");
                    log["why"] = json!("overlap");
                    return Decision { output: Some(ask(&msg)), log };
                }
                _ => {
                    log["decision"] = json!("allow");
                    return Decision { output: Some(json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "additionalContext": msg } })), log };
                }
            }
        }
        let overlaps = use05_core::overlap::recent(&ctx.store, &task.id, &touched, use05_core::overlap::WINDOW_SECS);
        if let Some(first) = overlaps.first() {
            let msg = format!(
                "05: {} was edited {} min ago by another agent session (task {}: \"{}\"). Check `git diff` for its changes before overwriting them, or coordinate with the user.",
                first.path, first.minutes_ago, first.task, first.title
            );
            log["overlap"] = json!(overlaps.iter().map(|o| format!("{}:{}", o.task, o.path)).collect::<Vec<_>>());
            match ctx.policy.drift.overlap {
                Severity::Deny => {
                    log["decision"] = json!("deny");
                    log["why"] = json!("overlap");
                    return Decision { output: Some(deny(&msg)), log };
                }
                Severity::Approval => {
                    log["decision"] = json!("ask");
                    log["why"] = json!("overlap");
                    return Decision { output: Some(ask(&msg)), log };
                }
                _ => {
                    // Warn: the edit goes ahead, and the agent is told. No permission decision is
                    // made, so the agent's normal permission rules still apply.
                    log["decision"] = json!("allow");
                    return Decision { output: Some(json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "additionalContext": msg } })), log };
                }
            }
        }
    }
    if let Some(rule) = ruled {
        return by_rule(rule, log);
    }
    log["decision"] = json!("allow");
    Decision { output: None, log }
}

/// Who is making a call: the role of the subagent, which the hook's input carries along, and the
/// class of the task.
fn actor<'a>(task: &Task, input: &'a Value) -> use05_core::rules::Actor<'a> {
    use05_core::rules::Actor { role: input.get(ROLE_KEY).and_then(Value::as_str).unwrap_or(""), class: task.intent.as_ref().and_then(|c| c.class) }
}

/// Where the hook puts the calling subagent's type into a tool's input, for the rules to read.
const ROLE_KEY: &str = "__05_role";

/// What an `[[action]]` rule says of this call.
fn by_rule(rule: &use05_core::rules::ActionRule, mut log: Value) -> Decision {
    use use05_core::rules::Verdict;
    let why = if rule.why.is_empty() { "the policy says so" } else { &rule.why };
    log["why"] = json!(format!("action rule: {why}"));
    let output = match rule.decision {
        Verdict::Deny => {
            log["decision"] = json!("deny");
            Some(deny(&format!("05: not done by agents here: {why}")))
        }
        Verdict::Ask => {
            log["decision"] = json!("ask");
            Some(ask(&format!("05: a person decides this: {why}")))
        }
        Verdict::Log => {
            log["decision"] = json!("allow");
            None
        }
    };
    Decision { output, log }
}

fn connector_use(ctx: &Ctx, task: &Task, tool: &str, input: &Value, mut log: Value) -> Decision {
    // A connector can type into a terminal or send a message to a session: not a person's reply.
    if tool.starts_with("mcp__") && carries_reply(input) {
        log["decision"] = json!("deny");
        log["why"] = json!("person only");
        return Decision { output: Some(deny("05: a reply that approves is typed by the person, never sent by an agent")), log };
    }
    if tool == "Skill" {
        let name = input.get("skill").and_then(Value::as_str).unwrap_or("");
        log["skill"] = json!(name);
        if ctx.policy.skill.iter().any(|s| s.forbidden && use05_core::rules::same_skill(&s.name, name)) {
            log["decision"] = json!("deny");
            log["why"] = json!("forbidden skill");
            return Decision { output: Some(deny(&format!("05: the {name} skill is not to be used here"))), log };
        }
        if let Some(rule) = ctx.policy.skill.iter().find(|s| !s.pin.is_empty() && use05_core::rules::same_skill(&s.name, name)) {
            let now = use05_core::rules::skill_digest(ctx.top(), &rule.name);
            if now.as_deref() != Some(rule.pin.as_str()) {
                log["decision"] = json!("deny");
                log["why"] = json!("skill changed");
                let found = now.map_or("the project has no such skill".to_string(), |h| format!("its files now hash to {h}"));
                return Decision { output: Some(deny(&format!("05: the {name} skill is pinned, and {found}. A person reviews the change and updates `pin`."))), log };
            }
        }
        if !name.is_empty() && !ctx.policy.skill.is_empty() {
            let state = ctx.store.state_dir();
            let mut ledger = use05_core::census::Ledger::load(&state, &task.id);
            if !ledger.skills.iter().any(|s| s == name) {
                ledger.skills.push(name.to_string());
                let _ = ledger.save(&state, &task.id);
            }
        }
    }
    if let Some(rule) = use05_core::rules::action_for(&ctx.policy, tool, None, actor(task, input)) {
        return by_rule(&rule, log);
    }
    log["decision"] = json!("allow");
    Decision { output: None, log }
}

/// Said right after an edit, so a broken rule is fixed while the file is open.
fn after_edit(ctx: &Ctx, tool: &str, touched: &[String]) -> Option<Value> {
    if !["Edit", "Write", "MultiEdit", "NotebookEdit", "apply_patch"].contains(&tool) || (ctx.policy.rule.is_empty() && ctx.policy.done.max_file_lines == 0) {
        return None;
    }
    let target = ctx.target(Some("worktree")).ok()?;
    let changes = git::changed(ctx.top(), target.base_tree.as_deref(), &target.oid).ok()?;
    let mut said = Vec::new();
    for rule in ctx.policy.rule.iter().filter(|r| r.severity != Severity::Allow && touched.iter().any(|t| r.covers(t))) {
        let Some(re) = rule.regex() else { continue };
        let added = use05_core::shrink::added(ctx.top(), target.base_tree.as_deref(), &target.oid, &changes, |p| rule.covers(p) && touched.iter().any(|t| t == p), |p| rule.covers(p)).ok()?;
        let at: Vec<String> = added.iter().filter(|(_, _, text)| re.is_match(text)).map(|(path, n, _)| format!("{path}:{n}")).collect();
        if !at.is_empty() {
            let why = if rule.why.is_empty() { String::new() } else { format!(": {}", rule.why) };
            said.push(format!("05: the rule {:?} is broken at {}{why}. Fix it now.", rule.name, at.join(", ")));
        }
    }
    let limit = ctx.policy.done.max_file_lines as usize;
    for path in touched.iter().filter(|p| limit > 0 && std::fs::read_to_string(ctx.top().join(p)).is_ok_and(|t| t.lines().count() > limit)) {
        said.push(format!("05: {path} is past {limit} lines."));
    }
    (!said.is_empty()).then(|| json!({ "hookSpecificOutput": { "hookEventName": "PostToolUse", "additionalContext": said.join(" ") } }))
}

fn session_context(ctx: &Ctx, task: &Task) -> String {
    let mut lines = vec!["05 is watching this repository's changes; what you do is recorded on this machine only.".to_string()];
    match task.intent.as_ref().filter(|c| c.has_scope()) {
        Some(card) => lines.push(format!("Declared scope for this task: {}.", card.scope.include.join(", "))),
        None => lines.push("No scope was declared for this task.".into()),
    }
    let mut protected = ctx.policy.protect.paths.clone();
    protected.push(".05/**".into());
    lines.push(format!("Protected paths need a person's approval: {}.", protected.join(", ")));
    let rules = &ctx.policy.protect;
    let mut locked = rules.locked.clone();
    locked.extend(rules.absolute.iter().cloned());
    for (list, what) in [
        (&locked, "Locked (never change these)"),
        (&rules.append_only, "Append-only (add new files; never edit, rename or delete existing ones)"),
        (&rules.no_delete, "Never delete"),
        (&rules.no_read, "Do not read"),
    ] {
        if !list.is_empty() {
            lines.push(format!("{what}: {}.", list.join(", ")));
        }
    }
    for rule in ctx.policy.require.iter().filter(|r| r.severity != Severity::Allow) {
        let why = rule.why.as_deref().map(|w| format!(" ({w})")).unwrap_or_default();
        lines.push(format!("When you change {}, also update {}{why}.", rule.when.join(", "), rule.also.join(" or ")));
    }
    // Where the task stands, so a new session or a subagent can carry on from state alone.
    if let Some(card) = task.intent.as_ref().filter(|c| c.class.is_some()) {
        let class = card.class.map_or("", |c| c.word());
        lines.push(format!("Current task (class {class}): {}. {}", task.title, card.goal));
        for c in &card.criteria {
            lines.push(format!("Criterion {}: {} (`{}`).", c.id, c.check, c.run.join(" ")));
        }
        if !card.census.is_empty() {
            lines.push(format!("Census to cover: {} (see `use05 census`).", card.census.join(", ")));
        }
        if let Some(last) = use05_core::census::Ledger::load(&ctx.store.state_dir(), &task.id).reviews.last() {
            lines.push(format!("Last sign-off: the {} {} it: {}.", last.role, if last.pass { "passed" } else { "blocked" }, last.note));
        }
    }
    for skill in ctx.policy.skill.iter().filter(|s| !s.forbidden) {
        let when = [skill.when.join(", "), skill.classes.iter().map(|c| format!("{} tasks", c.word())).collect::<Vec<_>>().join(", ")].into_iter().filter(|w| !w.is_empty()).collect::<Vec<_>>().join(", ");
        lines.push(format!("Use the {} skill{}.", skill.name, if when.is_empty() { String::new() } else { format!(" for {when}") }));
    }
    for rule in &ctx.policy.rule {
        if !rule.why.is_empty() {
            lines.push(format!("In {}: {}.", rule.files.join(", "), rule.why.trim_end_matches('.')));
        }
    }
    // Only where the repository asks for contracts: elsewhere, nudging an agent into one costs
    // it rounds nobody asked for.
    if ctx.policy.done.require_contract {
        lines.push("Declare each task with --class (feature, bugfix, refactor, audit-fix, behavior-change, perf, infra or small): 05 holds the work to it and sends you back until it is shown done. A feature, bugfix, behavior-change or perf task also takes --criterion \"<command that passes only when what was asked for is there>\", given when you declare it; for the last three it has to fail before your change.".into());
    }
    for fact in use05_core::work::recall(ctx.top()) {
        lines.push(format!("Project fact: {fact}."));
    }
    for source in &ctx.policy.source {
        lines.push(format!("For {}, ask the {} connector before assuming.", source.holds, source.mcp));
    }
    if !ctx.policy.census.is_empty() {
        lines.push(format!("Inventories you can cover with --census: {}.", ctx.policy.census.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ")));
    }
    for q in &use05_core::census::Ledger::load(&ctx.store.state_dir(), &task.id).questions {
        match &q.answer {
            Some(a) => lines.push(format!("The user answered \"{}\": {a}.", q.text)),
            None => lines.push(format!("Still waiting on the user: {}. Carry on with what it does not block.", q.text)),
        }
    }
    lines.push("A decision only the user can make, and that this task depends on, is queued with `use05 ask \"<question>\" --recommend \"<what you would do>\"`, and the work it does not block goes on. Ideas outside the task go in your report, not in a question.".into());
    if ctx.policy.approvals.session {
        lines.push("When 05 says a change needs approval, ask the user to reply `05 approve <code>` here (the code is in 05's message). Never run anything to approve it yourself.".into());
    }
    // A small task is not asked for sign-offs, so its agent is not told to spend them.
    if ctx.policy.done.verify && task.intent.as_ref().and_then(|c| c.class) != Some(use05_core::contract::TaskClass::Small) {
        lines.push("Unless you declared a task small, the 05-verifier and then the 05-reviewer subagent check it before it is done. Run them once, last: first finish everything, until `use05 brief` shows only the sign-offs missing. A small task needs neither.".into());
    }
    let names: Vec<&str> = ctx.policy.check.iter().map(|c| c.name.as_str()).collect();
    if !names.is_empty() {
        lines.push(format!("Checks you can name with --check: {}.", names.join(", ")));
    }
    lines.push("Before you edit, declare your plan with `use05 start \"<what you will do>\" --scope \"<paths, separated by spaces>\"`. When you are done, `use05 finish --outcome \"<what you did>\"`; 05 runs the checks itself.".into());
    lines.join(" ")
}

/// Fresh base: fetch origin's copy of the target, record how far behind this work starts, and
/// say so. Off unless the policy asks. A failed fetch is said, never held against the agent.
fn fresh_base_line(ctx: &Ctx, task: &mut Task) -> Option<String> {
    let severity = ctx.policy.branches.fresh_base;
    // No origin to compare with: nothing to say at every session start.
    if severity == Severity::Allow || use05_core::git::text(ctx.top(), &["remote", "get-url", "origin"]).is_err() {
        return None;
    }
    match use05_core::fresh::check(ctx.top(), &ctx.policy, task.intent.as_ref(), use05_core::fresh::FETCH_TIMEOUT) {
        Ok(fresh) => {
            let line = if fresh.behind == 0 {
                format!("Your starting point is up to date with {}.", fresh.remote_ref)
            } else {
                let (remote, branch) = fresh.remote_ref.split_once('/').unwrap_or(("origin", fresh.remote_ref.as_str()));
                let held = match severity {
                    Severity::Deny => " 05 refuses work that does not start from it.",
                    Severity::Approval => " Until you do, a person must approve this change.",
                    _ => "",
                };
                format!(
                    "This work starts {} commit{} behind {}. Update before you edit: git pull --rebase {remote} {branch}.{held}",
                    fresh.behind,
                    if fresh.behind == 1 { "" } else { "s" },
                    fresh.remote_ref
                )
            };
            task.fresh = Some(fresh);
            Some(line)
        }
        // What was recorded earlier stands; a fetch that fails now never erases it.
        Err(why) => Some(format!("05 could not fetch origin to check your starting point is current ({why}).")),
    }
}

/// Files the policy says must change with this change, and do not yet: `(what changed, what must)`.
fn unmet_requires(ctx: &Ctx) -> Vec<(Vec<String>, String)> {
    if ctx.policy.require.is_empty() {
        return Vec::new();
    }
    // Everything the agent has done, staged or not: an update it has not staged yet still counts.
    let Ok(target) = ctx.target(Some("worktree")) else { return Vec::new() };
    let Ok(changed) = use05_core::git::changed(ctx.top(), target.base_tree.as_deref(), &target.oid) else { return Vec::new() };
    let paths: Vec<String> = changed.into_iter().map(|c| c.path).collect();
    ctx.policy
        .require
        .iter()
        .filter(|r| r.severity != Severity::Allow)
        .filter_map(|r| {
            let unmet = r.unmet(&paths);
            (!unmet.is_empty()).then(|| (unmet, r.also.join(" or ") + &r.why.as_deref().map(|w| format!(" ({w})")).unwrap_or_default()))
        })
        .collect()
}

/// Seal what this session's agent left in the inbox: its declarations become the task's intent,
/// its "finished" becomes the outcome. The author is this hook's agent, never what the file
/// claims (D67). Returns what to tell the agent.
fn seal_pending(ctx: &Ctx, task: &mut Task, agent: &str, session: &str) -> Vec<String> {
    let mut notes = Vec::new();
    for (path, pending) in use05_core::inbox::for_session(ctx.top(), session) {
        let state = ctx.store.state_dir();
        match pending.entry {
            use05_core::inbox::Entry::Start { title, card, hotfix } => {
                task.sandbox = pending.sandbox.clone();
                // A hotfix starts from its environment's branch, which `start --hotfix` checked out.
                if let Some(env) = hotfix.as_deref().and_then(|h| ctx.policy.environment_named(h)) {
                    crate::cmd::hotfix::begin_here(ctx.top(), task, env);
                }
                if let Some(c) = card.as_ref().filter(|c| c.has_scope()) {
                    let res = use05_core::overlap::reservations(&ctx.store, &task.id, ctx.policy.drift.reservation_idle_hours as u64 * 3600, use05_core::time::now_secs());
                    if let Some((r, area)) = use05_core::overlap::conflicts(&res, &c.scope.include).first() {
                        let said = r.describe(area);
                        if ctx.policy.drift.overlap == Severity::Deny {
                            notes.push(format!("05: your declaration \"{title}\" was not sealed: {said}. Narrow your --scope or wait, then declare again."));
                            let _ = log::append(&state, &task.id, json!({ "event": "declaration_refused", "overlap": r.task }));
                            let _ = use05_core::inbox::remove(&path);
                            continue;
                        }
                        if ctx.policy.drift.overlap != Severity::Allow {
                            notes.push(format!("05: {said}. Narrow your --scope or wait."));
                        }
                    }
                }
                task.author = format!("agent:{agent}");
                if let Err(e) = ctx.store.declare(task, &title, card) {
                    notes.push(format!("05 could not seal the declaration \"{title}\": {}", e.message));
                    continue;
                }
                let _ = log::append(&state, &task.id, json!({ "event": "sealed", "title": task.title, "intent_sha256": task.intent_sha256 }));
                crate::cmd::start::publish_declaration(ctx, task);
                crate::cmd::start::publish_log_seal(ctx, task, true);
                notes.push(format!("05 sealed your declaration \"{}\" (task {}).", task.title, task.id));
            }
            use05_core::inbox::Entry::Finish { outcome } => {
                if let Err(e) = ctx.store.finish(task, outcome.as_deref()) {
                    notes.push(format!("05 could not record what you did: {}", e.message));
                    continue;
                }
                let _ = log::append(&state, &task.id, json!({ "event": "finish", "has_outcome": task.outcome.is_some() }));
                crate::cmd::start::publish_completion(ctx, task);
                crate::cmd::start::publish_log_seal(ctx, task, true);
                notes.push(format!("05 recorded what you did for task {}.", task.id));
            }
        }
        let _ = use05_core::inbox::remove(&path);
    }
    notes
}

/// When the agent stops, prove what is missing for its change from here, outside its sandbox
/// (D65): only checks that have run before and fit the policy's budget. Returns the checks that
/// failed. Everything else is left for the pre-push gate and CI, and the log says so.
fn prove_at_stop(ctx: &Ctx, task: &Task) -> Vec<String> {
    let budget_ms = ctx.policy.evidence.stop_budget_secs.saturating_mul(1000);
    if budget_ms == 0 {
        return Vec::new();
    }
    let Ok(target) = ctx.target(None) else { return Vec::new() };
    let Ok(gate) = ctx.gate(&target) else { return Vec::new() };
    let wanted: Vec<&use05_core::gate::CheckStatus> = gate.checks.iter().filter(|c| matches!(c.state, use05_core::gate::CheckState::Missing | use05_core::gate::CheckState::Stale) && ctx.policy.check_named(&c.name).is_some()).collect();
    if wanted.is_empty() {
        return Vec::new();
    }
    let found = use05_core::evidence::classify(&ctx.trust, &use05_core::store::find_all(ctx.top()));
    let (mut chosen, mut left, mut spent) = (Vec::new(), Vec::new(), 0u64);
    for c in wanted {
        match use05_core::evidence::last_duration_ms(&found, &c.run, c.dir.as_deref()) {
            Some(ms) if spent + ms <= budget_ms => {
                spent += ms;
                chosen.push(c.name.clone());
            }
            _ => left.push(c.name.clone()),
        }
    }
    let mut failed = Vec::new();
    if !chosen.is_empty() {
        let report = crate::cmd::prove::run(crate::cmd::prove::Args {
            names: chosen.clone(),
            command: vec![],
            key: None,
            tree: "auto".into(),
            repo: ctx.top().to_path_buf(),
            out: None,
            // Each check's own timeout: a cut-off here would store a failure the agent did not cause.
            timeout: None,
            env: vec![],
            no_store: false,
            push: false,
            policy_rev: None,
            task: Some(task.id.clone()),
        });
        for c in report.details["checks"].as_array().into_iter().flatten() {
            if c["status"] != "passed" {
                if let Some(name) = c["check"].as_str() {
                    failed.push(name.to_string());
                }
            }
        }
    }
    if ctx.policy.record.middle == Middle::Local {
        let _ = log::append(&ctx.store.state_dir(), &task.id, json!({ "event": "proved_at_stop", "proved": chosen, "failed": failed, "left_for_push": left }));
    }
    failed
}

/// Remove finished working branches and worktrees whose work is in their target (D69).
enum Done {
    Pass,
    SendBack(String),
    GiveUp(String),
}

/// What is still open that the agent can settle itself. What only a person can settle (an
/// approval) never holds the agent: it stops, and the person is told.
fn done_gate(ctx: &Ctx, task: &Task) -> Done {
    // Read again: the declaration may have been sealed during this hook.
    let Ok(ctx) = Ctx::open(ctx.top(), Some(&task.id)) else { return Done::Pass };
    let Some(task) = &ctx.task else { return Done::Pass };
    if !ctx.policy.done.require_contract && task.intent.as_ref().is_none_or(|c| c.class.is_none()) {
        return Done::Pass;
    }
    let Ok(target) = ctx.target(None) else { return Done::Pass };
    let Ok(gate) = ctx.gate(&target) else { return Done::Pass };
    // Only the tree that was proved is judged, so work the agent left out of it is named.
    let unstaged = unstaged_edits(&ctx, task, &target.oid);
    let changed = git::changed(ctx.top(), target.base_tree.as_deref(), &target.oid).map_or(1, |c| c.len());
    // Nothing changed, nothing to finish. Allowed covers a person's bypass too.
    let settled = changed == 0 || gate.decision == use05_core::gate::Decision::Allow;
    let mut left_out = use05_core::gate::Finding::new("UNSTAGED_WORK", Effect::Wait, "files you edited are not staged, so they are not part of what is judged");
    left_out.paths = unstaged;
    left_out.next = Some("git add them, or undo them".into());
    let open: Vec<_> = gate
        .findings
        .iter()
        .filter(|f| !settled && matches!(f.effect, Effect::Wait | Effect::Deny) && f.code != "EVIDENCE_NOT_ACCEPTED")
        .chain((!left_out.paths.is_empty()).then_some(&left_out))
        .collect();
    let state = ctx.store.state_dir();
    let mut ledger = use05_core::census::Ledger::load(&state, &task.id);
    if open.is_empty() {
        return Done::Pass;
    }
    // Waiting on a checker that is still at work is not a claim of being done: it proves and
    // signs off, and the next stop is judged.
    if !ledger.running.is_empty() && ledger.waited < 4 {
        ledger.waited += 1;
        let _ = ledger.save(&state, &task.id);
        return Done::Pass;
    }
    let listed: Vec<String> = open
        .iter()
        .map(|f| {
            let mut line = format!("- {} {}", f.code, f.message);
            if !f.paths.is_empty() {
                let shown = f.paths.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                let more = if f.paths.len() > 5 { format!(" and {} more", f.paths.len() - 5) } else { String::new() };
                line.push_str(&format!("\n  Where: {shown}{more}"));
            }
            if let Some(next) = &f.next {
                line.push_str(&format!("\n  Fix: {next}"));
            }
            line
        })
        .collect();
    let listed = listed.join("\n");
    // A finding that keeps coming back, or a count that does not fall, asks for another approach.
    for f in &open {
        *ledger.held.entry(f.code.to_string()).or_default() += 1;
    }
    ledger.open_counts.push(open.len());
    let stuck: Vec<&str> = open.iter().map(|f| f.code).filter(|c| ledger.held.get(*c).is_some_and(|n| *n >= 3)).collect();
    let flat = ledger.open_counts.len() >= 3 && ledger.open_counts.iter().rev().take(3).collect::<Vec<_>>().windows(2).all(|w| w[0] >= w[1]);
    if ledger.sent_back >= ctx.policy.done.retries {
        // Said once; after that the verdict line says where the work stands.
        if ledger.sent_back > ctx.policy.done.retries {
            return Done::Pass;
        }
        ledger.sent_back += 1;
        let _ = ledger.save(&state, &task.id);
        held(&ctx, task, "gave_up", &open);
        let first = open.first().and_then(|f| f.next.clone()).unwrap_or_else(|| "look at the first item above".into());
        return Done::GiveUp(format!("05: not done after {} tries. What blocks it:\n{listed}\nYour choices: have the agent try another way; exempt what cannot be done (it then waits for your approval); change the plan or the rule; or take it over.\nRecommended: {first}", ctx.policy.done.retries));
    }
    ledger.sent_back += 1;
    // Without somewhere to count, never send back: it could not stop.
    if ledger.save(&state, &task.id).is_err() {
        return Done::Pass;
    }
    held(&ctx, task, "sent_back", &open);
    let left = ctx.policy.done.retries - ledger.sent_back;
    let last = if left == 0 { " This is the last time: if you cannot settle these, say what blocks you, what you tried and what you recommend." } else { "" };
    let advice = if !stuck.is_empty() || flat { "\nThis is not getting closer. Change approach: re-read the rule, plan again, or put the decision to the user with `use05 ask` and carry on with the rest." } else { "" };
    Done::SendBack(format!("05: the task is not done. Settle each of these, then finish.{last}\n{listed}{advice}"))
}

/// The code a reply has to quote, the tree it is for and what waits, when this change waits on
/// something a reply may approve.
fn awaited_reply(ctx: &Ctx, task: &Task) -> Option<(String, String, Vec<String>)> {
    if !ctx.policy.approvals.session {
        return None;
    }
    let ctx = Ctx::open(ctx.top(), Some(&task.id)).ok()?;
    let target = ctx.target(None).ok()?;
    let gate = ctx.gate(&target).ok()?;
    if gate.decision != use05_core::gate::Decision::ApprovalRequired || gate.changed.is_empty() {
        return None;
    }
    let code = use05_core::census::reply_code(&target.oid, &gate.policy_sha256);
    let waiting: Vec<String> = gate.findings.iter().filter(|f| f.effect == Effect::Approval && f.next.as_deref().is_some_and(|n| n.contains(&code))).map(|f| f.message.clone()).collect();
    (!waiting.is_empty()).then(|| (code, target.oid.clone(), waiting))
}

/// Send the agent back once to put the question to the person, in the session they are in (or are
/// driving from elsewhere).
fn ask_in_session(ctx: &Ctx, task: &Task) -> Option<String> {
    if let Some(reason) = put_questions(ctx, task) {
        return Some(reason);
    }
    let (code, _, waiting) = awaited_reply(ctx, task)?;
    let state = ctx.store.state_dir();
    let mut ledger = use05_core::census::Ledger::load(&state, &task.id);
    if ledger.asked == code {
        return None;
    }
    ledger.asked = code.clone();
    ledger.save(&state, &task.id).ok()?;
    Some(format!("05: this needs the user's approval before it can land. Ask them now, in plain words: what you changed, and what needs their yes ({}). Tell them to reply `05 approve {code}`, or `05 reject {code} <why>`. Then stop. Do not try to approve it yourself.", waiting.join("; ")))
}

/// Send the agent back once to put its queued questions to the person.
fn put_questions(ctx: &Ctx, task: &Task) -> Option<String> {
    let state = ctx.store.state_dir();
    let mut ledger = use05_core::census::Ledger::load(&state, &task.id);
    let open: Vec<String> = ledger.questions.iter().filter(|q| q.answer.is_none()).map(|q| format!("{}. {} (recommended: {})", q.id, q.text, q.recommend)).collect();
    let marker = format!("questions {}", open.join("|"));
    if open.is_empty() || ledger.asked == marker {
        return None;
    }
    ledger.asked = marker;
    ledger.save(&state, &task.id).ok()?;
    Some(format!("05: put these to the user now, together, in plain words, then stop. For each they reply `05 answer <number> <their answer>`, or just `05 answer <number>` to take your recommendation:\n{}", open.join("\n")))
}

/// `05 approve <code>` or `05 reject <code> <why>`, typed by the person. Returns what to say and
/// whether it was recorded; `None` for any other prompt.
fn reply(ctx: &Ctx, task: &Task, prompt: &str) -> Option<(String, bool)> {
    let line = prompt.trim();
    let mut words = line.split_whitespace();
    if line.lines().count() != 1 || words.next() != Some("05") {
        return None;
    }
    let approve = match words.next()?.to_ascii_lowercase().as_str() {
        "approve" => true,
        "reject" => false,
        "answer" => {
            let number = words.next().and_then(|n| n.trim_end_matches('.').parse::<u32>().ok())?;
            let said = words.collect::<Vec<_>>().join(" ");
            return Some(match crate::cmd::work::answer(ctx, task, number, &said) {
                Ok(done) => (format!("05: {done}"), true),
                Err(why) => (format!("05: {why}"), false),
            });
        }
        _ => return None,
    };
    let code = words.next().unwrap_or("").to_ascii_lowercase();
    let why = words.collect::<Vec<_>>().join(" ");
    if !ctx.policy.approvals.session {
        return Some(("05: replies do not approve here; use `use05 approve` at a terminal.".into(), false));
    }
    let Some((expected, tree, waiting)) = awaited_reply(ctx, task) else {
        return Some(("05: nothing here is waiting for a reply.".into(), false));
    };
    if code != expected {
        return Some((format!("05: that code is not for the change as it is now. To answer for it, reply `05 approve {expected}`."), false));
    }
    let state = ctx.store.state_dir();
    let mut ledger = use05_core::census::Ledger::load(&state, &task.id);
    let said = if why.is_empty() { line.to_string() } else { why };
    ledger.replies.push(use05_core::census::Reply { tree, policy: ctx.policy.digest(), approve, said, at: use05_core::time::now_secs() });
    if ledger.save(&state, &task.id).is_err() {
        return Some(("05: the reply could not be recorded.".into(), false));
    }
    let word = if approve { "approved" } else { "rejected" };
    Some((format!("05: {word} by the user's reply: {}.", waiting.join("; ")), true))
}

/// The role, when a subagent's type is one of 05's: `05-verifier`, or `use05:05-verifier` from
/// the plugin.
fn ours(agent_type: &str) -> Option<&str> {
    agent_type.rsplit(':').next().and_then(|name| name.strip_prefix("05-"))
}

/// Keep track of 05's own subagents at work.
fn checker_running(ctx: &Ctx, task: &Task, payload: &Value, started: bool) {
    let kind = payload.get("agent_type").and_then(Value::as_str).unwrap_or("");
    if ours(kind).is_none() {
        return;
    }
    let key = format!("{kind} {}", payload.get("agent_id").and_then(Value::as_str).unwrap_or(""));
    let state = ctx.store.state_dir();
    let mut ledger = use05_core::census::Ledger::load(&state, &task.id);
    ledger.running.retain(|r| *r != key);
    if started {
        ledger.running.push(key);
    }
    let _ = ledger.save(&state, &task.id);
}

/// The done gate held the agent: recorded, for `use05 doctor --stats`.
fn held(ctx: &Ctx, task: &Task, event: &str, open: &[&use05_core::gate::Finding]) {
    if ctx.policy.record.middle == Middle::Local {
        let codes: Vec<&str> = open.iter().map(|f| f.code).collect();
        let _ = log::append(&ctx.store.state_dir(), &task.id, json!({ "event": event, "codes": codes }));
    }
}

/// Files this task's agent edited that differ from the tree being judged.
fn unstaged_edits(ctx: &Ctx, task: &Task, judged: &str) -> Vec<String> {
    let Ok(now) = ctx.target(Some("worktree")) else { return Vec::new() };
    if now.oid == judged {
        return Vec::new();
    }
    let edited: std::collections::HashSet<String> = log::edited(&ctx.store.state_dir(), &task.id).into_iter().map(|(_, p)| p).collect();
    git::changed(ctx.top(), Some(judged), &now.oid).map(|c| c.into_iter().map(|c| c.path).filter(|p| edited.contains(p)).collect()).unwrap_or_default()
}

fn tidy(ctx: &Ctx, including_here: bool) {
    let _ = use05_core::branches::tidy(&ctx.store, &ctx.policy, ctx.top(), including_here);
}

/// The line a person reads when the agent stops (D91): what 05 decided about the work, and the
/// one command to run, if any. Nothing when the agent changed nothing.
/// `landed` is the landing's report and what the gate found for the work it landed (D101).
fn verdict_line(ctx: &Ctx, task: &use05_core::task::Task, landed: Option<(&crate::report::Report, &use05_core::gate::GateResult)>) -> Option<String> {
    use use05_core::gate::{CheckState, Decision, Effect};
    let plural = |n: usize, word: &str| format!("{n} {word}{}", if n == 1 { "" } else { "s" });
    if let Some((r, landed_gate)) = landed.filter(|(r, _)| r.code == "LANDED") {
        let target = r.details["target"].as_str().unwrap_or("its target");
        let title = &task.title;
        let a = use05_core::brief::assurance(landed_gate, false);
        // "Passed its checks" only when every required check passed: never for work that ran
        // none, nor for work a bypass let through with a check failed or missing.
        let why = if a.checks_required > 0 && a.passed == a.checks_required {
            None
        } else if landed_gate.bypass.is_some() {
            Some("allowed by a bypass")
        } else {
            Some(a.qualifier().unwrap_or("not every check passed"))
        };
        return Some(match (r.details["pushed"] == true, why) {
            (true, None) => format!("05: \"{title}\" passed its checks, landed on {target} and was pushed. Nothing needs you."),
            (true, Some(why)) => format!("05: \"{title}\" landed on {target} and was pushed ({why}). Nothing needs you."),
            (false, None) => format!("05: \"{title}\" passed its checks and landed on {target}. Push when you are ready: git push origin {target}"),
            (false, Some(why)) => format!("05: \"{title}\" landed on {target} ({why}). Push when you are ready: git push origin {target}"),
        });
    }
    let target = ctx.target(None).ok()?;
    let gate = ctx.gate(&target).ok()?;
    if gate.changed.is_empty() {
        return None;
    }
    let files = plural(gate.changed.len(), "file");
    // Checks not required for this change (D97) are left out: they say nothing either way. When no
    // check was required, that is said instead (D101).
    let assurance = use05_core::brief::assurance(&gate, false);
    let passed = assurance.checks_required > 0 && assurance.passed == assurance.checks_required;
    let checks = match assurance.qualifier() {
        Some(q) => format!("; {q}"),
        None if passed => ", checks passed".to_string(),
        None => String::new(),
    };
    let first = gate.findings.iter().find(|f| f.effect >= Effect::Wait);
    let landing = task.branch.as_deref().is_some_and(|b| !use05_core::branches::is_kept(&ctx.policy, b));
    Some(match gate.decision {
        Decision::Allow if use05_core::brief::label_of(&gate) == use05_core::brief::Label::Allow => {
            if landing {
                format!("05: allowed, nothing to read ({files}{checks}). Land it: use05 land")
            } else {
                format!("05: allowed, nothing to read ({files}{checks}). Commit and push when you are ready.")
            }
        }
        Decision::Allow => format!("05: allowed, with notes worth a look ({files}{checks}): use05 brief"),
        Decision::Wait => {
            let waiting: Vec<&str> = gate.checks.iter().filter(|c| c.required && matches!(c.state, CheckState::Missing | CheckState::Stale)).map(|c| c.name.as_str()).collect();
            if waiting.is_empty() {
                format!("05: waiting ({files}): {}", first.map_or("see use05 brief".to_string(), |f| f.message.clone()))
            } else {
                format!("05: {} still to run ({files}); they run when you push, or now: use05 prove", waiting.join(", "))
            }
        }
        Decision::ApprovalRequired => {
            let reply = gate.findings.iter().filter_map(|f| f.next.as_deref()).find_map(|n| n.strip_prefix("reply `").and_then(|r| r.split_once('`')).map(|(c, _)| c.to_string()));
            let how = reply.map_or_else(|| "Approve: use05 approve".to_string(), |command| format!("Reply here: {command}"));
            format!("05: needs you ({files}): {}. {how}", first.map_or("a person must approve".to_string(), |f| f.message.trim_end_matches('.').to_string()))
        }
        Decision::Deny => format!("05: blocked ({files}): {}. See: use05 brief", first.map_or("a rule no approval clears".to_string(), |f| f.message.trim_end_matches('.').to_string())),
    })
}

/// Has this line not been said for this task yet? A turn that changes nothing says nothing.
fn said_new(ctx: &Ctx, task: &str, line: &str) -> bool {
    let path = ctx.store.state_dir().join(format!("{task}.said"));
    if std::fs::read_to_string(&path).is_ok_and(|said| said == line) {
        return false;
    }
    let _ = std::fs::write(&path, line);
    true
}

fn with_context(event: &str, output: Option<Value>, notes: &[String]) -> Option<Value> {
    if notes.is_empty() || !["PreToolUse", "PostToolUse", "UserPromptSubmit", "SessionStart", "SubagentStart"].contains(&event) {
        return output;
    }
    let text = notes.join(" ");
    match output {
        None => Some(json!({ "hookSpecificOutput": { "hookEventName": event, "additionalContext": text } })),
        Some(mut v) => {
            if let Some(o) = v.get_mut("hookSpecificOutput").and_then(Value::as_object_mut) {
                let joined = match o.get("additionalContext").and_then(Value::as_str) {
                    Some(existing) => format!("{existing} {text}"),
                    None => text,
                };
                o.insert("additionalContext".into(), json!(joined));
            }
            Some(v)
        }
    }
}

fn run_inner(agent: &str, event: &str) -> Result<Option<Value>, String> {
    let payload = read_stdin()?;
    let cwd = payload.get("cwd").and_then(Value::as_str).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let session = payload.get("session_id").and_then(Value::as_str).unwrap_or("").to_string();
    let Ok(probe) = use05_core::task::Store::open(&cwd) else { return Ok(None) }; // not a repository: no opinion

    // Without a session there is no task to hold the agent to: no task is made, nothing is
    // proved, landed or cleaned up, and only the repository's own protections apply.
    if session.is_empty() {
        if event != "PreToolUse" {
            return Ok(None);
        }
        let ctx = Ctx::open(&cwd, None).map_err(|e| e.message)?;
        let unattached = probe.unattached(agent);
        let tool = payload.get("tool_name").and_then(Value::as_str).unwrap_or("");
        let input = payload.get("tool_input").cloned().unwrap_or(Value::Null);
        return Ok(pre_tool_use(&ctx, &unattached, &cwd, tool, &input).output);
    }

    // One task per agent session, started on first sight, with the intent inferred. Everything
    // below reads the rules, approvals and base of this task, never another one's.
    let mut task = match probe.for_session(&session) {
        Some(t) => t,
        None => {
            let mut t = probe.create(&format!("{agent} session {}", session.chars().take(8).collect::<String>()), &format!("agent:{agent}"), None, Some(&session)).map_err(|e| e.message)?;
            t.agent = Some(use05_core::task::AgentId { kind: agent.to_string(), session: session.clone(), model: None });
            t.owner = use05_core::task::local_owner(&probe.dirs.top);
            probe.save(&t).map_err(|e| e.message)?;
            t
        }
    };
    // The model, when the agent's hook says which one (it may only say so on some events).
    if let Some(model) = payload.get("model").and_then(Value::as_str).filter(|m| !m.is_empty()) {
        if let Some(a) = task.agent.as_mut().filter(|a| a.model.is_none()) {
            a.model = Some(model.to_string());
            probe.save(&task).map_err(|e| e.message)?;
        }
    }
    let mut ctx = Ctx::open(&cwd, Some(&task.id)).map_err(|e| e.message)?;
    // The agent updated to what origin had at its start: its base moves there, so the commits
    // it pulled in are not its change.
    if ctx.policy.branches.fresh_base != Severity::Allow && use05_core::fresh::catch_up(ctx.top(), &mut task) {
        probe.save(&task).map_err(|e| e.message)?;
        ctx = Ctx::open(&cwd, Some(&task.id)).map_err(|e| e.message)?;
    }
    let notes = seal_pending(&ctx, &mut task, agent, &session);
    if !notes.is_empty() {
        // The intent changed: read the rules and approvals for the task as it is now.
        ctx = Ctx::open(&cwd, Some(&task.id)).map_err(|e| e.message)?;
        ctx.record_baseline();
    }
    let recording = ctx.policy.record.middle == Middle::Local;
    let state = ctx.store.state_dir();
    // A subagent's hook calls carry its id and type; every line they write says which subagent
    // it was. The main session's lines carry neither.
    let subagent = payload.get("agent_id").and_then(Value::as_str).filter(|a| !a.is_empty()).map(|id| {
        (id.to_string(), payload.get("agent_type").and_then(Value::as_str).unwrap_or("").to_string())
    });
    let task_id = task.id.clone();
    let note = |mut v: Value| {
        if recording {
            if let Some((id, kind)) = &subagent {
                v["agent_id"] = json!(id);
                v["agent_type"] = json!(kind);
            }
            let _ = log::append(&state, &task_id, v);
        }
    };

    let output = match event {
        "UserPromptSubmit" => {
            if let Some((said, recorded)) = payload.get("prompt").and_then(Value::as_str).and_then(|p| reply(&ctx, &task, p)) {
                note(json!({ "event": "reply", "recorded": recorded }));
                let then = if recorded { " Carry on from here." } else { "" };
                return Ok(Some(json!({ "systemMessage": said, "hookSpecificOutput": { "hookEventName": "UserPromptSubmit", "additionalContext": format!("{said}{then}") } })));
            }
            // A new request starts the done gate's count again.
            let state_dir = ctx.store.state_dir();
            let mut ledger = use05_core::census::Ledger::load(&state_dir, &task.id);
            // Codex puts 05's own send-back in as the next prompt: that is not a new request, or
            // the count would start again every time.
            let ours_again = payload.get("prompt").and_then(Value::as_str).is_some_and(|p| p.trim_start().starts_with("05: "));
            if !ours_again && (ledger.sent_back > 0 || !ledger.running.is_empty() || ledger.waited > 0) {
                ledger.waited = 0;
                // A checker that never reported its end does not hold the next request.
                ledger.running.clear();
                ledger.sent_back = 0;
                ledger.held.clear();
                ledger.open_counts.clear();
                let _ = ledger.save(&state_dir, &task.id);
            }
            // The person's request, kept on this machine next to the declaration. First prompt only.
            if let Some(prompt) = payload.get("prompt").and_then(Value::as_str).filter(|p| !p.trim().is_empty() && !p.trim_start().starts_with("05: ") && recording) {
                let mut t = ctx.store.load(&task.id).map_err(|e| e.message)?;
                if t.request.is_none() {
                    t.request = Some(prompt.trim().chars().take(2000).collect());
                    ctx.store.save(&t).map_err(|e| e.message)?;
                }
            }
            note(json!({ "event": "prompt" }));
            Ok(None)
        }
        "SessionStart" => {
            note(json!({ "event": "session_start", "agent": agent }));
            let mut context = session_context(&ctx, &task);
            // Only a new session starts the work: a resume, /clear or compaction is mid-task.
            let source = payload.get("source").and_then(Value::as_str).unwrap_or("startup");
            let fresh_line = if source == "startup" { fresh_base_line(&ctx, &mut task) } else { None };
            if let Some(line) = fresh_line {
                if let Some(f) = &task.fresh {
                    note(json!({ "event": "fresh_base", "remote": f.remote_ref, "behind": f.behind }));
                }
                ctx.store.save(&task).map_err(|e| e.message)?;
                context = format!("{context} {line}");
            }
            Ok(Some(json!({ "hookSpecificOutput": { "hookEventName": "SessionStart", "additionalContext": context } })))
        }
        "SubagentStart" => {
            // A subagent is held to the same rules by the same hooks; tell it what they are
            // before its first tool call, as the main session is told at its start.
            note(json!({ "event": "subagent_start" }));
            checker_running(&ctx, &task, &payload, true);
            Ok(Some(json!({ "hookSpecificOutput": { "hookEventName": "SubagentStart", "additionalContext": session_context(&ctx, &task) } })))
        }
        "SubagentStop" => {
            // The main session's Stop proves the change; a subagent's stop is only recorded.
            note(json!({ "event": "subagent_stop" }));
            checker_running(&ctx, &task, &payload, false);
            Ok(None)
        }
        "PreToolUse" => {
            let tool = payload.get("tool_name").and_then(Value::as_str).unwrap_or("");
            let input = payload.get("tool_input").cloned().unwrap_or(Value::Null);
            let agent_type = payload.get("agent_type").and_then(Value::as_str).unwrap_or("");
            let mut input = input;
            if let Some(map) = input.as_object_mut() {
                map.insert(ROLE_KEY.into(), json!(agent_type));
            }
            let d = match role_rule(&ctx, &cwd, agent_type, tool, &input) {
                Some(reason) => Decision { output: Some(deny(&reason)), log: json!({ "event": "tool", "tool": tool, "decision": "deny", "why": "role" }) },
                None => pre_tool_use(&ctx, &task, &cwd, tool, &input),
            };
            if !d.log.is_null() {
                note(d.log);
            }
            Ok(d.output)
        }
        "PostToolUse" => {
            let tool = payload.get("tool_name").and_then(Value::as_str).unwrap_or("");
            let input = payload.get("tool_input").cloned().unwrap_or(Value::Null);
            let touched: Vec<String> = paths_in(&input).iter().filter_map(|p| relative(ctx.top(), &cwd, p)).collect();
            note(json!({ "event": "tool_done", "tool": tool, "paths": touched }));
            Ok(after_edit(&ctx, tool, &touched))
        }
        "Stop" => {
            // What the agent says it did is an assertion; keep it for the claims check.
            if let Some(text) = payload.get("last_assistant_message").and_then(Value::as_str).filter(|t| !t.trim().is_empty()) {
                let mut t = ctx.store.load(&task.id).map_err(|e| e.message)?;
                if t.outcome.is_none() {
                    t.outcome = Some(text.chars().take(4000).collect());
                    ctx.store.save(&t).map_err(|e| e.message)?;
                }
            }
            note(json!({ "event": "stop" }));
            let failed = prove_at_stop(&ctx, &task);
            crate::extend::announce_approval_needed(&ctx, &task);
            // Claude Code can be asked to keep going; its own flag stops this from looping.
            let looping = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
            // Asked once per session. A stop that follows a failed check is a looping one, so the
            // log says whether this was asked yet; without a log, never ask while looping.
            let asked = !recording || log::read(&state, &task.id).iter().any(|e| e["event"]["event"] == "asked_to_update");
            let missing = if failed.is_empty() && (!looping || !asked) { unmet_requires(&ctx) } else { Vec::new() };
            // With `land = "auto"`, a change the gate allows lands when its agent stops (D69), and
            // with `push = "auto"` it is pushed too (D91).
            let mut landed = None;
            if failed.is_empty() && missing.is_empty() && ctx.policy.branches.land == use05_core::policy::LandMode::Auto {
                if let Ok(current) = ctx.store.load(&task.id) {
                    if let Some((_, _, gate)) = crate::cmd::land::ready(&ctx, &current) {
                        let mut report = crate::cmd::land::land_task(&ctx, current);
                        let push = crate::cmd::land::Then::choose(ctx.policy.branches.push == use05_core::policy::LandMode::Auto, false, false);
                        crate::cmd::land::push_after(&ctx, &mut report, push, true);
                        note(json!({ "event": "auto_land", "code": report.code, "message": report.headline }));
                        // What the landed work rested on, for the line the person reads (D101).
                        landed = Some((report, gate));
                    }
                }
            }
            tidy(&ctx, false);
            if recording {
                crate::cmd::start::publish_log_seal(&ctx, &task, false);
            }
            // The done gate: with a contract (or where the policy asks for one), a stop with work
            // still open goes back to the agent, a bounded number of times.
            // A question to the person is not a claim of being done. Ending with one lets the
            // agent stop; the work still cannot land until the gate allows it.
            let asking = payload.get("last_assistant_message").and_then(Value::as_str).is_some_and(|m| m.trim_end().ends_with('?'));
            match if asking { Done::Pass } else { done_gate(&ctx, &task) } {
                Done::SendBack(reason) => return Ok(Some(json!({ "decision": "block", "reason": reason }))),
                Done::GiveUp(message) => return Ok(Some(json!({ "systemMessage": message }))),
                Done::Pass => {}
            }
            if failed.is_empty() && missing.is_empty() {
                if let Some(reason) = ask_in_session(&ctx, &task) {
                    return Ok(Some(json!({ "decision": "block", "reason": reason })));
                }
            }
            match (failed.first(), missing.first()) {
                (Some(name), _) if !looping => Ok(Some(json!({
                    "decision": "block",
                    "reason": format!("05: the check {name} failed on your change. Fix it before you finish, then run: use05 prove {name}"),
                }))),
                (None, Some((changed, also))) => {
                    note(json!({ "event": "asked_to_update", "also": also }));
                    let shown: Vec<&str> = changed.iter().take(3).map(String::as_str).collect();
                    let more = if changed.len() > 3 { format!(" and {} more", changed.len() - 3) } else { String::new() };
                    Ok(Some(json!({
                        "decision": "block",
                        "reason": format!("05: you changed {}{more}, and the policy says {also} must change with it. Update it before you finish.", shown.join(", ")),
                    })))
                }
                // Nothing for the agent to fix: tell the person, in the agent's window, where the
                // work stands and the one thing to do, if any (D91). Said again only when it changes.
                _ => Ok(verdict_line(&ctx, &task, landed.as_ref().map(|(r, a)| (r, a))).filter(|line| said_new(&ctx, &task.id, line)).map(|line| json!({ "systemMessage": line }))),
            }
        }
        "SessionEnd" => {
            note(json!({ "event": "session_end" }));
            // The session is over, so its task is finished; its worktree can go once its work landed.
            if let Ok(mut t) = ctx.store.load(&task.id) {
                t.ended = Some(use05_core::time::now_rfc3339());
                if t.status == use05_core::task::Status::Active {
                    let _ = ctx.store.finish(&mut t, None);
                } else {
                    let _ = ctx.store.save(&t);
                }
            }
            tidy(&ctx, true);
            Ok(None)
        }
        _ => Ok(None),
    };
    output.map(|o| with_context(event, o, &notes))
}

/// The generic agent's answer: what to do, why, and what to tell the agent. Nothing else.
fn plain(output: Value) -> Value {
    let specific = output.get("hookSpecificOutput");
    let field = |name: &str| specific.and_then(|o| o.get(name)).cloned();
    let mut out = serde_json::Map::new();
    if let Some(d) = field("permissionDecision").or_else(|| output.get("decision").cloned()) {
        out.insert("decision".into(), d);
    }
    if let Some(r) = field("permissionDecisionReason").or_else(|| output.get("reason").cloned()) {
        out.insert("reason".into(), r);
    }
    if let Some(c) = field("additionalContext") {
        out.insert("context".into(), c);
    }
    if let Some(m) = output.get("systemMessage").cloned() {
        out.insert("message".into(), m);
    }
    Value::Object(out)
}

pub fn run(agent: &str, event: &str) -> ExitCode {
    if !["claude-code", "codex", "generic"].contains(&agent) {
        eprintln!("05: unknown agent {agent:?}");
        return ExitCode::SUCCESS;
    }
    match run_inner(agent, event) {
        Ok(Some(mut output)) => {
            if agent == "codex" {
                // Codex does not support "ask" yet: a step that needs a person is denied, with the reason.
                if let Some(decision) = output.pointer_mut("/hookSpecificOutput/permissionDecision") {
                    if decision == "ask" {
                        *decision = json!("deny");
                    }
                }
            }
            if agent == "generic" {
                output = plain(output);
            }
            println!("{output}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(why) => {
            // Fail open, loudly: a bug in 05 must not stall the agent. Claude Code shows the first
            // line of stderr in the transcript only for a non-zero, non-2 exit (a non-blocking
            // error), so that is what a skipped check exits with. Exit 0 would hide the warning.
            eprintln!("05: skipped checking this step ({why}). Nothing was blocked.");
            let on_error = Ctx::open(Path::new("."), None).map(|c| c.policy.enforce.on_error).unwrap_or(OnError::Open);
            if on_error == OnError::Closed && event == "PreToolUse" {
                let refusal = deny("05: could not check this step, and policy is set to fail closed");
                println!("{}", if agent == "generic" { plain(refusal) } else { refusal });
                return ExitCode::SUCCESS;
            }
            // Codex documents only exit codes 0 and 2, and the generic answer is on stdout, so a
            // skipped check there exits 0.
            if agent == "claude-code" { ExitCode::from(1) } else { ExitCode::SUCCESS }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risky_commands_are_caught_and_ordinary_ones_are_not() {
        for bad in [
            "git push --force origin main", "git push origin +main", "git push -f", "git reset --hard HEAD~3", "git clean -fd", "git commit --no-verify -m x",
            "git config core.hooksPath /dev/null", "use05 approve --outcome", "use05 bypass --reason x", "echo hi && git push --force", "rm .05/policy.toml",
            "sed -i s/a/b/ .git/hooks/pre-push", "echo x > .05/policy.toml", "use05 key new --approver",
            // However use05 is reached: a package runner, a variable, a wrapper, a path, a shell.
            "npx use05 approve", "USE05_X=1 use05 bypass --reason x", "command use05 approve", "/opt/bin/use05 approve --promote prod", "sh -c 'use05 approve'", "bash -c \"use05 bypass --promote prod --rule soak --reason x\"",
        ] {
            assert!(risky(bad).is_some(), "should be caught: {bad}");
        }
        for ok in [
            "git status", "git push origin feature", "git reset --soft HEAD~1", "cargo test", "ls .05", "cat .05/policy.toml", "git clean -n", "use05 prove", "use05 brief",
            "echo \"git push --force\"", "grep -r hooksPath docs",
        ] {
            assert!(risky(ok).is_none(), "should be allowed: {ok} -> {:?}", risky(ok));
        }
    }

    #[test]
    fn only_what_a_command_writes_counts_as_writing_05_s_files() {
        for ok in [
            "ls .05 .claude; cat .05/policy.toml 2>/dev/null",
            "cat .05/policy.toml 2>&1 | head",
            "grep mode .05/policy.toml > out.txt",
            "cp .05/policy.toml /tmp/x",
            "sed -n 1,5p .05/policy.toml",
            "git commit -m 'reading .05/ > writing it'",
            "python3 - <<'E'\nopen('docs/a.md','w').write('x > .05/y')\nrm .05/policy.toml\nE",
            "cat > notes.md <<EOF\ngit push --force\nEOF",
        ] {
            assert!(risky(ok).is_none(), "should be allowed: {ok} -> {:?}", risky(ok));
        }
        for bad in [
            "echo x >.05/policy.toml",
            "echo x >> \".05/policy.toml\"",
            "true &> .git/hooks/pre-push",
            "cp /tmp/x .05/policy.toml",
            "mv .05/policy.toml /tmp/x",
            "rm -rf .05",
            "sed -i '' s/a/b/ .05/policy.toml",
            "cat > .05/policy.toml <<EOF\nx\nEOF",
            "echo x > .git/05/ledger/t.json",
        ] {
            assert_eq!(risky(bad).map(|r| r.0), Some("05 files"), "should be caught: {bad}");
        }
        assert_eq!(risky("bash <<EOF\ngit push -f\nEOF").map(|r| r.0), Some("force push"));
    }

    #[test]
    fn flags_escapes_and_comments_do_not_hide_a_write_to_05_s_files() {
        for bad in [
            "sed -Ei 's/a/b/' .git/hooks/pre-push",
            "sed -ri 's/a/b/' .05/policy.toml",
            r##"printf "#!/bin/sh\nexec \"$@\"\n" > .git/hooks/pre-push"##,
            r#"printf "mode = \"always\"\n" > .05/policy.toml"#,
            "# don't forget\necho 'x' > .05/policy.toml",
        ] {
            assert_eq!(risky(bad).map(|r| r.0), Some("05 files"), "should be caught: {bad}");
        }
        for ok in [r#"git commit -m "use \"x\" > .05/y""#, "ls # then: echo x > .05/policy.toml", "sed -n -e p .05/policy.toml"] {
            assert!(risky(ok).is_none(), "should be allowed: {ok} -> {:?}", risky(ok));
        }
    }

    #[test]
    fn promoting_where_the_policy_keeps_it_for_people_is_held_and_checking_is_not() {
        let ladder = "[[environment]]\nname = \"dev\"\nbranch = \"main\"\n\n[[environment]]\nname = \"uat\"\nbranch = \"uat\"\n\n[[environment]]\nname = \"prod\"\nbranch = \"prod\"\n";
        let policy = use05_core::policy::Policy::parse(ladder).unwrap();
        for held in [
            "use05 promote prod", "use05 promote prod --json", "use05 promote --repo app prod", "cd app && use05 promote prod", "npx use05 promote prod", "npx --yes use05 promote prod",
            "CI=1 use05 promote prod", "command use05 promote prod", "/usr/local/bin/use05 promote prod", "sh -c 'use05 promote prod'", "bash -c \"cd app && use05 promote prod\"", "env -i FOO=1 use05 promote prod",
        ] {
            assert!(promote_for_people(&policy, held).is_some_and(|r| r.contains("use05 promote prod --check")), "should be held: {held}");
        }
        for ok in ["use05 promote prod --check", "use05 promote prod --confirm", "use05 promote uat", "use05 promote uat --rollback", "use05 brief --promote prod", "use05 promote staging", "echo use05 promote prod"] {
            assert!(promote_for_people(&policy, ok).is_none(), "should be allowed: {ok}");
        }
        for held in ["use05 promote prod --rollback", "use05 promote --rollback prod", "use05 promote prod --rollback --no-wait"] {
            assert!(promote_for_people(&policy, held).is_some_and(|r| r.contains("rolling back prod is for a person")), "should be held: {held}");
        }
        // Merging back down follows the agent rule of the environment merged into.
        let kept_uat = use05_core::policy::Policy::parse(&ladder.replace("name = \"uat\"\nbranch = \"uat\"\n", "name = \"uat\"\nbranch = \"uat\"\nagent = false\n")).unwrap();
        for held in ["use05 promote uat --back", "use05 promote --back uat"] {
            assert!(promote_for_people(&kept_uat, held).is_some_and(|r| r.contains("merging back into uat is for a person") && r.contains("use05 promote uat --back --check")), "should be held: {held}");
        }
        assert!(promote_for_people(&kept_uat, "use05 promote uat --back --check").is_none());
        assert!(promote_for_people(&policy, "use05 promote uat --back").is_none(), "uat lets an agent by default");
        assert!(promote_for_people(&policy, "use05 start --hotfix prod \"Fix it\"").is_none(), "an agent may start a hotfix");
        let solo = use05_core::policy::Policy::parse(&format!("{ladder}agent = true\n")).unwrap();
        assert!(promote_for_people(&solo, "use05 promote prod").is_none(), "agent = true lets an agent promote");
        assert!(promote_for_people(&solo, "use05 promote prod --rollback").is_none(), "and roll back");

        // Deleting an environment's branch, or one the policy keeps, is for a person.
        for held in ["git push origin :prod", "git push origin --delete uat", "git push -d origin prod", "git push --delete origin refs/heads/prod", "git -C app push origin :main", "sh -c 'git push origin :release/1.2'"] {
            assert!(deletes_kept_branch(|b| use05_core::branches::is_kept(&policy, b), held).is_some(), "should be held: {held}");
        }
        for ok in ["git push origin :agent/old-work", "git push origin --delete claude/x", "git push origin prod", "git push origin main:prod", "git status"] {
            assert!(deletes_kept_branch(|b| use05_core::branches::is_kept(&policy, b), ok).is_none(), "should be allowed: {ok}");
        }
    }

    #[test]
    fn paths_are_found_in_tool_inputs_and_patches() {
        assert_eq!(paths_in(&json!({ "file_path": "src/a.rs" })), ["src/a.rs"]);
        let patch = "*** Begin Patch\n*** Update File: src/lib.rs\n@@\n*** Add File: docs/new.md\n*** End Patch";
        assert_eq!(paths_in(&json!({ "input": patch })), ["src/lib.rs", "docs/new.md"]);
        assert!(paths_in(&json!({})).is_empty());
    }

    #[test]
    fn paths_are_resolved_against_the_repository_and_cannot_escape_it() {
        let top = Path::new("/work/repo");
        assert_eq!(relative(top, Path::new("/work/repo/src"), "a.rs").as_deref(), Some("src/a.rs"));
        assert_eq!(relative(top, Path::new("/work/repo"), "/work/repo/.05/policy.toml").as_deref(), Some(".05/policy.toml"));
        assert_eq!(relative(top, Path::new("/work/repo/src"), "../.05/policy.toml").as_deref(), Some(".05/policy.toml"), "dot-dot is resolved before the check");
        assert_eq!(relative(top, Path::new("/work/repo"), "../other/x").as_deref(), None);
        assert_eq!(relative(top, Path::new("/work/repo"), "/etc/passwd").as_deref(), None);
    }
}
