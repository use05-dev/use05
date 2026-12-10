//! What an agent may use: `use05 skills`, `use05 mcp` (with a proxy for connectors that talk
//! over stdio) and `use05 policy check`.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use use05_core::rules::{Actor, Verdict, action_for, skill_digest};
use use05_core::{log, task::Store};

use crate::ctx::Ctx;
use crate::report::{Report, Tone};

fn said(command: &'static str, headline: String, rows: Vec<(String, String)>) -> Report {
    let mut r = Report::error(command, "LISTED", headline, None, 0);
    r.outcome = "listed";
    r.tone = Tone::Info;
    r.rows = rows;
    r
}

fn failed(command: &'static str, code: &'static str, message: String) -> Report {
    Report::error(command, code, message, None, 6)
}

// ------------------------------------------------------------------------------ skills

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_tree(&entry.path(), &to.join(name))?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), to.join(name))?;
        }
    }
    Ok(())
}

/// Copy a skill into the project from a folder or a git URL, and pin what was copied. A person's:
/// they read it before it can be used.
pub fn skills_add(source: &str, rev: Option<&str>, repo: PathBuf) -> Report {
    let command = "skills";
    if use05_core::inbox::agent_session().is_some() || !use05_core::tty::has_tty() {
        return Report::error(command, "NEEDS_A_PERSON", "adding a skill is a person's: run it at a terminal".into(), None, 3);
    }
    let store = match Store::open(&repo) {
        Ok(s) => s,
        Err(e) => return Report::from_core(command, e),
    };
    let top = store.dirs.top.clone();
    let temp = std::env::temp_dir().join(format!("05-skill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    let from = if Path::new(source).is_dir() {
        PathBuf::from(source)
    } else {
        let cloned = Command::new("git").args(["clone", "--quiet", "--", source]).arg(&temp).status().is_ok_and(|s| s.success());
        let checked = cloned && rev.is_none_or(|r| !r.starts_with('-') && Command::new("git").arg("-C").arg(&temp).args(["checkout", "--quiet", r]).status().is_ok_and(|s| s.success()));
        if !checked {
            return failed(command, "SKILL_UNREACHABLE", format!("could not get {source}"));
        }
        temp.clone()
    };
    let tidy = || {
        let _ = std::fs::remove_dir_all(&temp);
    };
    if !from.join("SKILL.md").is_file() {
        tidy();
        return failed(command, "NOT_A_SKILL", "there is no SKILL.md there".into());
    }
    let name = std::fs::read_to_string(from.join("SKILL.md"))
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("name:").map(|n| n.trim().to_string())))
        .or_else(|| from.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        tidy();
        return failed(command, "SKILL_NAME", format!("{name:?} is not a name a skill folder can have"));
    }
    let to = top.join(".claude/skills").join(&name);
    if to.exists() {
        tidy();
        return failed(command, "SKILL_EXISTS", format!("there is a {name} skill already: remove .claude/skills/{name} first"));
    }
    if let Err(e) = copy_tree(&from, &to) {
        return failed(command, "IO_ERROR", format!("could not copy the skill: {e}"));
    }
    let _ = std::fs::remove_dir_all(&temp);
    let pin = skill_digest(&top, &name).unwrap_or_default();
    said(command, format!("added the {name} skill"), vec![
        ("folder".into(), format!(".claude/skills/{name} (read it before you commit it)")),
        ("pin it".into(), format!("use05 policy add skill '{{ name = \"{name}\", pin = \"{pin}\" }}'")),
    ])
}

pub fn skills_list(repo: PathBuf) -> Report {
    let ctx = match Ctx::open(&repo, None) {
        Ok(c) => c,
        Err(e) => return Report::from_core("skills", e),
    };
    let mut names: Vec<String> = std::fs::read_dir(ctx.top().join(".claude/skills")).into_iter().flatten().flatten().filter(|e| e.path().is_dir()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.extend(ctx.policy.skill.iter().map(|s| s.name.clone()));
    names.sort();
    names.dedup();
    let rows = names
        .iter()
        .map(|name| {
            let mut says = Vec::new();
            for rule in ctx.policy.skill.iter().filter(|s| &s.name == name) {
                if rule.forbidden {
                    says.push("forbidden".to_string());
                } else if !rule.when.is_empty() || !rule.classes.is_empty() {
                    let classes = rule.classes.iter().map(|c| c.word().to_string());
                    says.push(format!("required for {}", rule.when.iter().cloned().chain(classes).collect::<Vec<_>>().join(", ")));
                }
                if !rule.pin.is_empty() {
                    let same = skill_digest(ctx.top(), name).as_deref() == Some(rule.pin.as_str());
                    says.push(if same { "pinned".into() } else { "CHANGED since it was pinned".into() });
                }
            }
            (name.clone(), if says.is_empty() { "no rule".to_string() } else { says.join("; ") })
        })
        .collect();
    said("skills", format!("{} skill(s)", names.len()), rows)
}

// ------------------------------------------------------------------------------ connectors

/// The names of configured servers, never their settings, which can hold secrets.
fn servers(top: &Path) -> BTreeMap<String, &'static str> {
    let mut out = BTreeMap::new();
    let mut read = |path: PathBuf, pointer: &str, from: &'static str| {
        let value: Value = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        for name in value.pointer(pointer).and_then(Value::as_object).into_iter().flat_map(|m| m.keys()) {
            out.entry(name.clone()).or_insert(from);
        }
    };
    read(top.join(".mcp.json"), "/mcpServers", "this project");
    if let Some(home) = std::env::var_os("HOME") {
        read(PathBuf::from(home).join(".claude.json"), "/mcpServers", "your user settings");
    }
    out
}

fn calls(store: &Store) -> Vec<(String, String, String)> {
    let state = store.state_dir();
    let mut out = Vec::new();
    // A proxy outside any task records under its own name.
    let ids = store.list().into_iter().map(|t| t.id).chain(std::iter::once("proxy".to_string()));
    for id in ids {
        for entry in log::read(&state, &id) {
            let e = &entry["event"];
            if let Some(tool) = e["tool"].as_str().filter(|t| t.starts_with("mcp__")).filter(|_| e["event"] == "tool" || e["event"] == "proxy") {
                out.push((id.clone(), tool.to_string(), e["decision"].as_str().unwrap_or("allow").to_string()));
            }
        }
    }
    out
}

pub fn mcp_list(repo: PathBuf) -> Report {
    let ctx = match Ctx::open(&repo, None) {
        Ok(c) => c,
        Err(e) => return Report::from_core("mcp", e),
    };
    let used = calls(&ctx.store);
    let rows = servers(ctx.top())
        .into_iter()
        .map(|(name, from)| {
            let prefix = format!("mcp__{name}__");
            let mut says = vec![format!("from {from}"), format!("{} call(s) here", used.iter().filter(|c| c.1.starts_with(&prefix)).count())];
            for rule in ctx.policy.action.iter().filter(|r| r.tool.starts_with(&prefix) || r.tool == "mcp__*") {
                says.push(format!("{:?} {}", rule.decision, rule.tool).to_lowercase());
            }
            says.extend(ctx.policy.source.iter().filter(|s| s.mcp == name).map(|s| format!("the record for {}", s.holds)));
            (name, says.join("; "))
        })
        .collect::<Vec<_>>();
    said("mcp", format!("{} server(s) configured{}", rows.len(), if ctx.policy.mcp.ask_writes { "; a person is asked before tools that change things" } else { "" }), rows)
}

pub fn mcp_audit(repo: PathBuf) -> Report {
    let store = match Store::open(&repo) {
        Ok(s) => s,
        Err(e) => return Report::from_core("mcp", e),
    };
    let rows: Vec<(String, String)> = calls(&store).into_iter().map(|(task, tool, decision)| (decision, format!("{tool} (task {task})"))).collect();
    said("mcp", format!("{} connector call(s) recorded on this machine", rows.len()), rows)
}

/// Values of this process's environment that look like secrets, so they are not passed back to an
/// agent in a connector's answer.
fn secrets() -> Vec<String> {
    std::env::vars()
        .filter(|(k, v)| v.len() >= 8 && ["TOKEN", "SECRET", "KEY", "PASSWORD", "PASS", "CREDENTIAL"].iter().any(|w| k.to_ascii_uppercase().contains(w)))
        .map(|(_, v)| v)
        .collect()
}

fn redact(line: &str, secrets: &[String]) -> String {
    secrets.iter().fold(line.to_string(), |out, secret| out.replace(secret, "[redacted]"))
}

/// Stand between an agent and a stdio connector: apply the policy's rules to each tool call,
/// limit how fast calls come, record them, and keep this machine's secrets out of the answers.
pub fn proxy(name: &str, command: &[String], repo: PathBuf) -> std::process::ExitCode {
    let fail = |why: String| {
        eprintln!("05: {why}");
        std::process::ExitCode::from(4)
    };
    let Ok(ctx) = Ctx::open(&repo, None) else { return fail("this is not a repository 05 can read".into()) };
    let Some((program, args)) = command.split_first() else { return fail("say the connector's command after --".into()) };
    let child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
    let Ok(mut child) = child else { return fail(format!("could not start {program}")) };
    let (Some(mut server_in), Some(server_out)) = (child.stdin.take(), child.stdout.take()) else { return fail("no pipes to the connector".into()) };
    let hidden = secrets();
    let answers = std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(server_out);
        let mut bytes = Vec::new();
        while reader.read_until(b'\n', &mut bytes).is_ok_and(|n| n > 0) {
            let line = String::from_utf8_lossy(&bytes);
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{}", redact(line.trim_end_matches(['\r', '\n']), &hidden));
            let _ = out.flush();
            bytes.clear();
        }
    });
    let state = ctx.store.state_dir();
    let task = ctx.task.as_ref().map(|t| t.id.clone()).unwrap_or_else(|| "proxy".to_string());
    let class = ctx.task.as_ref().and_then(|t| t.intent.as_ref()).and_then(|c| c.class);
    let mut recent: Vec<std::time::Instant> = Vec::new();
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let message: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        // A batch is several requests: every call in it is judged, and one refusal holds it all.
        let requests: Vec<&Value> = match &message {
            Value::Array(list) => list.iter().collect(),
            one => vec![one],
        };
        let mut refusals = Vec::new();
        for request in requests.iter().filter(|r| r["method"] == "tools/call") {
            let tool = format!("mcp__{name}__{}", request["params"]["name"].as_str().unwrap_or(""));
            recent.retain(|t| t.elapsed().as_secs() < 60);
            let limit = ctx.policy.mcp.per_minute as usize;
            // Nobody can be asked from here, so what needs a person is refused with why.
            let refused = if limit > 0 && recent.len() >= limit {
                Some(format!("more than {limit} calls a minute"))
            } else {
                action_for(&ctx.policy, &tool, None, Actor { role: "", class }).and_then(|r| match r.decision {
                    Verdict::Deny => Some(format!("not done by agents here: {}", r.why)),
                    Verdict::Ask => Some(format!("a person decides this: {}", r.why)),
                    Verdict::Log => None,
                })
            };
            let _ = log::append(&state, &task, json!({ "event": "proxy", "tool": tool, "decision": if refused.is_some() { "deny" } else { "allow" } }));
            match refused {
                Some(why) => refusals.push((request["id"].clone(), why)),
                None => recent.push(std::time::Instant::now()),
            }
        }
        if !refusals.is_empty() {
            let mut out = std::io::stdout().lock();
            for (id, why) in refusals {
                let _ = writeln!(out, "{}", json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32001, "message": format!("05: {why}") } }));
            }
            let _ = out.flush();
            continue;
        }
        if writeln!(server_in, "{line}").and_then(|()| server_in.flush()).is_err() {
            break;
        }
    }
    drop(server_in);
    let _ = child.wait();
    let _ = answers.join();
    std::process::ExitCode::SUCCESS
}

// ------------------------------------------------------------------------------ policy check

/// What the policy says of one action: a command, a tool name or a file.
pub fn check(action: &str, repo: PathBuf) -> Report {
    let ctx = match Ctx::open(&repo, None) {
        Ok(c) => c,
        Err(e) => return Report::from_core("policy", e),
    };
    let rules = &ctx.policy.protect;
    let (verdict, why): (&str, String) = if let Some((rule, reason)) = crate::cmd::hook::refused(action) {
        ("deny", format!("{rule}: {reason}"))
    } else if let Some(r) = action_for(&ctx.policy, action, Some(action), Actor::default()) {
        let word = match r.decision {
            Verdict::Deny => "deny",
            Verdict::Ask => "ask",
            Verdict::Log => "auto-log",
        };
        (word, r.why.clone())
    } else if rules.is_locked(action) {
        ("deny", "a locked path".into())
    } else if action.starts_with(".05/") || ctx.policy.protect.paths.iter().any(|p| use05_core::glob::matches(p, action)) {
        ("ask", "a protected path: the change waits for a person".into())
    } else {
        ("auto", "no rule applies".into())
    };
    let mut report = said("policy", format!("{verdict}: {why}"), Vec::new());
    report.details = json!({ "action": action, "verdict": verdict, "why": why });
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_from_the_environment_is_not_passed_back() {
        assert_eq!(redact("token is s3cr3tvalue1 ok", &["s3cr3tvalue1".to_string()]), "token is [redacted] ok");
    }
}
