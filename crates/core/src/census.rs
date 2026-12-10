//! A census is a tool-made inventory of what is in scope, so that coverage is never what an agent
//! remembers. The ledger says, per item, whether it was done or is exempt. It is kept on this
//! machine with the task; CI does not see it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::rules::ContentRule;
use crate::{git, glob};

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct CensusDef {
    pub name: String,
    /// A command that prints one item per line.
    pub run: Vec<String>,
    /// Or: the files matching these patterns.
    pub files: Vec<String>,
    /// The command lists what is wrong, not what exists: done means it prints nothing.
    pub findings: bool,
    /// Or: every line breaking this `[[rule]]`, wherever it is. A scanner.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rule: String,
}

impl CensusDef {
    pub fn is_scanner(&self) -> bool {
        self.findings || !self.rule.is_empty()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mark {
    Done,
    Exempt,
    /// Being worked on: still open.
    InProgress,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub mark: Mark,
    /// For done, the check that covers it; for exempt, why.
    pub note: String,
}

/// A person's approve or reject, typed in the agent session, for one tree under one policy.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub tree: String,
    pub policy: String,
    pub approve: bool,
    pub said: String,
    pub at: u64,
}

/// What a reply has to quote, so that it is for what the person was shown and nothing later.
pub fn reply_code(tree: &str, policy_sha256: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(format!("{tree}\n{policy_sha256}").as_bytes()))[..6].to_string()
}

/// A checking role's sign-off or block of one tree.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Review {
    pub role: String,
    pub tree: String,
    pub pass: bool,
    pub note: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Ledger {
    /// How often the done gate has sent the agent back.
    pub sent_back: u32,
    pub reviews: Vec<Review>,
    /// Skills the agent used in this task.
    pub skills: Vec<String>,
    /// The reply code the agent was last told to ask the person for.
    pub asked: String,
    /// What the person replied in the session.
    pub replies: Vec<Reply>,
    /// Decisions waiting for a person, and their answers.
    pub questions: Vec<crate::work::Question>,
    /// How often each finding has held the agent, and how many were open each time.
    pub held: BTreeMap<String, u32>,
    pub open_counts: Vec<usize>,
    /// The digest of the analysis a reviewer passed.
    pub analysis_ok: String,
    /// Every item each census has ever listed for this task, so that one removed still has to be
    /// accounted for.
    pub baseline: BTreeMap<String, Vec<String>>,
    /// Checking subagents that have started and not finished.
    pub running: Vec<String>,
    /// Stops let through while one was running.
    pub waited: u32,
    pub census: BTreeMap<String, BTreeMap<String, Entry>>,
}

fn ledger_path(state: &Path, task: &str) -> PathBuf {
    state.join("ledger").join(format!("{task}.json"))
}

impl Ledger {
    pub fn load(state: &Path, task: &str) -> Ledger {
        std::fs::read(ledger_path(state, task)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, state: &Path, task: &str) -> Result<()> {
        let path = ledger_path(state, task);
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(path.parent().unwrap_or(state))?;
            std::fs::write(&path, serde_json::to_vec_pretty(self).unwrap_or_default())
        };
        write().map_err(|e| Error::new("LEDGER_UNWRITABLE", format!("cannot write {}: {e}", path.display())))
    }

    pub fn mark(&mut self, census: &str, item: &str, mark: Mark, note: &str) {
        self.census.entry(census.to_string()).or_default().insert(item.to_string(), Entry { mark, note: note.to_string() });
    }

    /// Of `items`: those still open, and those exempt with their reason.
    pub fn split<'a>(&self, def: &CensusDef, items: &'a [String]) -> (Vec<&'a str>, Vec<(&'a str, &str)>) {
        let marked = self.census.get(&def.name);
        let (mut open, mut exempt) = (Vec::new(), Vec::new());
        for item in items {
            match marked.and_then(|m| m.get(item)) {
                Some(Entry { mark: Mark::Exempt, note }) => exempt.push((item.as_str(), note.as_str())),
                // A scanner that still reports an item does not take anyone's word that it is fixed.
                Some(Entry { mark: Mark::Done, .. }) if !def.is_scanner() => {}
                _ => open.push(item.as_str()),
            }
        }
        (open, exempt)
    }
}

/// The items there are now: from the files of `tree`, or from the command run in `top`.
pub fn items(top: &Path, tree: &str, def: &CensusDef, rules: &[ContentRule]) -> Result<Vec<String>> {
    let mut out: Vec<String> = if !def.rule.is_empty() {
        breaking(top, tree, def, rules)?
    } else if !def.files.is_empty() {
        git::files(top, tree)?.into_iter().filter(|f| def.files.iter().any(|p| glob::matches(p, f))).collect()
    } else {
        let failed = |why: String| Error::new("CENSUS_FAILED", format!("the census {:?} could not be taken: {why}", def.name));
        let (program, args) = def.run.split_first().ok_or_else(|| failed("it has neither `run` nor `files`".into()))?;
        let ran = bounded(Command::new(program).args(args).current_dir(top), CENSUS_SECS).map_err(failed)?;
        let lines: Vec<String> = String::from_utf8_lossy(&ran.stdout).lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect();
        // Scanners exit non-zero when they find something, and grep and rg exit 1, silently, when
        // there is nothing to find. Any other failure that lists nothing is not "none".
        let nothing_found = ran.status.code() == Some(1) && ran.stderr.is_empty();
        if !ran.status.success() && !nothing_found && lines.is_empty() {
            return Err(failed(format!("`{}` failed and listed nothing", def.run.join(" "))));
        }
        lines
    };
    out.sort();
    out.dedup();
    Ok(out)
}

/// A census is taken inside hooks, which must not hang.
const CENSUS_SECS: u64 = 60;

fn bounded(command: &mut Command, secs: u64) -> std::result::Result<std::process::Output, String> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    fn drain(pipe: Option<impl Read + Send + 'static>) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut out);
            }
            let _ = send.send(out);
        });
        receive
    }
    let (out, err) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if started.elapsed().as_secs() >= secs {
            let _ = child.kill();
            let _ = child.wait();
            // Its children may still hold the pipes, so they are not waited for.
            return Err(format!("it did not finish within {secs} seconds"));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // Something it started may still hold the pipe open: that is not waited for.
    let wait = std::time::Duration::from_secs(5);
    let stdout = out.recv_timeout(wait).map_err(|_| "it left a process running that holds its output".to_string())?;
    Ok(std::process::Output { status, stdout, stderr: err.recv_timeout(wait).unwrap_or_default() })
}

/// Every line of the tree that breaks the census's rule, as `path: line`. The line number is left
/// out so that an exemption holds when the file around it changes.
fn breaking(top: &Path, tree: &str, def: &CensusDef, rules: &[ContentRule]) -> Result<Vec<String>> {
    let found = rules.iter().find(|r| r.name == def.rule).and_then(|r| r.regex().map(|re| (r, re)));
    let (rule, re) = found.ok_or_else(|| Error::new("CENSUS_FAILED", format!("the census {:?} names the rule {:?}, which is not defined", def.name, def.rule)))?;
    let mut out = Vec::new();
    for path in git::files(top, tree)?.into_iter().filter(|f| rule.covers(f)) {
        let Some(blob) = git::blob_at(top, tree, &path) else { continue };
        let text = String::from_utf8_lossy(&blob);
        out.extend(text.lines().filter(|l| re.is_match(l)).map(|l| format!("{path}: {}", l.trim())));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(findings: bool) -> CensusDef {
        CensusDef { name: "ui".into(), findings, ..CensusDef::default() }
    }

    #[test]
    fn an_item_is_open_until_marked_and_a_new_one_reopens() {
        let mut ledger = Ledger::default();
        let items: Vec<String> = vec!["a".into(), "b".into()];
        assert_eq!(ledger.split(&def(false), &items).0, ["a", "b"]);
        ledger.mark("ui", "a", Mark::Done, "test");
        ledger.mark("ui", "b", Mark::Exempt, "vendored");
        assert_eq!(ledger.split(&def(false), &items), (vec![], vec![("b", "vendored")]));
        let more: Vec<String> = vec!["a".into(), "b".into(), "c".into()];
        assert_eq!(ledger.split(&def(false), &more).0, ["c"]);
    }

    #[test]
    fn a_finding_stays_open_however_it_was_marked_unless_exempt() {
        let mut ledger = Ledger::default();
        ledger.mark("ui", "a", Mark::Done, "test");
        let items: Vec<String> = vec!["a".into()];
        assert_eq!(ledger.split(&def(true), &items).0, ["a"]);
    }

    #[test]
    fn a_scanner_that_fails_and_lists_nothing_is_an_error_not_an_empty_list() {
        let dir = std::env::temp_dir();
        let broken = CensusDef { name: "x".into(), run: vec!["sh".into(), "-c".into(), "exit 2".into()], ..CensusDef::default() };
        assert_eq!(items(&dir, "HEAD", &broken, &[]).unwrap_err().code, "CENSUS_FAILED");
        // grep and rg exit 1 when there is nothing to find.
        let none = CensusDef { name: "x".into(), run: vec!["sh".into(), "-c".into(), "exit 1".into()], findings: true, ..CensusDef::default() };
        assert!(items(&dir, "HEAD", &none, &[]).unwrap().is_empty());
        let said = CensusDef { name: "x".into(), run: vec!["sh".into(), "-c".into(), "echo no such directory >&2; exit 1".into()], ..CensusDef::default() };
        assert_eq!(items(&dir, "HEAD", &said, &[]).unwrap_err().code, "CENSUS_FAILED");
        let found = CensusDef { name: "x".into(), run: vec!["sh".into(), "-c".into(), "echo b; echo a; echo a; exit 1".into()], ..CensusDef::default() };
        assert_eq!(items(&dir, "HEAD", &found, &[]).unwrap(), ["a", "b"]);
    }
}
