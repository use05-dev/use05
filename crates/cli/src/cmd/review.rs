//! `use05 review`: a checking role's sign-off, or its block, of one exact tree. It can hold work
//! back; it never passes it, since every deterministic rule still applies (D105). The agent hooks
//! let only the matching subagent run it, so the agent that did the work does not grade it.

use std::path::PathBuf;

use serde_json::json;
use use05_core::census::{Ledger, Review};

use crate::ctx::Ctx;
use crate::report::{Report, Tone};

pub const ROLES: [&str; 2] = ["verifier", "reviewer"];

fn known(role: &str) -> bool {
    ROLES.contains(&role) || use05_core::policy::SPECIALISTS.contains(&role)
}

pub fn run(role: &str, pass: bool, note: &str, analysis: bool, repo: PathBuf) -> Report {
    let error = |code: &'static str, message: String| Report::error("review", code, message, None, 6);
    if !known(role) {
        return error("ROLE_UNKNOWN", format!("--as is one of: {}, {}", ROLES.join(", "), use05_core::policy::SPECIALISTS.join(", ")));
    }
    if note.trim().is_empty() {
        return error("NOTE_REQUIRED", "say what you looked at and saw: --note \"<evidence>\"".into());
    }
    let ctx = match Ctx::open(&repo, None) {
        Ok(c) => c,
        Err(e) => return Report::from_core("review", e),
    };
    let Some(task) = ctx.task.as_ref() else { return error("NO_TASK", "there is no task here to sign off".into()) };
    let tree = match ctx.target(None) {
        Ok(t) => t.oid,
        Err(e) => return Report::from_core("review", e),
    };
    let state = ctx.store.state_dir();
    let mut ledger = Ledger::load(&state, &task.id);
    if analysis {
        let path = task.intent.as_ref().map(|c| c.analysis.clone()).unwrap_or_default();
        let Some(text) = (!path.is_empty()).then(|| std::fs::read(ctx.top().join(&path)).ok()).flatten() else { return error("ANALYSIS_MISSING", "this task has no analysis to review".into()) };
        ledger.analysis_ok = if pass { use05_core::census::reply_code(&String::from_utf8_lossy(&text), "analysis") } else { String::new() };
        if let Err(e) = ledger.save(&state, &task.id) {
            return Report::from_core("review", e);
        }
        let mut report = Report::error("review", "REVIEWED", format!("the analysis is {}", if pass { "passed: the work may start" } else { "sent back" }), None, 0);
        report.outcome = if pass { "passed" } else { "blocked" };
        report.tone = Tone::Info;
        return report;
    }
    ledger.reviews.push(Review { role: role.to_string(), tree: tree.clone(), pass, note: note.trim().chars().take(2000).collect() });
    if let Err(e) = ledger.save(&state, &task.id) {
        return Report::from_core("review", e);
    }
    let word = if pass { "signed off" } else { "blocked" };
    let mut report = Report::error("review", "REVIEWED", format!("the {role} {word} this tree"), None, 0);
    report.outcome = if pass { "passed" } else { "blocked" };
    report.tone = Tone::Info;
    report.details = json!({ "role": role, "tree": tree, "pass": pass });
    report
}
