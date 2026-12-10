//! `use05 census`: what a task must cover, listed by a tool, and ticked off in the ledger.

use std::path::PathBuf;

use serde_json::json;
use use05_core::census::{CensusDef, Ledger, Mark, items};

use crate::ctx::Ctx;
use crate::report::{Report, Tone};

pub enum Action {
    List { name: Option<String> },
    Start { name: String, items: Vec<String> },
    Done { name: String, items: Vec<String>, by: String },
    Exempt { name: String, items: Vec<String>, reason: String },
}

fn report(outcome: &'static str, code: &'static str, headline: String, rows: Vec<(String, String)>, details: serde_json::Value) -> Report {
    let mut r = Report::error("census", code, headline, None, 0);
    r.outcome = outcome;
    r.tone = Tone::Info;
    r.rows = rows;
    r.details = details;
    r
}

fn error(code: &'static str, message: String) -> Report {
    Report::error("census", code, message, None, 6)
}

pub fn run(action: Action, repo: PathBuf) -> Report {
    let ctx = match Ctx::open(&repo, None) {
        Ok(c) => c,
        Err(e) => return Report::from_core("census", e),
    };
    let card = ctx.task.as_ref().and_then(|t| t.intent.as_ref());
    let defined = || ctx.policy.census.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ");
    let find = |name: &str| -> Option<&CensusDef> { ctx.policy.census.iter().find(|c| c.name == name) };
    let undefined = |name: &str| error("CENSUS_UNDEFINED", format!("the policy defines no census named {name:?}; it defines: {}", defined()));
    let tree = match ctx.target(None) {
        Ok(t) => t.oid,
        Err(e) => return Report::from_core("census", e),
    };
    let state = ctx.store.state_dir();
    let mut ledger = ctx.task.as_ref().map(|t| Ledger::load(&state, &t.id)).unwrap_or_default();

    let (name, wanted, mark, note) = match action {
        Action::List { name } => {
            let names: Vec<String> = match name {
                Some(n) => vec![n],
                None => card.map(|c| c.census.clone()).filter(|c| !c.is_empty()).unwrap_or_else(|| ctx.policy.census.iter().map(|c| c.name.clone()).collect()),
            };
            let mut rows = Vec::new();
            let mut details = serde_json::Map::new();
            let mut open_total = 0;
            for n in &names {
                let Some(def) = find(n) else { return undefined(n) };
                let found = match items(ctx.top(), &tree, def, &ctx.policy.rule) {
                    Ok(f) => f,
                    Err(e) => return Report::from_core("census", e),
                };
                let (open, exempt) = ledger.split(def, &found);
                open_total += open.len();
                for item in &found {
                    let started = ledger.census.get(n).and_then(|m| m.get(item)).is_some_and(|e| e.mark == Mark::InProgress);
                    let status = if open.contains(&item.as_str()) {
                        if started { "in progress" } else { "open" }
                    } else if exempt.iter().any(|(i, _)| i == item) {
                        "exempt"
                    } else {
                        "done"
                    };
                    rows.push((status.to_string(), format!("{n}: {item}")));
                }
                details.insert(n.clone(), json!({ "items": found.len(), "open": open, "exempt": exempt }));
            }
            return report("listed", "CENSUS", format!("{} item(s), {open_total} open", rows.len()), rows, json!({ "census": details }));
        }
        Action::Start { name, items } => (name, items, Mark::InProgress, "being worked on".to_string()),
        Action::Done { name, items, by } => {
            if find(&name).is_some_and(|d| d.is_scanner()) {
                return error("CENSUS_IS_SCANNER", format!("{name:?} is a scanner: fix what it lists and the item goes; nobody marks it done"));
            }
            // Only what the gate will ask to see pass.
            let known = ctx.policy.required_checks().any(|c| c.name == by) || card.is_some_and(|c| c.acceptance.contains(&by) || c.criteria.iter().any(|x| x.id == by));
            if !known {
                return error("CHECK_UNDEFINED", format!("--by names a required check, or a check or criterion of this task; {by:?} is not one"));
            }
            (name, items, Mark::Done, by)
        }
        Action::Exempt { name, items, reason } => {
            if reason.trim().is_empty() {
                return error("REASON_REQUIRED", "say why the item is exempt".into());
            }
            (name, items, Mark::Exempt, reason)
        }
    };
    let Some(task) = ctx.task.as_ref() else { return error("NO_TASK", "there is no task here; declare one with use05 start".into()) };
    let Some(def) = find(&name) else { return undefined(&name) };
    let found = match items(ctx.top(), &tree, def, &ctx.policy.rule) {
        Ok(f) => f,
        Err(e) => return Report::from_core("census", e),
    };
    if let Some(unknown) = wanted.iter().find(|w| !found.contains(w)) {
        return error("ITEM_UNKNOWN", format!("the census {name:?} lists no item {unknown:?}"));
    }
    for item in &wanted {
        ledger.mark(&name, item, mark, &note);
    }
    if let Err(e) = ledger.save(&state, &task.id) {
        return Report::from_core("census", e);
    }
    let word = match mark {
        Mark::Done => "done",
        Mark::Exempt => "exempt",
        Mark::InProgress => "in progress",
    };
    report("marked", "CENSUS_MARKED", format!("{} item(s) marked {word}", wanted.len()), Vec::new(), json!({ "census": name, "items": wanted, "mark": word }))
}
