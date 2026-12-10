//! `use05 doctor --stats`: what 05 held back here, counted from this machine's records, so a rule
//! that blocks good work can be seen and changed.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};
use use05_core::{log, task::Store};

use crate::report::{Report, Tone};

pub fn run(repo: &Path) -> Report {
    let store = match Store::open(repo) {
        Ok(s) => s,
        Err(e) => return Report::from_core("doctor", e),
    };
    let state = store.state_dir();
    let (mut sent_back, mut gave_up, mut refused, mut asked, mut connectors) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut open: BTreeMap<String, u64> = BTreeMap::new();
    let mut why: BTreeMap<String, u64> = BTreeMap::new();
    let tasks = store.list();
    let mut first_pass = 0u64;
    let mut by_class: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for task in &tasks {
        if task.finished.is_some() && !log::read(&state, &task.id).iter().any(|e| e["event"]["event"] == "sent_back") {
            first_pass += 1;
        }
        let class = task.intent.as_ref().and_then(|c| c.class).map_or("no class", |c| c.word());
        let end = task.finished.as_deref().and_then(use05_core::time::parse_rfc3339);
        let start = use05_core::time::parse_rfc3339(&task.created);
        let entry = by_class.entry(class.to_string()).or_default();
        entry.0 += 1;
        entry.1 += end.zip(start).map_or(0, |(e, s)| e.saturating_sub(s) / 60);
        for entry in log::read(&state, &task.id) {
            let event = &entry["event"];
            let mut count_codes = || {
                for code in event["codes"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    *open.entry(code.to_string()).or_default() += 1;
                }
            };
            match event["event"].as_str() {
                Some("sent_back") => {
                    sent_back += 1;
                    count_codes();
                }
                Some("gave_up") => gave_up += 1,
                Some("tool") => {
                    connectors += u64::from(event["tool"].as_str().is_some_and(|t| t.starts_with("mcp__")));
                    match event["decision"].as_str() {
                        Some("deny") => refused += 1,
                        Some("ask") => asked += 1,
                        _ => continue,
                    }
                    *why.entry(event["why"].as_str().unwrap_or("other").to_string()).or_default() += 1;
                }
                _ => {}
            }
        }
    }
    let mut rows = vec![
        ("tasks".to_string(), tasks.len().to_string()),
        ("done gate".to_string(), format!("sent back {sent_back}, gave up {gave_up}")),
        ("first time".to_string(), format!("{first_pass} task(s) finished without being sent back")),
        ("actions".to_string(), format!("refused {refused}, asked {asked}, connector calls {connectors}")),
    ];
    let most = |map: &BTreeMap<String, u64>| {
        let mut list: Vec<(&String, &u64)> = map.iter().collect();
        list.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        list.into_iter().map(|(k, n)| (k.clone(), *n)).collect::<Vec<_>>()
    };
    rows.extend(most(&open).iter().take(10).map(|(code, n)| ("held on".to_string(), format!("{code} ({n})"))));
    rows.extend(most(&why).iter().take(10).map(|(rule, n)| ("refused for".to_string(), format!("{rule} ({n})"))));
    rows.extend(by_class.iter().map(|(class, (n, minutes))| ("class".to_string(), format!("{class}: {n} task(s), {minutes} minute(s) to finish"))));
    let mut report = Report::error("doctor", "STATS", "What 05 held back here".to_string(), None, 0);
    report.outcome = "listed";
    report.tone = Tone::Info;
    report.rows = rows;
    report.details = json!({ "tasks": tasks.len(), "sent_back": sent_back, "gave_up": gave_up, "refused": refused, "asked": asked, "connector_calls": connectors, "held_on": open, "refused_for": why });
    report
}
