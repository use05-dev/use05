//! What a task asks and learns as it goes: questions that wait for a person while the rest goes
//! on, the project's memory, and the handoff another session starts from.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// A decision only a person can make. The work it blocks waits; everything else goes on.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Question {
    pub id: u32,
    pub text: String,
    /// What the agent would do, so one word answers it.
    pub recommend: String,
    /// Census items, as `census: item`, that wait on the answer.
    pub blocks: Vec<String>,
    pub answer: Option<String>,
}

/// Stable facts about the project, committed with it and reviewed in diffs.
pub const MEMORY: &str = "05-MEMORY.md";
/// How many of the newest facts a session is told.
const TOLD: usize = 30;

pub fn remember(top: &Path, fact: &str) -> Result<()> {
    let fact = fact.split_whitespace().collect::<Vec<_>>().join(" ");
    if fact.is_empty() {
        return Err(Error::new("MEMORY_EMPTY", "say what to remember"));
    }
    let path = top.join(MEMORY);
    let mut text = std::fs::read_to_string(&path).unwrap_or_else(|_| "# Project memory\n\nStable facts for agents working here. Added with `use05 memory add`; reviewed like any change.\n\n".to_string());
    let line = format!("- {fact}\n");
    if !text.contains(&line) {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&line);
        std::fs::write(&path, text).map_err(|e| Error::io("writing the project memory", e))?;
    }
    Ok(())
}

pub fn recall(top: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(top.join(MEMORY)).unwrap_or_default();
    let facts: Vec<String> = text.lines().filter_map(|l| l.strip_prefix("- ")).map(str::to_string).collect();
    facts[facts.len().saturating_sub(TOLD)..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fact_is_kept_once_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        remember(dir.path(), "the API is  at /api").unwrap();
        remember(dir.path(), "the API is at /api").unwrap();
        remember(dir.path(), "tests need Node 22").unwrap();
        assert_eq!(recall(dir.path()), ["the API is at /api", "tests need Node 22"]);
        assert!(remember(dir.path(), "  ").is_err());
    }
}
