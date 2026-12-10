//! The task contract: what kind of task this is, and what has to be shown before it counts as
//! done. It is part of the intent card; every field is optional, so a card without them keeps its
//! digest and is held to nothing here.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TaskClass {
    Feature,
    Bugfix,
    Refactor,
    AuditFix,
    BehaviorChange,
    Perf,
    Infra,
    Small,
}

impl TaskClass {
    pub const ALL: [(&'static str, TaskClass); 8] = [
        ("feature", TaskClass::Feature),
        ("bugfix", TaskClass::Bugfix),
        ("refactor", TaskClass::Refactor),
        ("audit-fix", TaskClass::AuditFix),
        ("behavior-change", TaskClass::BehaviorChange),
        ("perf", TaskClass::Perf),
        ("infra", TaskClass::Infra),
        ("small", TaskClass::Small),
    ];

    pub fn parse(word: &str) -> Option<TaskClass> {
        TaskClass::ALL.iter().find(|(w, _)| *w == word).map(|(_, c)| *c)
    }

    pub fn word(self) -> &'static str {
        TaskClass::ALL.iter().find(|(_, c)| *c == self).map(|(w, _)| *w).unwrap_or("feature")
    }

    /// At least one acceptance criterion has to be declared.
    pub fn needs_criteria(self) -> bool {
        matches!(self, TaskClass::Feature) || self.needs_baseline()
    }

    /// A criterion has to have failed before the change: otherwise it shows nothing about it.
    pub fn needs_baseline(self) -> bool {
        matches!(self, TaskClass::Bugfix | TaskClass::BehaviorChange | TaskClass::Perf)
    }

    /// A written analysis of the whole has to be part of the change.
    pub fn needs_analysis(self) -> bool {
        matches!(self, TaskClass::AuditFix | TaskClass::Perf)
    }

    /// Where the policy has inventories, these account for one: what is optimised or changed in
    /// behaviour is listed first, not remembered.
    pub fn takes_census(self) -> bool {
        matches!(self, TaskClass::AuditFix | TaskClass::Perf | TaskClass::BehaviorChange)
    }

    /// An inventory of what is in scope has to be declared.
    pub fn needs_census(self) -> bool {
        self == TaskClass::AuditFix
    }
}

/// One acceptance criterion: a command that passes only when the behaviour asked for is there.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Criterion {
    pub id: String,
    /// What it shows, in words.
    pub check: String,
    pub run: Vec<String>,
    /// Files that have to exist as proof: a screenshot, a trace, a measurement.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
}
