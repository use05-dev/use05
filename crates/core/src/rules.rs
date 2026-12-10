//! The project's own rules: lines that may not be added, actions an agent may not take, skills it
//! has to use, how migrations are changed, and what a change has to bring with it. All of it is
//! deterministic, and all of it is read from the policy, which the agent does not write.

use std::path::Path;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::contract::TaskClass;
use crate::error::{Error, Result};
use crate::gate::{Effect, Finding};
use crate::git::{self, Change};
use crate::policy::{Policy, Severity};
use crate::weakening::{Class, classify};
use crate::{glob, shrink};

/// `[[rule]]`: a line no change may add to these files.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ContentRule {
    pub name: String,
    pub files: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<String>,
    /// A regular expression, matched against one line.
    pub pattern: String,
    /// What to do instead; said to the agent.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
    pub severity: Severity,
}

impl Default for ContentRule {
    fn default() -> Self {
        ContentRule { name: String::new(), files: Vec::new(), except: Vec::new(), pattern: String::new(), why: String::new(), severity: Severity::Deny }
    }
}

impl ContentRule {
    pub fn covers(&self, path: &str) -> bool {
        self.files.iter().any(|p| glob::matches(p, path)) && !self.except.iter().any(|p| glob::matches(p, path))
    }

    pub fn regex(&self) -> Option<Regex> {
        Regex::new(&self.pattern).ok()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Never.
    #[default]
    Deny,
    /// A person is asked, there and then.
    Ask,
    /// Goes ahead, and is recorded.
    Log,
}

/// `[[action]]`: what an agent may do, by the command it runs or the tool it calls.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ActionRule {
    /// A regular expression over a shell command.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
    /// A tool name pattern, such as `mcp__github__*`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tool: String,
    pub decision: Verdict,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
    /// Only for these roles (such as `verifier`, or `main`); empty is every agent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Only in tasks of these classes; empty is every task.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<TaskClass>,
}

/// `[[skill]]`: a skill to use for some files or classes of task, or one never to use.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct SkillRule {
    pub name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<TaskClass>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub forbidden: bool,
    /// The sha256 of the project skill's files. The skill is refused if they differ, so an
    /// update is something a person takes, not something that happens.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pin: String,
}

/// The digest of a project skill's folder: every file's path and content, in path order.
pub fn skill_digest(top: &Path, name: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            // A link is part of the skill as a link: what it points at is not followed.
            if entry.file_type().is_ok_and(|t| t.is_dir()) { walk(&path, out) } else { out.push(path) }
        }
    }
    let name = name.rsplit(':').next().unwrap_or(name);
    if name.is_empty() || name.contains(['/', '\\']) || name.starts_with('.') {
        return None;
    }
    let root = top.join(".claude/skills").join(name);
    let mut files = Vec::new();
    walk(&root, &mut files);
    if files.is_empty() {
        return None;
    }
    files.sort();
    let mut hash = Sha256::new();
    for file in files {
        hash.update(file.strip_prefix(&root).ok()?.to_string_lossy().as_bytes());
        hash.update([0]);
        match std::fs::read_link(&file) {
            Ok(target) => hash.update(target.to_string_lossy().as_bytes()),
            Err(_) => hash.update(std::fs::read(&file).ok()?),
        }
        hash.update([0]);
    }
    Some(hex::encode(hash.finalize()))
}

/// A skill is named with or without its plugin: `ui-audit` covers `design:ui-audit`.
pub fn same_skill(rule: &str, used: &str) -> bool {
    rule == used || used.rsplit_once(':').is_some_and(|(_, name)| name == rule)
}

/// `[database]`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct DatabasePolicy {
    /// Where migrations live. A migration is added, never edited.
    pub migrations: Vec<String>,
    /// A new SQL migration carries its way back: a `.down.sql` beside it, or a `-- rollback:` line.
    pub rollback: bool,
}

impl DatabasePolicy {
    pub fn is_unset(&self) -> bool {
        *self == DatabasePolicy::default()
    }
}

pub fn validate(policy: &Policy) -> Result<()> {
    let bad = |what: String| Err(Error::new("POLICY_INVALID", what));
    for rule in &policy.rule {
        if rule.name.is_empty() || rule.files.is_empty() || rule.pattern.is_empty() {
            return bad("every [[rule]] needs a name, files and a pattern".into());
        }
        if let Err(e) = Regex::new(&rule.pattern) {
            return bad(format!("the rule {:?} has a pattern that cannot be read: {e}", rule.name));
        }
    }
    for rule in &policy.action {
        if rule.command.is_empty() == rule.tool.is_empty() {
            return bad("every [[action]] names a command or a tool, one of them".into());
        }
        if let Err(e) = Regex::new(&rule.command) {
            return bad(format!("an [[action]] command cannot be read: {e}"));
        }
    }
    if policy.skill.iter().any(|s| s.name.is_empty()) {
        return bad("every [[skill]] needs a name".into());
    }
    for def in policy.census.iter().filter(|d| !d.rule.is_empty()) {
        if !policy.rule.iter().any(|r| r.name == def.rule) {
            return bad(format!("the census {:?} lists the rule {:?}, which is not defined", def.name, def.rule));
        }
    }
    Ok(())
}

/// The first action rule that applies, the strictest first.
/// Connector tools whose name says they act on the world.
const WRITES: &[&str] = &["send", "post", "create", "update", "delete", "deploy", "publish", "write", "remove", "merge", "push", "upload"];

/// Who is acting: the role (`main` for the agent doing the work) and the task's class.
#[derive(Debug, Clone, Copy, Default)]
pub struct Actor<'a> {
    pub role: &'a str,
    pub class: Option<TaskClass>,
}

pub fn action_for<'a>(policy: &'a Policy, tool: &str, command: Option<&str>, actor: Actor<'_>) -> Option<std::borrow::Cow<'a, ActionRule>> {
    let role = if actor.role.is_empty() { "main" } else { actor.role.trim_start_matches("05-") };
    let applies = |r: &ActionRule| (r.roles.is_empty() || r.roles.iter().any(|x| x == role)) && (r.classes.is_empty() || actor.class.is_some_and(|c| r.classes.contains(&c)));
    let ruled = [Verdict::Deny, Verdict::Ask, Verdict::Log].into_iter().find_map(|wanted| {
        policy.action.iter().filter(|r| r.decision == wanted && applies(r)).find(|r| {
            if r.tool.is_empty() {
                command.is_some_and(|c| Regex::new(&r.command).is_ok_and(|re| re.is_match(c)))
            } else {
                glob::matches(&r.tool, tool)
            }
        })
    });
    if let Some(rule) = ruled {
        return Some(std::borrow::Cow::Borrowed(rule));
    }
    let writes = policy.mcp.ask_writes && tool.starts_with("mcp__") && tool.rsplit("__").next().is_some_and(|name| name.split(['_', '-']).any(|w| WRITES.contains(&w.to_ascii_lowercase().as_str())));
    writes.then(|| std::borrow::Cow::Owned(ActionRule { tool: tool.to_string(), decision: Verdict::Ask, why: "a connector tool that changes something outside this machine".into(), ..ActionRule::default() }))
}

/// Rules broken by these lines of this file, as `path:line`, per rule.
pub fn broken_in<'a>(policy: &'a Policy, path: &str, lines: impl Iterator<Item = (usize, &'a str)> + Clone) -> Vec<(&'a ContentRule, Vec<String>)> {
    policy
        .rule
        .iter()
        .filter(|r| r.severity != Severity::Allow && r.covers(path))
        .filter_map(|rule| {
            let re = rule.regex()?;
            let at: Vec<String> = lines.clone().filter(|(_, text)| re.is_match(text)).map(|(n, _)| format!("{path}:{n}")).collect();
            (!at.is_empty()).then_some((rule, at))
        })
        .collect()
}

fn effect(severity: Severity) -> Effect {
    match severity {
        Severity::Deny => Effect::Deny,
        Severity::Approval => Effect::Approval,
        _ => Effect::Info,
    }
}

fn content(top: &Path, base: Option<&str>, target: &str, policy: &Policy, changes: &[Change]) -> Result<Vec<Finding>> {
    let mut found = Vec::new();
    for rule in policy.rule.iter().filter(|r| r.severity != Severity::Allow) {
        let Some(re) = rule.regex() else { continue };
        // Only a move within what the rule covers is a move: a line brought out of an excepted
        // file is new to the rule.
        let added = shrink::added(top, base, target, changes, |p| rule.covers(p), |p| rule.covers(p))?;
        let at: Vec<String> = added.iter().filter(|(_, _, text)| re.is_match(text)).map(|(path, n, _)| format!("{path}:{n}")).collect();
        if at.is_empty() {
            continue;
        }
        let said = if rule.why.is_empty() { format!("the rule {:?} is broken", rule.name) } else { format!("the rule {:?} is broken: {}", rule.name, rule.why) };
        let mut finding = Finding::new("RULE_BROKEN", effect(rule.severity), said).paths(at);
        if rule.severity == Severity::Approval {
            finding = finding.approvable().next("use05 approve --outcome");
        } else if !rule.why.is_empty() {
            finding = finding.next(rule.why.clone());
        }
        found.push(finding);
    }
    Ok(found)
}

/// SQL that throws data or structure away.
const DESTRUCTIVE: &str = r"(?is)\b(drop\s+(table|column|database|schema)|truncate\s+(table\s+)?\w|alter\s+table\s+[^;]*\bdrop\b|delete\s+from\s+[\w.\x22]+\s*(;|$))";

fn migrations(top: &Path, target: &str, policy: &Policy, changes: &[Change]) -> Vec<Finding> {
    let db = &policy.database;
    let ours: Vec<&Change> = changes.iter().filter(|c| db.migrations.iter().any(|p| glob::matches(p, &c.path))).collect();
    let mut found = Vec::new();
    let edited: Vec<String> = ours.iter().filter(|c| c.status != 'A').map(|c| c.path.clone()).collect();
    if !edited.is_empty() {
        found.push(Finding::new("MIGRATION_EDITED", Effect::Approval, "a migration that was already there was changed or removed").paths(edited).approvable().next("add a new migration instead, or ask a person: use05 approve --outcome"));
    }
    let destructive = RegexBuilder::new(DESTRUCTIVE).build().ok();
    let (mut destroys, mut no_way_back) = (Vec::new(), Vec::new());
    // `x.down.sql`, or `down.sql` in a migration's own folder, is the way back, not a migration.
    let name = |path: &str| path.rsplit('/').next().unwrap_or(path).to_lowercase();
    let is_down = |path: &str| name(path) == "down.sql" || name(path).ends_with(".down.sql");
    // Taking a column's rule or default away loses nothing.
    let harmless = RegexBuilder::new(r"(?is)\bdrop\s+(not\s+null|default|identity|expression)\b").build().ok();
    for change in ours.iter().filter(|c| c.status == 'A' && c.path.to_lowercase().ends_with(".sql") && !is_down(&c.path)) {
        let Some(blob) = git::blob_at(top, target, &change.path) else { continue };
        let text = String::from_utf8_lossy(&blob);
        let statements: String = text.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n");
        let statements = harmless.as_ref().map_or_else(|| statements.clone(), |re| re.replace_all(&statements, "").into_owned());
        if destructive.as_ref().is_some_and(|re| re.is_match(&statements)) {
            destroys.push(change.path.clone());
        }
        if db.rollback {
            let down = change.path.strip_suffix(".up.sql").map(|stem| format!("{stem}.down.sql")).or_else(|| change.path.strip_suffix("/up.sql").map(|dir| format!("{dir}/down.sql")));
            let beside = down.is_some_and(|d| git::blob_at(top, target, &d).is_some());
            if !beside && !text.lines().any(|l| l.trim_start().to_lowercase().starts_with("-- rollback:")) {
                no_way_back.push(change.path.clone());
            }
        }
    }
    if !destroys.is_empty() {
        found.push(Finding::new("MIGRATION_DESTRUCTIVE", Effect::Approval, "a migration drops or empties something").paths(destroys).approvable().next("use05 approve --outcome"));
    }
    if !no_way_back.is_empty() {
        found.push(Finding::new("MIGRATION_NO_ROLLBACK", Effect::Wait, "a new migration says no way back").paths(no_way_back).next("add a .down.sql beside it, or a line starting `-- rollback:`"));
    }
    found
}

fn tests_missing(top: &Path, base: Option<&str>, target: &str, policy: &Policy, class: Option<TaskClass>, changes: &[Change]) -> Result<Option<Finding>> {
    let wanted = &policy.done.tests_for;
    // A refactor is proved by the tests that are already there.
    if wanted.is_empty() || matches!(class, Some(TaskClass::Small | TaskClass::Refactor)) {
        return Ok(None);
    }
    let source: Vec<String> = changes.iter().filter(|c| c.status != 'D' && classify(&c.path) != Class::Tests && wanted.iter().any(|p| glob::matches(p, &c.path))).map(|c| c.path.clone()).collect();
    if source.is_empty() || changes.iter().any(|c| c.status != 'D' && classify(&c.path) == Class::Tests) {
        return Ok(None);
    }
    // Rust keeps tests in the file they test: a new test, or a line changed among the file's tests.
    let among_tests = |path: &str, line: usize| path.ends_with(".rs") && git::blob_at(top, target, path).is_some_and(|b| String::from_utf8_lossy(&b).lines().position(|l| l.trim_start().starts_with("#[cfg(test)]")).is_some_and(|at| line > at + 1));
    let new_test = |text: &str| {
        let text = text.trim_start();
        text.starts_with("#[test") || text.starts_with("#[rstest") || (text.starts_with("#[") && text.contains("::test"))
    };
    if shrink::added(top, base, target, changes, |_| true, |_| true)?.iter().any(|(path, line, text)| new_test(text) || among_tests(path, *line)) {
        return Ok(None);
    }
    Ok(Some(Finding::new("TESTS_MISSING", Effect::Wait, "source changed and no test did").paths(source).next("add or update a test that covers the change")))
}

/// What the project's rules find in a change, whatever the task.
pub fn findings(top: &Path, base: Option<&str>, target: &str, policy: &Policy, class: Option<TaskClass>, changes: &[Change]) -> Result<Vec<Finding>> {
    let mut found = content(top, base, target, policy, changes)?;
    found.extend(migrations(top, target, policy, changes));
    found.extend(tests_missing(top, base, target, policy, class, changes)?);
    Ok(found)
}

/// Skills the policy routes to this change that were not used.
pub fn skills_missing(policy: &Policy, class: Option<TaskClass>, changes: &[Change], used: &[String]) -> Option<Finding> {
    if changes.is_empty() {
        return None;
    }
    let missing: Vec<&str> = policy
        .skill
        .iter()
        .filter(|s| !s.forbidden)
        .filter(|s| s.classes.is_empty() || class.is_some_and(|c| s.classes.contains(&c)))
        .filter(|s| s.when.is_empty() || changes.iter().any(|c| s.when.iter().any(|p| glob::matches(p, &c.path))))
        .filter(|s| !used.iter().any(|u| same_skill(&s.name, u)))
        .map(|s| s.name.as_str())
        .collect();
    (!missing.is_empty()).then(|| Finding::new("SKILL_MISSING", Effect::Wait, format!("the policy asks for the skill(s) {} on this change", missing.join(", "))).next(format!("use the {} skill, then check your change against what it says", missing.join(" and the "))))
}

/// The analysis a perf or audit-fix task writes: there, and naming every item of its census.
pub fn analysis_findings(top: &Path, target: &str, path: &str, items: &[String]) -> Vec<Finding> {
    let text = (!path.is_empty()).then(|| git::blob_at(top, target, path)).flatten().map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    if text.trim().is_empty() {
        let next = if path.is_empty() { "write one on the whole of it (what repeats, what can be merged, the risks), then: use05 start --analysis <file>".to_string() } else { format!("write {path}, on the whole of it: what repeats, what can be merged, the risks") };
        return vec![Finding::new("ANALYSIS_MISSING", Effect::Wait, "this class of task writes down its analysis of the whole before it counts as done").next(next)];
    }
    // An item is named as it is listed, or by what it plainly is: the argument of a call, or a
    // file's own name.
    let named = |item: &str| {
        let argument = item.split(['\'', '"']).nth(1).filter(|a| a.len() > 2);
        let file = (item.contains('/') && !item.contains(' ') && !item.contains(['\'', '"'])).then(|| item.rsplit('/').next()).flatten();
        text.contains(item) || argument.is_some_and(|a| text.contains(a)) || file.is_some_and(|f| text.contains(f))
    };
    let unnamed: Vec<String> = items.iter().filter(|i| !named(i)).cloned().collect();
    if unnamed.is_empty() {
        return Vec::new();
    }
    vec![Finding::new("ANALYSIS_INCOMPLETE", Effect::Wait, format!("the analysis says nothing about {} census item(s)", unnamed.len())).paths(unnamed).next(format!("say in {path} what happens to each: kept and why, merged, removed, or deferred"))]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destructive_sql_is_told_from_the_ordinary() {
        let re = Regex::new(DESTRUCTIVE).unwrap();
        for yes in ["DROP TABLE a;", "alter table a drop column b;", "truncate a;", "delete from a;", "ALTER TABLE a\n  DROP CONSTRAINT c;"] {
            assert!(re.is_match(yes), "{yes}");
        }
        for no in ["delete from a where id = 1;", "create table drops (id int);", "alter table a add column dropped_at timestamp;", "drop index i;"] {
            assert!(!re.is_match(no), "{no}");
        }
    }

    #[test]
    fn an_organisation_s_settings_only_add_or_tighten() {
        let mut policy = Policy::parse("[done]\nmax_file_lines = 300\n[approvals]\nsession = true\n[[rule]]\nname = \"mine\"\nfiles = [\"**\"]\npattern = \"a\"\n").unwrap();
        let floor: crate::policy::Floor = toml::from_str("done_verify = true\ndone_require_contract = false\ndone_max_file_lines = 500\napprovals_session = false\ndatabase_migrations = [\"db/**\"]\n[[rule]]\nname = \"theirs\"\nfiles = [\"**\"]\npattern = \"b\"\n").unwrap();
        policy.tighten(&floor);
        assert!(policy.done.verify && !policy.done.require_contract && !policy.approvals.session);
        assert_eq!(policy.done.max_file_lines, 300, "a looser limit changes nothing");
        assert_eq!(policy.rule.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["mine", "theirs"]);
        assert_eq!(policy.database.migrations, ["db/**"]);
    }

    #[test]
    fn a_skill_is_matched_with_or_without_its_plugin() {
        assert!(same_skill("ui-audit", "design:ui-audit"));
        assert!(same_skill("design:ui-audit", "design:ui-audit"));
        assert!(!same_skill("audit", "ui-audit"));
    }
}
