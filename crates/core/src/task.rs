//! A task: one unit of work by a person or an agent, with its intent and its outcome.
//!
//! Tasks live in `.git/05/tasks/` (shared by every worktree). Which task a worktree is on is
//! kept in that worktree's own git dir. Nothing here is committed or uploaded.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::git::{self, Dirs};
use crate::intent::IntentCard;
use crate::time::now_rfc3339;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Active,
    Finished,
    /// A person threw its work away (D89).
    Discarded,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub id: String,
    pub title: String,
    /// `human`, or `agent:<name>`.
    pub author: String,
    pub created: String,
    /// The commit the task started from, and its tree. Rules are read from here.
    pub base_commit: Option<String>,
    pub base_tree: String,
    pub branch: Option<String>,
    pub intent: Option<IntentCard>,
    pub intent_sha256: Option<String>,
    pub status: Status,
    /// What the author said they did. An assertion, never a fact.
    pub outcome: Option<String>,
    pub finished: Option<String>,
    pub session: Option<String>,
    /// When the current intent was sealed, RFC 3339. Edits before it were made undeclared.
    #[serde(default)]
    pub sealed: Option<String>,
    /// When it first declared, to the nanosecond: of two agents claiming an area, who came first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_declared: Option<u128>,
    /// Earlier declarations of this task, oldest first.
    #[serde(default)]
    pub revisions: Vec<Revision>,
    /// The person's request (the first prompt of the agent session), kept on this machine only.
    #[serde(default)]
    pub request: Option<String>,
    /// The last commit when the task finished: its work is in a base once this commit is.
    #[serde(default)]
    pub head: Option<String>,
    /// When the agent's session ended (SessionEnd), RFC 3339.
    #[serde(default)]
    pub ended: Option<String>,
    /// Which agent did the work (D71): set by its hook, never by the agent.
    #[serde(default)]
    pub agent: Option<AgentId>,
    /// The accountable person (D71): this machine's approver, confirmed once their key signs.
    #[serde(default)]
    pub owner: Option<Owner>,
    /// What the agent's own process reported about its sandbox (`CODEX_SANDBOX`). Its own word.
    #[serde(default)]
    pub sandbox: Option<String>,
    /// How far behind origin the work started, when the policy asks (fresh base).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh: Option<crate::fresh::Fresh>,
    /// A hotfix (D93): the environment whose branch the work started from and lands on, instead
    /// of where work usually lands. Its outcome always needs a person's approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotfix: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentId {
    pub kind: String,
    pub session: String,
    pub model: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub name: String,
    pub key_id: String,
}

/// This machine's approver, as the default owner of work started here (D71).
pub fn local_owner(top: &Path) -> Option<Owner> {
    let key_id = crate::keys::owner_key_id()?;
    let name = git::text(top, &["config", "user.name"]).ok().filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "this machine's approver".to_string());
    Some(Owner { name: name.trim().to_string(), key_id })
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    pub intent: IntentCard,
    pub intent_sha256: String,
    pub sealed: String,
}

pub struct Store {
    pub dirs: Dirs,
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| Error::io("reading system randomness", e))?;
    Ok(hex::encode(buf))
}

pub fn random_id() -> Result<String> {
    random_hex(4)
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        Ok(Store { dirs: git::dirs(dir)? })
    }

    pub fn state_dir(&self) -> PathBuf {
        self.dirs.common.join("05")
    }

    fn tasks_dir(&self) -> PathBuf {
        self.state_dir().join("tasks")
    }

    fn task_path(&self, id: &str) -> PathBuf {
        self.tasks_dir().join(format!("{id}.json"))
    }

    fn current_path(&self) -> PathBuf {
        self.dirs.git_dir.join("05-current")
    }

    fn session_path(&self, session: &str) -> PathBuf {
        let safe: String = session.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(64).collect();
        self.state_dir().join("sessions").join(safe)
    }

    pub fn create(&self, title: &str, author: &str, intent: Option<IntentCard>, session: Option<&str>) -> Result<Task> {
        let base_commit = git::head_commit(&self.dirs.top);
        let base_tree = match &base_commit {
            Some(c) => git::resolve_tree(&self.dirs.top, c)?,
            None => git::EMPTY_TREE.to_string(),
        };
        let task = Task {
            id: random_id()?,
            title: title.trim().to_string(),
            author: author.to_string(),
            created: now_rfc3339(),
            base_commit,
            base_tree,
            branch: git::current_branch(&self.dirs.top),
            intent_sha256: intent.as_ref().map(IntentCard::digest),
            intent,
            status: Status::Active,
            outcome: None,
            finished: None,
            session: session.map(str::to_string),
            sealed: None,
            first_declared: None,
            revisions: Vec::new(),
            request: None,
            head: None,
            ended: None,
            agent: None,
            owner: None,
            sandbox: None,
            fresh: None,
            hotfix: None,
        };
        self.save(&task)?;
        self.set_current(&task.id)?;
        if let Some(session) = session {
            write(&self.session_path(session), &task.id)?;
        }
        Ok(task)
    }

    /// A task that is never saved: what a hook judges an edit against when the agent gave no
    /// session, so only the repository's own protections apply.
    pub fn unattached(&self, agent: &str) -> Task {
        Task {
            id: String::new(),
            title: format!("{agent} (no session)"),
            author: format!("agent:{agent}"),
            created: now_rfc3339(),
            base_commit: git::head_commit(&self.dirs.top),
            base_tree: String::new(),
            branch: git::current_branch(&self.dirs.top),
            intent: None,
            intent_sha256: None,
            status: Status::Active,
            outcome: None,
            finished: None,
            session: None,
            sealed: None,
            first_declared: None,
            revisions: Vec::new(),
            request: None,
            head: None,
            ended: None,
            agent: None,
            owner: None,
            sandbox: None,
            fresh: None,
            hotfix: None,
        }
    }

    pub fn save(&self, task: &Task) -> Result<()> {
        let json = serde_json::to_vec_pretty(task).expect("task serialises");
        write(&self.task_path(&task.id), &String::from_utf8_lossy(&json))
    }

    /// Save a change that is bookkeeping, not something that happened to the task (its base moved
    /// to match the latest code): the file keeps the time of the last real change.
    pub fn save_keeping_time(&self, task: &Task) -> Result<()> {
        let path = self.task_path(&task.id);
        let before = fs::metadata(&path).and_then(|m| m.modified()).ok();
        self.save(task)?;
        if let (Some(at), Ok(file)) = (before, fs::OpenOptions::new().write(true).open(&path)) {
            let _ = file.set_modified(at);
        }
        Ok(())
    }

    /// When the task last changed, in seconds: the latest of its own file (written when it is
    /// declared, finished or gets its outcome), the times it records, and its action log. This
    /// is real activity, not when something last looked at it.
    pub fn last_activity(&self, task: &Task) -> u64 {
        use crate::time::parse_rfc3339;
        let file = fs::metadata(self.task_path(&task.id)).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
        let recorded = [Some(&task.created), task.sealed.as_ref(), task.finished.as_ref(), task.ended.as_ref()].into_iter().flatten().filter_map(|t| parse_rfc3339(t)).max().unwrap_or(0);
        file.max(recorded).max(crate::log::last_activity(&self.state_dir(), &task.id))
    }

    pub fn load(&self, id: &str) -> Result<Task> {
        if !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(Error::new("TASK_NOT_FOUND", format!("{id:?} is not a task id")));
        }
        let bytes = fs::read(self.task_path(id)).map_err(|_| {
            Error::new("TASK_NOT_FOUND", format!("no task {id} in this repository")).with_next("start one: use05 start \"what you are about to do\"")
        })?;
        serde_json::from_slice(&bytes).map_err(|e| Error::new("TASK_UNREADABLE", format!("task {id} is unreadable: {e}")))
    }

    pub fn list(&self) -> Vec<Task> {
        let mut tasks: Vec<Task> = fs::read_dir(self.tasks_dir())
            .map(|d| d.filter_map(|e| e.ok()).filter_map(|e| fs::read(e.path()).ok()).filter_map(|b| serde_json::from_slice(&b).ok()).collect())
            .unwrap_or_default();
        tasks.sort_by(|a: &Task, b: &Task| b.created.cmp(&a.created));
        tasks
    }

    pub fn set_current(&self, id: &str) -> Result<()> {
        write(&self.current_path(), id)
    }

    pub fn current(&self) -> Option<Task> {
        let id = fs::read_to_string(self.current_path()).ok()?;
        self.load(id.trim()).ok()
    }

    /// The task a given agent session is working on.
    pub fn for_session(&self, session: &str) -> Option<Task> {
        let id = fs::read_to_string(self.session_path(session)).ok()?;
        self.load(id.trim()).ok()
    }

    pub fn attach_session(&self, session: &str, task: &Task) -> Result<()> {
        write(&self.session_path(session), &task.id)
    }

    /// Seal a declaration into `task`: the title and card become its intent from now on. An
    /// earlier card is kept as a revision, so a brief can show both.
    pub fn declare(&self, task: &mut Task, title: &str, mut card: Option<IntentCard>) -> Result<()> {
        let now = now_rfc3339();
        // A contract is not dropped by declaring again without one: a plan may be rewritten, and
        // what the task has to show stays.
        if let Some(held) = task.intent.as_ref().filter(|c| c.class.is_some()) {
            let next = card.get_or_insert_with(|| held.clone());
            if next.class.is_none() {
                // Declaring one more thing (an analysis, a goal) does not drop the rest of the plan.
                if next.scope.include.is_empty() && next.scope.exclude.is_empty() {
                    next.scope = held.scope.clone();
                }
                if next.goal.is_empty() {
                    next.goal = held.goal.clone();
                }
                if next.acceptance.is_empty() {
                    next.acceptance = held.acceptance.clone();
                }
                next.no_new_dependencies |= held.no_new_dependencies;
                next.target = next.target.take().or_else(|| held.target.clone());
                next.class = held.class;
                next.criteria = held.criteria.clone();
                next.census = held.census.clone();
                next.allow = held.allow.clone();
                if next.analysis.is_empty() {
                    next.analysis = held.analysis.clone();
                }
            }
        }
        if let (Some(old), Some(old_sha)) = (task.intent.take(), task.intent_sha256.take()) {
            task.revisions.push(Revision { intent: old, intent_sha256: old_sha, sealed: task.sealed.clone().unwrap_or_else(|| now.clone()) });
        }
        task.first_declared = task.first_declared.or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_nanos()));
        if !title.trim().is_empty() {
            task.title = title.trim().to_string();
        }
        task.intent_sha256 = card.as_ref().map(IntentCard::digest);
        task.intent = card;
        task.sealed = Some(now);
        self.save(task)
    }

    pub fn finish(&self, task: &mut Task, outcome: Option<&str>) -> Result<()> {
        if let Some(outcome) = outcome {
            task.outcome = Some(outcome.trim().to_string());
        }
        task.status = Status::Finished;
        task.finished = Some(now_rfc3339());
        task.head = git::head_commit(&self.dirs.top);
        self.save(task)
    }
}

/// Files inside the declared scope that the task's agent edited before the declaration was
/// sealed. A declaration written after the work cannot be trusted as a plan (D65).
pub fn declared_late(store: &Store, task: &Task) -> Vec<String> {
    let (Some(card), Some(sealed)) = (&task.intent, task.sealed.as_deref().and_then(crate::time::parse_rfc3339)) else { return Vec::new() };
    if !card.has_scope() {
        return Vec::new();
    }
    // An edit is late only if no plan that covered the file had been sealed when it was made:
    // declaring again does not make earlier, planned work late.
    let earlier: Vec<(u64, &IntentCard)> = task.revisions.iter().filter_map(|r| crate::time::parse_rfc3339(&r.sealed).map(|at| (at, &r.intent))).filter(|(_, c)| c.has_scope()).collect();
    let planned_at = |p: &str| earlier.iter().filter(|(_, c)| c.allows(p)).map(|(at, _)| *at).min().unwrap_or(sealed);
    let mut late: Vec<String> = crate::log::edited(&store.state_dir(), &task.id).into_iter().filter(|(t, p)| card.allows(p) && *t < planned_at(p)).map(|(_, p)| p).collect();
    late.sort();
    late.dedup();
    late
}

fn write(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io("creating the state directory", e))?;
    }
    fs::write(path, text).map_err(|e| Error::io(&format!("writing {}", path.display()), e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaring_again_without_a_class_keeps_the_contract() {
        let dir = repo();
        let store = Store::open(dir.path()).unwrap();
        let mut task = store.create("Fix it", "agent:test", None, None).unwrap();
        let contract = IntentCard { class: Some(crate::contract::TaskClass::Bugfix), census: vec!["ui".into()], allow: vec!["todo".into()], ..IntentCard::default() };
        store.declare(&mut task, "Fix it", Some(contract.clone())).unwrap();
        store.declare(&mut task, "Fix it better", Some(IntentCard { goal: "wider".into(), ..IntentCard::default() })).unwrap();
        let now = task.intent.clone().unwrap();
        assert_eq!((now.class, now.census, now.allow, now.goal.as_str()), (contract.class, contract.census.clone(), contract.allow.clone(), "wider"));
        store.declare(&mut task, "Fix it", None).unwrap();
        assert_eq!(task.intent.as_ref().and_then(|c| c.class), contract.class);
        assert_eq!(task.intent_sha256, task.intent.as_ref().map(IntentCard::digest));
    }
    use serde_json::json;
    use std::process::Command;

    fn repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| assert!(Command::new("git").arg("-C").arg(dir.path()).args(args).output().unwrap().status.success());
        run(&["init", "-q"]);
        std::fs::write(dir.path().join("a"), "x").unwrap();
        run(&["add", "-A"]);
        run(&["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "c"]);
        dir
    }

    #[test]
    fn a_task_round_trips_and_becomes_current() {
        let dir = repo();
        let store = Store::open(dir.path()).unwrap();
        assert!(store.current().is_none());
        let task = store.create("Cap retries", "agent:claude-code", None, Some("sess-1")).unwrap();
        assert_eq!(store.current().unwrap(), task);
        assert_eq!(store.for_session("sess-1").unwrap().id, task.id);
        assert!(task.base_commit.is_some());
        assert_ne!(task.base_tree, git::EMPTY_TREE);
        let mut loaded = store.load(&task.id).unwrap();
        store.finish(&mut loaded, Some(" tests pass ")).unwrap();
        assert_eq!(store.load(&task.id).unwrap().outcome.as_deref(), Some("tests pass"));
        assert_eq!(store.list().len(), 1);
    }

    #[test]
    fn activity_is_when_the_task_changed_and_a_quiet_save_does_not_move_it() {
        let dir = repo();
        let store = Store::open(dir.path()).unwrap();
        let mut task = store.create("Cap retries", "agent:codex", None, Some("s1")).unwrap();
        let path = store.task_path(&task.id);
        let long_ago = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        fs::OpenOptions::new().write(true).open(&path).unwrap().set_modified(long_ago).unwrap();
        task.created = crate::time::rfc3339(1_000_000);
        store.save_keeping_time(&task).unwrap();
        assert_eq!(store.last_activity(&task), 1_000_000, "a base moved to the latest code is not activity");
        task.finished = Some(crate::time::rfc3339(2_000_000));
        assert_eq!(store.last_activity(&task), 2_000_000, "a time the task records counts");
        store.save(&task).unwrap();
        assert!(store.last_activity(&task) > 2_000_000, "a real save counts");
    }

    #[test]
    fn a_declaration_is_sealed_and_a_new_one_keeps_the_old_as_a_revision() {
        let dir = repo();
        let store = Store::open(dir.path()).unwrap();
        let mut task = store.create("codex session", "agent:codex", None, Some("s1")).unwrap();
        assert!(task.sealed.is_none());
        let card = |scope: &str| IntentCard { scope: crate::intent::Scope { include: vec![scope.into()], exclude: vec![] }, ..IntentCard::default() };
        store.declare(&mut task, "Cap retries", Some(card("src/**"))).unwrap();
        let first = store.load(&task.id).unwrap();
        assert_eq!(first.title, "Cap retries");
        assert!(first.sealed.is_some() && first.intent_sha256.is_some());
        assert!(first.revisions.is_empty());
        let mut again = first.clone();
        store.declare(&mut again, "Cap retries", Some(card("src/payments/**"))).unwrap();
        let second = store.load(&task.id).unwrap();
        assert_eq!(second.revisions.len(), 1);
        assert_eq!(second.revisions[0].intent_sha256, first.intent_sha256.clone().unwrap());
        assert_ne!(second.intent_sha256, first.intent_sha256);
    }

    #[test]
    fn declared_late_ignores_edits_outside_the_scope_and_edits_after_sealing() {
        let dir = repo();
        let store = Store::open(dir.path()).unwrap();
        let mut task = store.create("s", "agent:codex", None, Some("s1")).unwrap();
        let state = store.state_dir();
        let at = |secs: u64, path: &str| crate::log::append_at(&state, &task.id, json!({ "event": "tool_done", "tool": "Edit", "paths": [path] }), secs);
        at(100, "src/early.rs").unwrap();
        at(100, "docs/outside.md").unwrap();
        at(300, "src/after.rs").unwrap();
        let card = IntentCard { scope: crate::intent::Scope { include: vec!["src/**".into()], exclude: vec![] }, ..IntentCard::default() };
        store.declare(&mut task, "t", Some(card)).unwrap();
        task.sealed = Some(crate::time::rfc3339(200));
        assert_eq!(declared_late(&store, &task), ["src/early.rs"]);
    }

    #[test]
    fn hostile_ids_and_sessions_cannot_escape_the_state_directory() {
        let dir = repo();
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(store.load("../../etc/passwd").unwrap_err().code, "TASK_NOT_FOUND");
        let p = store.session_path("../../evil");
        assert!(p.starts_with(store.state_dir().join("sessions")), "{p:?}");
        assert!(store.for_session("../../nope").is_none());
    }

    #[test]
    fn a_repository_with_no_commits_still_works() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Command::new("git").arg("-C").arg(dir.path()).args(["init", "-q"]).output().unwrap().status.success());
        let store = Store::open(dir.path()).unwrap();
        let task = store.create("First", "human", None, None).unwrap();
        assert_eq!(task.base_tree, git::EMPTY_TREE);
        assert!(task.base_commit.is_none());
    }
}
