//! Working while a person is away: `use05 ask` queues a decision without stopping the rest,
//! `memory` keeps what was learned, `handoff` says where a task stands, and `digest` says what
//! happened and what waits.

use std::path::PathBuf;

use serde_json::json;
use use05_core::census::Ledger;
use use05_core::task::{Status, Task};
use use05_core::work::Question;
use use05_core::{git, work};

use crate::ctx::Ctx;
use crate::report::{Report, Tone};

fn said(command: &'static str, code: &'static str, headline: String, rows: Vec<(String, String)>) -> Report {
    let mut r = Report::error(command, code, headline, None, 0);
    r.outcome = "ready";
    r.tone = Tone::Info;
    r.rows = rows;
    r
}

fn error(command: &'static str, code: &'static str, message: String) -> Report {
    Report::error(command, code, message, None, 6)
}

fn open(command: &'static str, repo: &std::path::Path) -> Result<Ctx, Report> {
    Ctx::open(repo, None).map_err(|e| Report::from_core(command, e))
}

/// Record a person's answer, and remember it so the same question is not asked again.
pub fn answer(ctx: &Ctx, task: &Task, number: u32, said: &str) -> Result<String, String> {
    let state = ctx.store.state_dir();
    let mut ledger = Ledger::load(&state, &task.id);
    let Some(question) = ledger.questions.iter_mut().find(|q| q.id == number) else { return Err(format!("there is no question {number} here")) };
    let answer = if said.trim().is_empty() { question.recommend.clone() } else { said.trim().to_string() };
    if answer.is_empty() {
        return Err(format!("question {number} has no recommendation to take: say your answer"));
    }
    question.answer = Some(answer.clone());
    let fact = format!("{} Answered: {answer}", question.text);
    ledger.save(&state, &task.id).map_err(|e| e.message)?;
    // Remembering is a convenience: the answer stands without it.
    let _ = work::remember(ctx.top(), &fact);
    Ok(format!("question {number} answered: {answer}"))
}

pub struct Ask {
    pub question: Option<String>,
    pub recommend: Option<String>,
    pub blocks: Vec<String>,
    pub answer: Option<u32>,
    pub reply: Option<String>,
    pub repo: PathBuf,
}

pub fn ask(args: Ask) -> Report {
    let ctx = match open("ask", &args.repo) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(task) = ctx.task.as_ref() else { return error("ask", "NO_TASK", "there is no task here; declare one with use05 start".into()) };
    if let Some(number) = args.answer {
        // A person's: at a terminal, never from inside an agent.
        if use05_core::inbox::agent_session().is_some() || !use05_core::tty::has_tty() {
            return Report::error("ask", "NEEDS_A_PERSON", "an answer is a person's: type it at a terminal, or reply `05 answer` in the session".into(), None, 3);
        }
        return match answer(&ctx, task, number, args.reply.as_deref().or(args.question.as_deref()).unwrap_or("")) {
            Ok(done) => said("ask", "ANSWERED", done, Vec::new()),
            Err(why) => error("ask", "QUESTION_UNKNOWN", why),
        };
    }
    let state = ctx.store.state_dir();
    let mut ledger = Ledger::load(&state, &task.id);
    let Some(text) = args.question.filter(|q| !q.trim().is_empty()) else {
        let rows = ledger.questions.iter().map(|q| (q.id.to_string(), match &q.answer {
            Some(a) => format!("{} -> {a}", q.text),
            None => format!("{} (waiting; recommended: {})", q.text, q.recommend),
        })).collect();
        return said("ask", "QUESTIONS", format!("{} question(s)", ledger.questions.len()), rows);
    };
    let Some(recommend) = args.recommend.filter(|r| !r.trim().is_empty()) else { return error("ask", "RECOMMENDATION_REQUIRED", "say what you would do, so the person can answer in a word: --recommend \"…\"".into()) };
    if let Some(q) = ledger.questions.iter().find(|q| q.text == text.trim()) {
        return said("ask", "ASKED_BEFORE", match &q.answer {
            Some(a) => format!("already answered: {a}"),
            None => format!("already waiting, as question {}", q.id),
        }, Vec::new());
    }
    let id = ledger.questions.iter().map(|q| q.id).max().unwrap_or(0) + 1;
    ledger.questions.push(Question { id, text: text.trim().to_string(), recommend: recommend.trim().to_string(), blocks: args.blocks, answer: None });
    if let Err(e) = ledger.save(&state, &task.id) {
        return Report::from_core("ask", e);
    }
    said("ask", "QUEUED", format!("question {id} is queued; carry on with everything it does not block"), Vec::new())
}

pub fn memory(add: Option<String>, repo: PathBuf) -> Report {
    let ctx = match open("memory", &repo) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Some(fact) = add {
        return match work::remember(ctx.top(), &fact) {
            Ok(()) => said("memory", "REMEMBERED", format!("kept in {}, to be reviewed with your change", work::MEMORY), Vec::new()),
            Err(e) => Report::from_core("memory", e),
        };
    }
    let facts = work::recall(ctx.top());
    said("memory", "MEMORY", format!("{} fact(s) in {}", facts.len(), work::MEMORY), facts.into_iter().map(|f| ("fact".to_string(), f)).collect())
}

/// Where a task stands, from state alone: what a new session needs to carry on.
fn packet(ctx: &Ctx, task: &Task) -> Vec<(String, String)> {
    let ledger = Ledger::load(&ctx.store.state_dir(), &task.id);
    let mut rows = vec![("task".to_string(), format!("{} ({})", task.title, task.id))];
    if let Some(card) = &task.intent {
        if let Some(class) = card.class {
            rows.push(("class".into(), class.word().into()));
        }
        if !card.goal.is_empty() {
            rows.push(("goal".into(), card.goal.clone()));
        }
        if !card.scope.include.is_empty() {
            rows.push(("scope".into(), card.scope.include.join(", ")));
        }
        for c in &card.criteria {
            rows.push(("done means".into(), format!("{}: {}", c.id, c.run.join(" "))));
        }
        if !card.analysis.is_empty() {
            rows.push(("analysis".into(), card.analysis.clone()));
        }
    }
    if let Some(outcome) = &task.outcome {
        rows.push(("done so far".into(), outcome.chars().take(500).collect()));
    }
    if let Ok(target) = ctx.target(None) {
        let files: Vec<String> = git::changed(ctx.top(), target.base_tree.as_deref(), &target.oid).map(|c| c.into_iter().map(|c| c.path).collect()).unwrap_or_default();
        if !files.is_empty() {
            rows.push(("files".into(), files.join(", ")));
        }
        if let Ok(gate) = ctx.gate(&target) {
            for f in gate.findings.iter().filter(|f| f.effect >= use05_core::gate::Effect::Wait) {
                rows.push(("remains".into(), format!("{}{}", f.message, f.next.as_deref().map(|n| format!(" -> {n}")).unwrap_or_default())));
            }
        }
    }
    for q in &ledger.questions {
        rows.push(("question".into(), match &q.answer {
            Some(a) => format!("{} -> {a}", q.text),
            None => format!("{} (waiting; recommended: {})", q.text, q.recommend),
        }));
    }
    for r in &ledger.reviews {
        rows.push(("sign-off".into(), format!("{} {}: {}", r.role, if r.pass { "passed" } else { "blocked" }, r.note)));
    }
    rows
}

pub fn handoff(repo: PathBuf) -> Report {
    let ctx = match open("handoff", &repo) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(task) = ctx.task.as_ref() else { return error("handoff", "NO_TASK", "there is no task here".into()) };
    let rows = packet(&ctx, task);
    let mut report = said("handoff", "HANDOFF", format!("where {} stands", task.title), rows.clone());
    report.details = json!({ "task": task.id, "rows": rows });
    report
}

pub fn digest(hours: u64, repo: PathBuf) -> Report {
    let ctx = match open("digest", &repo) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let state = ctx.store.state_dir();
    let since = use05_core::time::now_secs().saturating_sub(hours * 3600);
    let (mut waits, mut done, mut going) = (Vec::new(), Vec::new(), Vec::new());
    for task in ctx.store.list().into_iter().filter(|t| ctx.store.last_activity(t) >= since && t.status != Status::Discarded) {
        let ledger = Ledger::load(&state, &task.id);
        let name = format!("{} ({})", task.title, task.id);
        let open: Vec<&Question> = ledger.questions.iter().filter(|q| q.answer.is_none()).collect();
        for q in &open {
            waits.push(("decide".to_string(), format!("{name}: {} Recommended: {}", q.text, q.recommend)));
        }
        if let Some(goal) = task.intent.as_ref().map(|c| c.goal.as_str()).filter(|g| !g.is_empty()) {
            going.push(("assumed".to_string(), format!("{name}: {goal}")));
        }
        let verdict = Ctx::open(ctx.top(), Some(&task.id)).ok().and_then(|c| c.target(None).ok().and_then(|t| c.gate(&t).ok()));
        match verdict {
            Some(g) if g.decision == use05_core::gate::Decision::ApprovalRequired => waits.push(("approve".into(), format!("{name}: use05 brief --task {}", task.id))),
            Some(g) if task.status != Status::Active || task.finished.is_some() => done.push(("finished".into(), format!("{name}: {} (use05 brief --task {})", serde_json::to_value(g.decision).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default(), task.id))),
            _ => going.push(("working".into(), name)),
        }
    }
    let headline = format!("last {hours} hours: {} for you, {} finished", waits.len(), done.len());
    let mut rows = waits;
    rows.extend(done);
    rows.extend(going);
    said("digest", "DIGEST", headline, rows)
}
