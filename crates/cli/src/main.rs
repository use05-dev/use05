//! `use05`: the acceptance layer for AI-written code.
//!
//! Humans own the intent and the outcome; agents own everything in between; 05 keeps the middle
//! in check. This binary parses arguments and renders results. The decisions are made in
//! `use05-core`.
#![deny(unsafe_code)] // allowed only in touchid.rs, for the Secure Enclave

mod cmd;
mod ctx;
mod extend;
mod host;
mod pending;
mod pick;
mod policy_edit;
mod prompt;
mod report;
mod touchid;
mod ui;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use report::emit;

#[derive(Parser)]
#[command(
    name = "use05",
    version,
    about = "05: the acceptance layer for AI-written code",
    long_about = "05 keeps AI-written code in check. You state the intent; agents do the work; 05 proves what was checked, compares the result to the intent, and gives you one page to accept or reject.\n\nRun with no arguments for the status of this repository."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up this repository: policy, keys, hooks. Shows exactly what it changes.
    Init(InitCli),
    /// Begin a task: say what you are about to do, and where it may touch
    Start(StartCli),
    /// Run the policy's checks on the exact tree and sign what happened
    #[command(after_help = "Examples:\n  use05 prove                 run every required check\n  use05 prove test lint       run named checks\n  use05 prove -- cargo test   run any command\n\nChecks run on a copy of exactly the staged files (or --tree), with a scrubbed environment.\nA failing check still gets a receipt that records the failure.")]
    Prove(ProveCli),
    /// The one page a person reads: intent, outcome, evidence, drift, what to do
    Brief(BriefCli),
    /// Approve (or reject) an intent or an outcome, signed with your passphrase-protected key or a passkey
    Approve(ApproveCli),
    /// Check a receipt offline: no account, no network
    #[command(after_help = "Examples:\n  use05 verify receipt.json --key me.pub\n  use05 verify 05-receipts/<key>:receipts/<tree>/<id>.json --tree HEAD\n\nWithout --key, receipts are checked against the keys your policy and this machine trust.")]
    Verify(VerifyCli),
    /// Show the effective policy and where each setting came from
    Policy(PolicyCli),
    /// Check this setup and say how strongly each control is enforced
    Doctor(DoctorCli),
    /// What a task must cover, listed by a tool; mark each item done or exempt
    Census(CensusCli),
    /// A verifier's or reviewer's sign-off of the finished tree, or its block
    Review(ReviewCli),
    /// Queue a decision for a person and carry on with what it does not block
    Ask(AskCli),
    /// Stable facts about this project, committed with it and told to each new session
    Memory(MemoryCli),
    /// Where the current task stands, for whoever carries it on
    Handoff(Plain),
    /// What finished, what waits for you and what was assumed
    Digest(DigestCli),
    /// The skills agents here may use, must use, and pinned copies of them
    Skills(SkillsCli),
    /// Connectors: what is configured, what is allowed, what was called
    Mcp(McpCli),
    /// Write a platform adapter into the project: web, process, ios, android or cloud
    Adapter(AdapterCli),
    /// Break glass: let one exact tree through a block, for a stated reason. Logged.
    Bypass(BypassCli),

    #[command(hide = true)]
    Hook(HookCli),
    #[command(hide = true)]
    Gate(GateCli),
    /// Move a task's work into its target branch when the gate allows it, then clean up
    Land(LandCli),
    /// Promote what the environment below has into this one when its rules allow; --check changes nothing
    #[command(after_help = "Examples:\n  use05 promote prod --check     evaluate every rule for promoting into prod; change nothing\n  use05 brief --promote prod     the one page: what moves, each rule, who must sign\n  use05 promote prod             make the move, push it, file the signed record, confirm the deploy\n  use05 promote prod --confirm   ask prod's probes which commit it runs (CI can run this)\n  use05 promote prod --rollback  go back to where the newest promotion found prod, with a new commit\n  use05 promote uat --back       after a hotfix on prod: merge prod back into uat, one rung at a time\n  use05 promote public           a [[destination]]: push a branch to another remote, or export a folder\n  use05 approve --promote prod --note \"<what you checked>\"   sign off on it\n  use05 bypass --promote prod --rule soak --reason \"<why>\"    break glass for one rule\n\nThe rules are read from the target environment's own branch; a destination's from the policy\nat the head it sends. Locally this is advisory; the CI gate on the environment's branch is the\nstrong control.")]
    Promote(PromoteCli),
    /// Throw a task's abandoned work away: its worktree and branch, here and on origin
    Discard(DiscardCli),
    #[command(hide = true)]
    Finish(FinishCli),
    #[command(hide = true)]
    Key {
        #[command(subcommand)]
        action: KeyCmd,
    },
    #[command(hide = true)]
    Uninstall(UninstallCli),
    /// Any other name runs the extension `use05-<name>` from PATH (D73).
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Args)]
struct Common {
    /// A directory inside the repository
    #[arg(long, default_value = ".", value_name = "DIR", global = false)]
    repo: PathBuf,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct InitCli {
    /// Only write 05's hooks and subagents as a Claude Code plugin into this folder
    #[arg(long, value_name = "DIR")]
    plugin: Option<PathBuf>,
    /// Only print what an administrator puts in Claude Code's managed settings
    #[arg(long)]
    managed_settings: bool,
    /// Have your coding agent read the project and propose its rules; you accept them
    #[arg(long, conflicts_with = "no_scan")]
    scan: bool,
    /// Do not offer that
    #[arg(long)]
    no_scan: bool,
    /// The agent that reads it, instead of the first one installed
    #[arg(long, value_name = "AGENT", value_parser = ["claude", "codex"], requires = "scan")]
    scan_with: Option<String>,
    /// Also write a CI workflow ("github")
    #[arg(long, value_name = "HOST")]
    ci: Option<String>,
    /// Do not install agent hooks or the git pre-push hook
    #[arg(long)]
    no_hooks: bool,
    /// Keep the hooks to this checkout: nothing is committed that gives a clone 05
    #[arg(long)]
    this_checkout_only: bool,
    /// Hooks in .claude/settings.json, which you commit (the default for a new setup)
    #[arg(long, conflicts_with_all = ["no_hooks", "this_checkout_only"])]
    shared_hooks: bool,
    /// Set up a clone of a repository that already uses 05; changes nothing that is committed
    #[arg(long)]
    join: bool,
    /// Do not touch AGENTS.md
    #[arg(long)]
    no_agents_md: bool,
    /// Do not ask anything; write the default policy
    #[arg(long)]
    defaults: bool,
    /// Ask the setup questions even without a terminal, reading the answers from stdin
    #[arg(long, conflicts_with = "defaults")]
    guided: bool,
    /// Who works here, setting how strict the rules start: solo, small or regulated
    #[arg(long, value_name = "TEAM", value_parser = ["solo", "small", "regulated"])]
    team: Option<String>,
    /// The branch finished changes land on
    #[arg(long, value_name = "BRANCH")]
    target: Option<String>,
    /// An environment and its branch, lowest first (repeatable): dev=main, prod=production, or NAME=BRANCH:LEVEL for another name: dev-eu=eu-main:dev
    #[arg(long = "env", value_name = "NAME=BRANCH")]
    envs: Vec<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct ReviewCli {
    /// Review the task's analysis instead of the finished tree
    #[arg(long)]
    analysis: bool,
    /// Which role is speaking: verifier, reviewer, ui, perf, db, cloud or security
    #[arg(long = "as", value_name = "ROLE")]
    role: String,
    /// Sign off
    #[arg(long, conflicts_with = "block", required_unless_present = "block")]
    pass: bool,
    /// Hold the work back
    #[arg(long)]
    block: bool,
    /// What you looked at and saw
    #[arg(long)]
    note: Option<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct CensusCli {
    #[command(subcommand)]
    action: Option<CensusCmd>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
enum CensusCmd {
    /// Say which items are being worked on now (they stay open)
    Start {
        name: String,
        #[arg(required = true)]
        items: Vec<String>,
        #[command(flatten)]
        common: Common,
    },
    /// Mark items done, naming the check or criterion that covers them
    Done {
        name: String,
        #[arg(required = true)]
        items: Vec<String>,
        #[arg(long, value_name = "CHECK")]
        by: String,
        #[command(flatten)]
        common: Common,
    },
    /// Mark items out of scope, with why; a person approves exemptions
    Exempt {
        name: String,
        #[arg(required = true)]
        items: Vec<String>,
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        common: Common,
    },
}

#[derive(Args)]
struct StartCli {
    /// What you are about to do, in a few words
    title: String,
    /// The goal, in a sentence
    #[arg(long)]
    goal: Option<String>,
    /// Paths the change may touch (repeatable): src/payments/**
    #[arg(long = "scope", value_name = "GLOB")]
    scope: Vec<String>,
    /// Paths it must not touch (repeatable)
    #[arg(long = "exclude", value_name = "GLOB")]
    exclude: Vec<String>,
    /// Checks that must pass for this change (repeatable): test
    #[arg(long = "check", value_name = "NAME")]
    check: Vec<String>,
    /// Promise not to change dependency files
    #[arg(long)]
    no_new_deps: bool,
    /// Read the intent card from a TOML file instead
    #[arg(long, value_name = "FILE")]
    card: Option<PathBuf>,
    /// What kind of task: feature, bugfix, refactor, audit-fix, behavior-change, perf, infra or small
    #[arg(long, value_name = "CLASS")]
    class: Option<String>,
    /// How done is shown: a command that passes only when what was asked for is there (repeatable)
    #[arg(long = "criterion", value_name = "COMMAND")]
    criterion: Vec<String>,
    /// An inventory from the policy that the task must cover (repeatable)
    #[arg(long = "census", value_name = "NAME")]
    census: Vec<String>,
    /// The file a perf or audit-fix task writes its analysis in
    #[arg(long, value_name = "FILE")]
    analysis: Option<String>,
    /// A hotfix: start from this environment's branch on origin, and land there (a person approves it)
    #[arg(long, value_name = "ENV")]
    hotfix: Option<String>,
    #[arg(long, hide = true)]
    session: Option<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct ProveCli {
    /// Names of policy checks to run (default: every required one)
    names: Vec<String>,
    /// Sign with this secret key file (default: the CI runner key, else this machine's key)
    #[arg(long, value_name = "FILE")]
    key: Option<PathBuf>,
    /// The tree to prove: "index" (staged files), "worktree", or a commit or tree revision
    /// (default: the staged files if any are staged, otherwise the working tree)
    #[arg(long, default_value = "auto", value_name = "REV")]
    tree: String,
    /// Do not store the receipt on the receipts branch
    #[arg(long)]
    no_store: bool,
    /// Push the receipts branch to origin afterwards, so others and CI can see it
    #[arg(long)]
    push: bool,
    /// Also write the receipt to a file (one check only)
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Pass a variable through to the command: NAME, or NAME=VALUE (repeatable)
    #[arg(long = "env", value_name = "NAME[=VALUE]")]
    env: Vec<String>,
    /// Stop a check after this many seconds
    #[arg(long, value_name = "SECONDS")]
    timeout: Option<u64>,
    /// Run this command instead of a policy check, after --
    #[arg(last = true, value_name = "COMMAND")]
    command: Vec<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct BriefCli {
    /// Look at this tree: "index" (staged files), "worktree", or a commit (default: staged files if any, else the working tree)
    #[arg(long, value_name = "REV")]
    tree: Option<String>,
    /// A task id (default: the current task)
    #[arg(long)]
    task: Option<String>,
    /// Someone else's work: an exact commit that is not a task here, such as origin/<branch>,
    /// measured and judged as approve --rev signs it
    #[arg(long, value_name = "REVISION", conflicts_with_all = ["tree", "task"])]
    rev: Option<String>,
    /// Write the task's evidence (verdict, plan, ledger, actions, proof files) into a folder
    #[arg(long, value_name = "DIR", conflicts_with_all = ["rev", "promote"])]
    bundle: Option<PathBuf>,
    /// A promotion into this environment instead: what moves, each rule's result, who must sign
    #[arg(long, value_name = "ENV", conflicts_with_all = ["tree", "task", "rev", "fetch"])]
    promote: Option<String>,
    /// Fetch everyone's receipts from origin first
    #[arg(long)]
    fetch: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
#[command(group = clap::ArgGroup::new("note_for").args(["tested", "promote"]).multiple(false))]
struct ApproveCli {
    /// Approve the declared intent, before work (default: the outcome)
    #[arg(long, conflicts_with = "outcome")]
    intent: bool,
    /// Approve the finished outcome (the default)
    #[arg(long)]
    outcome: bool,
    /// Reject instead of approving
    #[arg(long)]
    reject: bool,
    /// Why
    #[arg(long, value_name = "TEXT")]
    reason: Option<String>,
    /// A task id (default: the task that waits for you; if several do, you are asked at a terminal)
    #[arg(long)]
    task: Option<String>,
    /// The tree to approve: "index", "worktree", or a commit (default: what the brief shows)
    #[arg(long, value_name = "REV")]
    tree: Option<String>,
    /// Approve the outcome of an exact commit that is not a task here, such as someone else's
    /// branch fetched from origin (origin/<branch>), judged as a push of it would be
    #[arg(long, value_name = "REVISION", conflicts_with_all = ["intent", "task", "tree", "tested", "skip_testing", "land"])]
    rev: Option<String>,
    /// Read the passphrase from the first line of stdin instead of the terminal
    #[arg(long)]
    passphrase_stdin: bool,
    /// Print the statement to be signed elsewhere (a passkey); sign and store nothing
    #[arg(long, conflicts_with = "passphrase_stdin")]
    unsigned: bool,
    /// File an approval signed elsewhere, if a trusted approver key signed it
    #[arg(long, value_name = "FILE", conflicts_with_all = ["intent", "outcome", "reject", "reason", "task", "tree", "rev", "passphrase_stdin", "unsigned", "tested", "skip_testing", "note", "promote"])]
    signed: Option<PathBuf>,
    /// Sign off on promoting into this environment: your words (--note), answers and confirmations
    #[arg(long, value_name = "ENV", conflicts_with_all = ["intent", "outcome", "task", "tree", "tested", "skip_testing", "land"])]
    promote: Option<String>,
    /// With --promote: an answer to the environment's sign-off questions, in order (repeatable)
    #[arg(long = "answer", value_name = "TEXT", requires = "promote")]
    answers: Vec<String>,
    /// With --promote: a statement the environment asks you to confirm, word for word (repeatable)
    #[arg(long = "confirm", value_name = "TEXT", requires = "promote")]
    confirms: Vec<String>,
    /// With --promote: sign off on merging the environment above back down into this one (with
    /// --rev: on a merge resolved by hand)
    #[arg(long, requires = "promote", conflicts_with = "hotfix")]
    back: bool,
    /// With --promote: sign off on landing this hotfix on the environment, answering its questions
    /// and confirming its statements
    #[arg(long, requires = "promote")]
    hotfix: bool,
    /// Sign off that you tried this change in your own environment (with --note)
    #[arg(long, conflicts_with_all = ["intent", "outcome", "reject", "skip_testing"])]
    tested: bool,
    /// Skip testing, where the policy allows it (with --reason)
    #[arg(long, conflicts_with_all = ["intent", "outcome", "reject", "tested"])]
    skip_testing: bool,
    /// What you tried, for --tested; what you checked, in your own words, for --promote
    #[arg(long, value_name = "TEXT", requires = "note_for")]
    note: Option<String>,
    /// With --unsigned: the person the statement is for (default: git's user.name here). For CI,
    /// which prepares a statement for someone else to sign.
    #[arg(long, value_name = "NAME", requires = "unsigned")]
    approver: Option<String>,
    /// Push the receipts branch to origin afterwards
    #[arg(long)]
    push: bool,
    /// Land the approved change straight away when 05 allows it, without asking
    #[arg(long)]
    land: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct VerifyCli {
    /// A receipt file, or a git object name for a receipt
    receipt: String,
    /// The public key to verify against (default: trusted keys)
    #[arg(long, value_name = "FILE")]
    key: Option<PathBuf>,
    /// Also check the receipt is for this tree: "index", or a commit or tree revision
    #[arg(long, value_name = "REV")]
    tree: Option<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct PolicyCli {
    #[command(subcommand)]
    action: Option<PolicyCmd>,
    /// Change the policy by answering the setup questions again
    #[arg(long)]
    edit: bool,
    /// Ask the setup questions even without a terminal, reading the answers from stdin
    #[arg(long, requires = "edit")]
    guided: bool,
    /// Who works here, setting how strict the rules start: solo, small or regulated
    #[arg(long, requires = "edit", value_name = "TEAM", value_parser = ["solo", "small", "regulated"])]
    team: Option<String>,
    /// The branch finished changes land on
    #[arg(long, requires = "edit", value_name = "BRANCH")]
    target: Option<String>,
    /// An environment and its branch, lowest first (repeatable): dev=main, prod=production, or NAME=BRANCH:LEVEL for another name: dev-eu=eu-main:dev
    #[arg(long = "env", requires = "edit", value_name = "NAME=BRANCH")]
    envs: Vec<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// What the policy says of one action: a command, a tool name or a path
    Check {
        action: String,
        #[command(flatten)]
        common: Common,
    },
    /// Set one setting: use05 policy set testing.local required
    Set {
        /// The setting, as `section.key` (see `use05 policy`)
        setting: String,
        /// The new value, as TOML: required, 2, true, ["a/**", "b/**"]
        value: String,
        #[command(flatten)]
        common: Common,
    },
    /// Add to a list: a path to protect.paths, or a whole rule to require as { when = [...], also = [...] }
    Add {
        setting: String,
        value: String,
        #[command(flatten)]
        common: Common,
    },
    /// Remove from a list: a value, or a rule by its number (from 1) or name
    Remove {
        setting: String,
        value: String,
        #[command(flatten)]
        common: Common,
    },
    /// Sign an organisation floor: a minimum every repository may tighten, never loosen
    #[command(hide = true)]
    OrgSign {
        /// The floor, as a TOML file
        floor: PathBuf,
        #[arg(long)]
        org: String,
        /// The organisation's secret key file
        #[arg(long)]
        key: PathBuf,
        /// Where to write the signed layer
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args)]
struct Plain {
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct AskCli {
    /// The question, as you would put it to the person
    question: Option<String>,
    /// What you would do, so that one word answers it
    #[arg(long, value_name = "TEXT")]
    recommend: Option<String>,
    /// A census item that waits on the answer, as "census: item" (repeatable)
    #[arg(long = "blocks", value_name = "ITEM")]
    blocks: Vec<String>,
    /// Answer question NUMBER (a person, at a terminal); the answer follows
    #[arg(long, value_name = "NUMBER")]
    answer: Option<u32>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct MemoryCli {
    #[command(subcommand)]
    action: Option<MemoryCmd>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
enum MemoryCmd {
    /// Remember one fact
    Add { fact: String },
}

#[derive(Args)]
struct DigestCli {
    /// How far back to look
    #[arg(long, default_value_t = 24)]
    hours: u64,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct SkillsCli {
    #[command(subcommand)]
    action: Option<SkillsCmd>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
enum SkillsCmd {
    /// Copy a skill into the project from a folder or git URL, to read and pin (a person)
    Add {
        source: String,
        /// The git revision to take
        #[arg(long)]
        rev: Option<String>,
    },
}

#[derive(Args)]
struct McpCli {
    #[command(subcommand)]
    action: Option<McpCmd>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
enum McpCmd {
    /// Every connector call recorded on this machine
    Audit,
    /// Run a stdio connector behind the policy: put this in your connector's command
    Proxy {
        /// The server's name, as the rules call it
        name: String,
        #[arg(last = true)]
        command: Vec<String>,
    },
}

#[derive(Args)]
struct AdapterCli {
    /// web, process, ios, android or cloud
    kind: String,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct DoctorCli {
    /// Break each guard on purpose and see that it holds
    #[arg(long)]
    self_test: bool,
    /// What 05 has held back here, counted from this machine's records
    #[arg(long)]
    stats: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct BypassCli {
    /// Why you are overriding the block
    #[arg(long, value_name = "TEXT")]
    reason: String,
    /// How long it lasts
    #[arg(long, default_value_t = 4, value_name = "HOURS")]
    hours: u32,
    /// The tree to let through: "index", "worktree", or a commit (default: what the brief shows)
    #[arg(long, value_name = "REV", conflicts_with = "promote")]
    tree: Option<String>,
    /// Bypass one rule of promoting into this environment instead (with --rule), for its exact commit
    #[arg(long, value_name = "ENV", requires = "rule")]
    promote: Option<String>,
    /// With --promote: the rule to bypass, by its name in the policy (soak, untasked, ...)
    #[arg(long, value_name = "NAME", requires = "promote")]
    rule: Option<String>,
    /// With --promote: a rule of merging the environment above back down into this one
    #[arg(long, requires = "promote")]
    back: bool,
    /// Read the passphrase from the first line of stdin instead of the terminal
    #[arg(long, conflicts_with = "promote")]
    passphrase_stdin: bool,
    /// Push the receipts branch to origin afterwards
    #[arg(long)]
    push: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct HookCli {
    /// `claude-code`, `codex`, or `generic` for any other agent
    agent: String,
    /// The hook event name
    event: String,
}

#[derive(Args)]
struct GateCli {
    /// Run as a git hook: `pre-push`
    #[arg(long, value_name = "HOOK")]
    git_hook: Option<String>,
    /// Run in CI: prove the required checks, then gate the HEAD tree
    #[arg(long)]
    ci: bool,
    #[arg(long, value_name = "REV")]
    tree: Option<String>,
    /// In CI: push the runner's receipts branch afterwards, so its seals outlive the job
    #[arg(long)]
    push: bool,
    /// Remaining arguments from git (remote name and url)
    #[arg(trailing_var_arg = true, hide = true)]
    rest: Vec<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct FinishCli {
    /// What was done, in the author's own words. An assertion, never a fact.
    #[arg(long)]
    outcome: Option<String>,
    #[arg(long)]
    task: Option<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Create a key pair at PATH (and PATH.pub), or --approver for your approval key
    New {
        /// Where to write the key (not with --approver)
        path: Option<PathBuf>,
        /// Make your approval key: Touch ID on a Mac that has it, else opened by a passphrase
        #[arg(long)]
        approver: bool,
        /// With --approver: keep it in the Mac's Secure Enclave, used with Touch ID
        #[arg(long, conflicts_with = "passphrase")]
        touch_id: bool,
        /// With --approver: protect it with a passphrase instead of Touch ID
        #[arg(long)]
        passphrase: bool,
        /// Read the passphrase from the first line of stdin instead of the terminal
        #[arg(long)]
        passphrase_stdin: bool,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the public keys this machine uses
    Show {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct LandCli {
    /// A task id (default: the current task)
    #[arg(long)]
    task: Option<String>,
    /// Push the landing branch to origin afterwards, without asking
    #[arg(long)]
    push: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct PromoteCli {
    /// The environment or destination to promote into, by its name in the policy: uat, prod, public
    env: String,
    /// Evaluate every rule and change nothing
    #[arg(long, conflicts_with_all = ["confirm", "rollback", "no_wait"])]
    check: bool,
    /// Push, and leave confirming the deploy to `use05 promote <env> --confirm`
    #[arg(long, conflicts_with = "confirm")]
    no_wait: bool,
    /// Confirm what the environment runs now with its probes and smoke checks (CI can run this)
    #[arg(long, conflicts_with = "rollback")]
    confirm: bool,
    /// Roll the environment back to where its newest promotion found it, with a new commit
    #[arg(long)]
    rollback: bool,
    /// Merge the environment above this one back into it, as a merge commit (after a hotfix)
    #[arg(long, conflicts_with_all = ["confirm", "rollback", "no_wait"])]
    back: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct DiscardCli {
    /// The task's id, or the start of it
    task: Option<String>,
    /// Print the statement for a passkey to sign elsewhere, co-signed here; discard nothing
    #[arg(long, conflicts_with = "signed")]
    unsigned: bool,
    /// Discard as a signed statement this machine prepared says
    #[arg(long, value_name = "FILE")]
    signed: Option<PathBuf>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
struct UninstallCli {
    #[command(flatten)]
    common: Common,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Usage mistakes exit 6 (invalid request) so exit 2 always means "denied".
            let code = if e.use_stderr() { 6 } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };

    let Some(command) = cli.command else {
        return cmd::status::run_bare();
    };

    match command {
        Cmd::Init(a) if a.plugin.is_some() => emit(&cmd::setup_extras::plugin(a.plugin.as_deref().unwrap_or(std::path::Path::new("."))), a.common.json),
        Cmd::Init(a) if a.managed_settings => emit(&cmd::setup_extras::managed(a.common.repo), a.common.json),
        Cmd::Init(a) => {
            let flags = match setup_flags(a.team.as_deref(), a.target, &a.envs) {
                Ok(f) => f,
                Err(e) => return emit(&report::Report::error("init", "USAGE", e, None, 6), a.common.json),
            };
            let interactive = a.guided || (!a.defaults && terminal());
            let scan = if a.no_scan { Some(false) } else { a.scan.then_some(true) };
            let scan_with = a.scan_with.as_deref().and_then(cmd::scan::Agent::parse);
            emit(&cmd::init::run(cmd::init::Args { ci: a.ci, no_hooks: a.no_hooks, shared_hooks: a.shared_hooks || !a.this_checkout_only, share: a.shared_hooks, join: a.join, no_agents_md: a.no_agents_md, repo: a.common.repo, interactive, flags, scan, scan_with }), a.common.json)
        }
        Cmd::Start(a) => emit(
            &cmd::start::run(cmd::start::Args {
                title: a.title,
                goal: a.goal,
                scope: a.scope,
                exclude: a.exclude,
                check: a.check,
                no_new_deps: a.no_new_deps,
                card: a.card,
                class: a.class,
                census: a.census,
                criterion: a.criterion,
                analysis: a.analysis,
                hotfix: a.hotfix,
                session: a.session,
                repo: a.common.repo,
            }),
            a.common.json,
        ),
        Cmd::Census(a) => {
            use cmd::census::{Action, run};
            let (action, common) = match a.action {
                None => (Action::List { name: None }, a.common),
                Some(CensusCmd::Start { name, items, common }) => (Action::Start { name, items }, common),
                Some(CensusCmd::Done { name, items, by, common }) => (Action::Done { name, items, by }, common),
                Some(CensusCmd::Exempt { name, items, reason, common }) => (Action::Exempt { name, items, reason }, common),
            };
            emit(&run(action, common.repo), common.json)
        }
        Cmd::Review(a) => emit(&cmd::review::run(&a.role, a.pass && !a.block, a.note.as_deref().unwrap_or(""), a.analysis, a.common.repo), a.common.json),
        Cmd::Prove(a) => emit(
            &cmd::prove::run(cmd::prove::Args {
                names: a.names,
                command: a.command,
                key: a.key,
                tree: a.tree,
                repo: a.common.repo,
                out: a.out,
                timeout: a.timeout,
                env: a.env,
                no_store: a.no_store,
                push: a.push,
                policy_rev: None,
                task: None,
            }),
            a.common.json,
        ),
        Cmd::Brief(a) if a.bundle.is_some() => emit(&cmd::setup_extras::bundle(a.bundle.as_deref().unwrap_or(std::path::Path::new(".")), a.task.as_deref(), a.common.repo), a.common.json),
        Cmd::Brief(a) if a.promote.is_some() => cmd::brief::run_promote(&a.common.repo, a.promote.as_deref().unwrap_or_default(), a.common.json),
        Cmd::Brief(a) => cmd::brief::run(&a.common.repo, a.task.as_deref(), a.tree.as_deref(), a.rev.as_deref(), a.fetch, a.common.json),
        Cmd::Approve(a) => emit(
            &cmd::approve::run_approve(cmd::approve::ApproveArgs {
                intent: a.intent,
                outcome: a.outcome,
                interactive: terminal() && !a.common.json && !a.passphrase_stdin,
                reject: a.reject,
                reason: a.reason,
                task: a.task,
                tree: a.tree,
                base: None,
                rev: a.rev,
                passphrase_stdin: a.passphrase_stdin,
                push: a.push,
                land: a.land,
                unsigned: a.unsigned,
                signed: a.signed,
                tested: a.tested,
                skip_testing: a.skip_testing,
                note: a.note,
                approver: a.approver,
                promote: a.promote,
                answers: a.answers,
                confirms: a.confirms,
                back: a.back,
                hotfix: a.hotfix,
                repo: a.common.repo,
            }),
            a.common.json,
        ),
        Cmd::Verify(a) => emit(&cmd::verify::run(cmd::verify::Args { receipt: a.receipt, key: a.key, tree: a.tree, repo: a.common.repo }), a.common.json),
        Cmd::Policy(a) => match a.action {
            Some(PolicyCmd::Check { action, common }) => emit(&cmd::capability::check(&action, common.repo), common.json),
            Some(PolicyCmd::OrgSign { floor, org, key, out }) => emit(&cmd::policy::org_sign(&floor, &org, &key, &out), a.common.json),
            Some(PolicyCmd::Set { setting, value, common }) => emit(&cmd::policy::one_rule(&common.repo, use05_policy_edit::edit::Op::Set, &setting, &value), common.json),
            Some(PolicyCmd::Add { setting, value, common }) => emit(&cmd::policy::one_rule(&common.repo, use05_policy_edit::edit::Op::Add, &setting, &value), common.json),
            Some(PolicyCmd::Remove { setting, value, common }) => emit(&cmd::policy::one_rule(&common.repo, use05_policy_edit::edit::Op::Remove, &setting, &value), common.json),
            None if a.edit => {
                let flags = match setup_flags(a.team.as_deref(), a.target, &a.envs) {
                    Ok(f) => f,
                    Err(e) => return emit(&report::Report::error("policy", "USAGE", e, None, 6), a.common.json),
                };
                emit(&cmd::policy::edit(&a.common.repo, a.guided || terminal(), &flags), a.common.json)
            }
            None => emit(&cmd::policy::run(&a.common.repo), a.common.json),
        },
        Cmd::Doctor(a) if a.self_test => emit(&cmd::setup_extras::self_test(a.common.repo), a.common.json),
        Cmd::Doctor(a) if a.stats => emit(&cmd::stats::run(&a.common.repo), a.common.json),
        Cmd::Ask(a) => {
            // With `--answer`, the words are the answer, not a question.
            let (question, reply) = if a.answer.is_some() { (None, a.question) } else { (a.question, None) };
            emit(&cmd::work::ask(cmd::work::Ask { question, recommend: a.recommend, blocks: a.blocks, answer: a.answer, reply, repo: a.common.repo }), a.common.json)
        }
        Cmd::Memory(a) => emit(&cmd::work::memory(a.action.map(|MemoryCmd::Add { fact }| fact), a.common.repo), a.common.json),
        Cmd::Handoff(a) => emit(&cmd::work::handoff(a.common.repo), a.common.json),
        Cmd::Digest(a) => emit(&cmd::work::digest(a.hours, a.common.repo), a.common.json),
        Cmd::Skills(a) => match a.action {
            Some(SkillsCmd::Add { source, rev }) => emit(&cmd::capability::skills_add(&source, rev.as_deref(), a.common.repo), a.common.json),
            None => emit(&cmd::capability::skills_list(a.common.repo), a.common.json),
        },
        Cmd::Mcp(a) => match a.action {
            Some(McpCmd::Audit) => emit(&cmd::capability::mcp_audit(a.common.repo), a.common.json),
            Some(McpCmd::Proxy { name, command }) => cmd::capability::proxy(&name, &command, a.common.repo),
            None => emit(&cmd::capability::mcp_list(a.common.repo), a.common.json),
        },
        Cmd::Adapter(a) => emit(&cmd::setup_extras::adapter(&a.kind, a.common.repo), a.common.json),
        Cmd::Doctor(a) => cmd::doctor::run(&a.common.repo, a.common.json),
        Cmd::Bypass(a) => emit(
            &cmd::approve::run_bypass(cmd::approve::BypassArgs { reason: a.reason, hours: a.hours, tree: a.tree, passphrase_stdin: a.passphrase_stdin, promote: a.promote, rule: a.rule, back: a.back, interactive: terminal() && !a.common.json, push: a.push, repo: a.common.repo }),
            a.common.json,
        ),
        Cmd::Hook(a) => cmd::hook::run(&a.agent, &a.event),
        Cmd::Gate(a) => cmd::gate::run(cmd::gate::Args { git_hook: a.git_hook, ci: a.ci, tree: a.tree, push: a.push, remote: a.rest, repo: a.common.repo, json: a.common.json }),
        Cmd::Land(a) => emit(&cmd::land::run(&a.common.repo, a.task.as_deref(), a.push, terminal() && !a.common.json), a.common.json),
        Cmd::Promote(a) => {
            let interactive = terminal() && !a.common.json;
            // A destination (D93): promoted with the same command, and with no deploy, rollback or back-merge.
            let destination = cmd::destination::named(&a.common.repo, &a.env).is_some();
            let report = match (a.check, a.confirm, a.rollback) {
                _ if destination && (a.back || a.confirm || a.rollback || a.no_wait) => {
                    let flag = [(a.back, "--back"), (a.confirm, "--confirm"), (a.rollback, "--rollback"), (a.no_wait, "--no-wait")].into_iter().find(|(on, _)| *on).map_or("", |(_, f)| f);
                    cmd::destination::not_for_a_destination(&a.env, flag)
                }
                (true, _, _) if destination => cmd::destination::run_check(&a.common.repo, &a.env),
                _ if destination => cmd::destination::run(&a.common.repo, &a.env, interactive),
                (true, _, _) if a.back => cmd::hotfix::run_back_check(&a.common.repo, &a.env),
                _ if a.back => cmd::hotfix::run_back(&a.common.repo, &a.env, interactive),
                (true, _, _) => cmd::promote::run_check(&a.common.repo, &a.env),
                (_, true, _) => cmd::deploy::run_confirm(&a.common.repo, &a.env, interactive),
                (_, _, true) => cmd::deploy::run_rollback(&a.common.repo, &a.env, !a.no_wait, interactive),
                _ => cmd::promote::run(&a.common.repo, &a.env, !a.no_wait, interactive),
            };
            emit(&report, a.common.json)
        }
        Cmd::Discard(a) => emit(&cmd::discard::run(&a.common.repo, a.task.as_deref(), a.unsigned, a.signed.as_deref()), a.common.json),
        Cmd::Finish(a) => emit(&cmd::start::finish(&a.common.repo, a.task.as_deref(), a.outcome.as_deref()), a.common.json),
        Cmd::Key { action } => match action {
            KeyCmd::New { path, approver, touch_id, passphrase, passphrase_stdin, json } => {
                let protection = if touch_id { Some(true) } else if passphrase || passphrase_stdin { Some(false) } else { None };
                emit(&cmd::approve::key_new(path, approver, passphrase_stdin, protection), json)
            }
            KeyCmd::Show { json } => emit(&cmd::approve::key_show(), json),
        },
        Cmd::Uninstall(a) => emit(&cmd::init::uninstall(&a.common.repo), a.common.json),
        Cmd::External(argv) => extend::run_command(&argv),
    }
}

/// A person at a terminal to answer questions: stdin, and stderr where the questions go.
fn terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// The setup answers given as flags.
fn setup_flags(team: Option<&str>, target: Option<String>, envs: &[String]) -> Result<cmd::setup::Flags, String> {
    Ok(cmd::setup::Flags {
        team: team.and_then(use05_core::setup::Team::from_name),
        target,
        envs: envs.iter().map(|e| cmd::setup::Flags::parse_env(e)).collect::<Result<_, _>>()?,
    })
}
