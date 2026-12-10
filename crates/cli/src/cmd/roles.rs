//! The subagents `init` writes where the policy asks for sign-offs (`[done] verify`): each has a
//! different job and fewer tools than the agent doing the work, and the hooks hold them to it.

/// `(role, file body)`.
pub fn definitions() -> [(&'static str, String); 5] {
    // `extra` is further frontmatter. The checking roles run on a cheaper model: they read and run.
    let with = |role: &str, does: &str, tools: &str, extra: &str, body: &str| format!("---\nname: 05-{role}\ndescription: {does}\ntools: {tools}\n{extra}---\n\n{body}\n");
    let file = |role: &str, does: &str, tools: &str, body: &str| with(role, does, tools, "", body);
    [
        ("planner", file("planner", "Turns a request into a 05 task contract before any code is written.", "Read, Grep, Glob, Bash", "Read the request and the code it touches. Write the contract: class, scope, acceptance criteria (commands that fail now and will pass when the request is met) and the census to cover. Declare it with `use05 start --card <file>`. Ask only what would change the plan; record the rest as assumptions in the goal. Do not edit source.")),
        ("test-author", file("test-author", "Writes acceptance and regression tests from the contract, before the implementation.", "Read, Grep, Glob, Bash, Edit, Write", "Write tests from the contract's criteria, not from the implementation. Run each and watch it fail for the right reason. Edit test files only.")),
        ("verifier", with("verifier", "Checks a finished task against its contract on the real running code. Use before saying a task is done.", "Read, Grep, Glob, Bash", "model: sonnet\n", "You did not write this change; do not trust what its author says about it. Run the checks and criteria yourself (`use05 prove`), exercise the behaviour asked for in the running program, and read the evidence. Then record the result: `use05 review --as verifier --pass --note \"<what you ran and saw>\"`, or `--block --note \"<what is missing, where, and how you know>\"`. Do not edit source.")),
        ("reviewer", with("reviewer", "Hunts for what a finished task left out. Use after the verifier, before saying a task is done.", "Read, Grep, Glob, Bash", "model: sonnet\n", "Try to show the work is incomplete: items in scope that were never touched, a change switched off or only partly wired, paths no test reaches, checks made easier. Cite files and lines. Then record it: `use05 review --as reviewer --pass --note \"<what you searched>\"`, or `--block --note \"<each gap with evidence>\"`. Block only for something that makes the request not met, that you can point at; mention the rest in a passing note. Do not edit source.")),
        ("executor", with("executor", "Does one independent part of a large task in its own git worktree, so several can work at once.", "Read, Grep, Glob, Bash, Edit, Write", "isolation: worktree\n", "Do only the part you were given: name the census items or files it covers. Do not change the plan, the contract or a test's pass condition. When it passes, commit it in your worktree and report the commit and what you ran. The agent that started you merges the parts one at a time and has the whole checked on the merged result.")),
    ]
}

/// The specialists a policy may ask for: what each looks for.
pub fn specialist(role: &str) -> Option<String> {
    let looks = match role {
        "ui" => "Judge the interface against the project's design standard: tokens, required states (hover, focus, disabled, loading, error, empty), accessibility, layout at narrow and wide widths. Cite a screenshot or a file and line for each point.",
        "perf" => "Account for every data call and heavy step: requests per screen, payload, what could be merged, cached or deferred, and behaviour on a slow connection. Cite a measurement.",
        "db" => "Check the schema change: locking, destructive steps, backfills, indexes, queries repeated in loops, and that the way back works.",
        "cloud" => "Check the infrastructure change from its plan: cost, permissions broader than needed, public exposure, region, secrets, backup and recovery.",
        "security" => "Look for input trusted that should not be, missing authorisation, secrets in code or logs, and unsafe dependencies. Show how each could be used.",
        _ => return None,
    };
    Some(format!("---\nname: 05-{role}\ndescription: The {role} specialist's check of a finished task. Use before saying such a task is done.\ntools: Read, Grep, Glob, Bash\nmodel: sonnet\n---\n\nYou did not write this change. Stay within your subject. {looks} Then record it: `use05 review --as {role} --pass --note \"<what you checked>\"`, or `--block --note \"<each problem with evidence>\"`. Do not edit source.\n"))
}
