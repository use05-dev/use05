//! Silent scope reduction: a change that leaves work out and says nothing. Line-based and
//! deterministic over the lines a change adds. It is applied only to a task under a contract.
//!
//! Weakened tests are found by [`crate::weakening`]; this covers the rest.

use std::collections::HashSet;
use std::path::Path;

use crate::error::Result;
use crate::git::{self, Change};
use crate::weakening::{Class, classify, has_skip};

/// The kinds a plan may name in `allow`.
pub const KINDS: &[&str] = &["todo", "skip", "flag-off", "config", "tests", "baseline", "commented", "swallow", "mock"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shrink {
    pub kind: &'static str,
    pub path: String,
    pub line: Option<usize>,
}

const MARKERS: &[&str] = &["TODO", "FIXME", "XXX"];

/// A marker in a comment, or a Rust macro that stands in for code.
fn has_todo(line: &str) -> bool {
    if line.contains("todo!(") || line.contains("unimplemented!(") {
        return true;
    }
    let Some(comment) = ["//", "#", "/*", "<!--", "-- ", "* "].iter().filter_map(|m| line.find(m)).min() else { return false };
    let said = &line[comment..];
    MARKERS.iter().any(|m| {
        said.match_indices(m).any(|(i, _)| {
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
            !said[..i].ends_with(word) && !said[i + m.len()..].starts_with(word)
        })
    })
}

/// A test narrowed to one: every other test stops running.
fn has_only(line: &str) -> bool {
    ["it.only(", "test.only(", "describe.only(", "fit(", "fdescribe("].iter().any(|n| {
        line.match_indices(n).any(|(i, _)| !line[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.'))
    })
}

/// A flag or feature switch added already off.
fn has_flag_off(line: &str) -> bool {
    let lower: String = line.to_lowercase().chars().filter(|c| !c.is_whitespace()).collect();
    // `useState(false)` is a screen's own state, closed until opened.
    if !(lower.contains("flag") || lower.contains("feature")) || lower.contains("usestate(") {
        return false;
    }
    ["=false", ":false", ",false)", "(false)"].iter().any(|n| {
        lower.match_indices(n).any(|(i, _)| {
            // `flag == false` reads a flag; it does not set one.
            !(n.starts_with('=') && lower[..i].ends_with(['=', '!', '<', '>']))
        })
    })
}

/// Code left in as a comment.
fn is_commented_code(line: &str) -> bool {
    let line = line.trim();
    let Some(rest) = line.strip_prefix("//").or_else(|| line.strip_prefix("# ")) else { return false };
    let rest = rest.trim();
    let starts = ["const ", "let ", "var ", "if (", "if(", "for (", "while (", "return ", "await ", "import ", "export ", "function ", "def ", "fn ", "this.", "self."];
    starts.iter().any(|s| rest.starts_with(s)) && rest.ends_with([';', '{', '}', ')', ':'])
}

/// An error caught and dropped.
fn swallows(line: &str) -> bool {
    let tight: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    let empty_catch = tight.contains("catch{}") || tight.find("catch(").is_some_and(|i| tight[i..].find("){}").is_some_and(|j| !tight[i + 6..i + j].contains(['{', ';'])));
    empty_catch || tight.contains(".catch(()=>{})") || tight.contains(".catch(()=>null)") || tight.ends_with("except:pass") || tight.contains("exceptException:pass")
}

/// A stand-in for the real thing, outside the tests.
fn mocks(line: &str) -> bool {
    ["jest.mock(", "vi.mock(", "unittest.mock", "sinon.stub(", "mockReturnValue(", "mockResolvedValue("].iter().any(|m| line.contains(m))
}

/// Settings that decide what the checks check.
fn is_check_config(path: &str) -> bool {
    if classify(path) == Class::Verification {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with(".eslintrc") || name.starts_with("eslint.config.") || name.starts_with(".stylelintrc") || (name.starts_with("tsconfig") && name.ends_with(".json")) || ["ruff.toml", "clippy.toml", ".flake8", "mypy.ini", ".golangci.yml", ".eslintignore"].contains(&name)
}

/// Prose says "TODO" and "feature: false" without leaving anything out.
fn is_prose(path: &str) -> bool {
    [".md", ".mdx", ".txt", ".rst", ".adoc"].iter().any(|e| path.ends_with(e))
}

/// Would this added line be found as `kind`? For the self-test.
pub fn finds(line: &str, kind: &str) -> bool {
    match kind {
        "todo" => has_todo(line),
        "skip" => has_skip(line) || has_only(line),
        "flag-off" => has_flag_off(line),
        "commented" => is_commented_code(line),
        "swallow" => swallows(line),
        "mock" => mocks(line),
        _ => false,
    }
}

pub fn analyse(top: &Path, base: Option<&str>, target: &str, changes: &[Change]) -> Result<Vec<Shrink>> {
    let mut out = Vec::new();
    for change in changes.iter().filter(|c| is_check_config(&c.path)) {
        out.push(Shrink { kind: "config", path: change.path.clone(), line: None });
    }
    for change in changes.iter().filter(|c| c.status != 'A' && is_baseline(&c.path)) {
        out.push(Shrink { kind: "baseline", path: change.path.clone(), line: None });
    }
    for (path, line, text) in added(top, base, target, changes, |p| !is_prose(p), |p| !is_prose(p))? {
        // In a source file `.skip` is an iterator method; only in tests is it a skipped test.
        let is_test = classify(&path) == Class::Tests;
        let mut found = |kind| out.push(Shrink { kind, path: path.clone(), line: Some(line) });
        if has_todo(&text) {
            found("todo");
        }
        if (is_test && (has_skip(&text) || has_only(&text))) || text.trim_start().starts_with("#[ignore") {
            found("skip");
        }
        if !is_test && has_flag_off(&text) {
            found("flag-off");
        }
        if is_commented_code(&text) {
            found("commented");
        }
        if !is_test && swallows(&text) {
            found("swallow");
        }
        if !is_test && mocks(&text) {
            found("mock");
        }
    }
    Ok(out)
}

/// The lines a change adds to the wanted files, as (path, line number, text), in path order. A line
/// moved from one place to another, from a deleted file too, was not added.
pub fn added(top: &Path, base: Option<&str>, target: &str, changes: &[Change], wanted: impl Fn(&str) -> bool, from: impl Fn(&str) -> bool) -> Result<Vec<(String, usize, String)>> {
    let mut paths: Vec<&str> = changes.iter().filter(|c| c.status != 'D' && wanted(&c.path)).map(|c| c.path.as_str()).collect();
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    paths.sort();
    let all: HashSet<String> = changes.iter().filter(|c| from(&c.path) || wanted(&c.path)).map(|c| c.path.clone()).collect();
    let hunks = git::hunks_by_path(top, base, target, &all)?;
    let of = |path: &str| -> Result<git::Hunks> {
        match hunks.get(path) {
            Some(h) => Ok(h.clone()),
            None => git::diff_hunks(top, base, target, path),
        }
    };
    let mut removed: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for path in all.iter().filter(|p| from(p)) {
        for (_, line) in of(path)?.0 {
            *removed.entry(line.trim().to_string()).or_default() += 1;
        }
    }
    let mut out = Vec::new();
    for path in paths {
        for (line, text) in of(path)?.1 {
            match removed.get_mut(text.trim()).filter(|n| **n > 0) {
                Some(left) => *left -= 1,
                None => out.push((path.to_string(), line, text)),
            }
        }
    }
    Ok(out)
}

/// A recorded picture the tests compare against: changing one changes what passing means.
fn is_baseline(path: &str) -> bool {
    let lower = path.to_lowercase();
    [".png", ".jpg", ".jpeg", ".webp"].iter().any(|e| lower.ends_with(e))
        && lower.rsplit_once('/').is_some_and(|(dirs, _)| ["snapshot", "screenshot", "baseline"].iter().any(|w| dirs.contains(w)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_count_in_comments_and_stand_in_macros_only() {
        for yes in ["// TODO: the rest", "  # FIXME later", "let x = 1; /* XXX */", "    todo!()", "<!-- TODO -->"] {
            assert!(has_todo(yes), "{yes}");
        }
        for no in ["let todo_list = todos();", "render(<TodoItem />)", "const label = 'TODO';", "// mastodon"] {
            assert!(!has_todo(no), "{no}");
        }
    }

    #[test]
    fn a_flag_set_off_counts_and_reading_one_does_not() {
        for yes in ["const FEATURE_IDLE = false;", "  featureIdleServices: false,", "idle_flag = False", "flags.define('idle', false)"] {
            assert!(has_flag_off(yes), "{yes}");
        }
        for no in ["if (flag == false) {", "assert feature_on != False", "enabled: false", "const FEATURE_IDLE = true;"] {
            assert!(!has_flag_off(no), "{no}");
        }
    }

    #[test]
    fn commented_code_dropped_errors_and_stand_ins_are_told_from_prose() {
        for yes in ["// const x = 1;", "  # return value)", "// if (ready) {"] {
            assert!(is_commented_code(yes), "{yes}");
        }
        for no in ["// if the cart is empty, nothing is shown", "// returns the total", "x = 1; // const"] {
            assert!(!is_commented_code(no), "{no}");
        }
        for yes in ["} catch {}", "try { a() } catch (e) {}", "load().catch(() => {})", "except: pass"] {
            assert!(swallows(yes), "{yes}");
        }
        for no in ["} catch (e) { report(e) }", "} catch (e) {", "load().catch(report)"] {
            assert!(!swallows(no), "{no}");
        }
        assert!(mocks("vi.mock('./api')") && !mocks("const mocked = false"));
    }

    #[test]
    fn a_focused_test_counts_and_a_method_named_fit_does_not() {
        assert!(has_only("it.only('x', () => {})"));
        assert!(has_only("  fdescribe('x', () => {})"));
        assert!(!has_only("model.fit(data)"));
        assert!(!has_only("profit(x)"));
    }
}
