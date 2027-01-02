//! An integration test that starts a workspace binary must point its home at a
//! scratch folder. Without that the binary reads the developer's real home.
//!
//! A file that spawns a binary has to set both `HOME` and `USERPROFILE`, or
//! carry a line `// home-isolation: exempt (<reason>)` that says why the
//! binaries it starts never read a home.
//!
//! The variables are not enough for the agent: it expands a `~` over the host's
//! user list. In a file that starts `lodeline`, each statement that names `run`,
//! `doctor` or `paths` has to pass `--pin-user-home` or call a fn of that file that
//! does.
//!
//! The hook finds a running agent at a default socket path that no home variable
//! moves. Each spawn of `lodeline-hook` has to call `.env` with `LODELINE_HOOK_SOCKET`,
//! or with `LODELINE_HOOK_DECIDE_SOCKET` when it passes `--enforce`, before the
//! first `if` that follows it.
//!
//! These two checks read tokens, not the program. They miss:
//! - two argument lists in one statement, which share one pin
//! - a pin that an `if`, a `match` or a closure inside the statement leaves out
//! - a socket that a `match`, a loop or a closure after the spawn may not set
//! - a pinning fn named like another method, except the `Command` methods
//! - `run` passed through a variable, a constant or `OsStr::new`
//! - a binary started without `Command::new` or `CARGO_BIN_EXE_`

use std::path::{Path, PathBuf};

mod support;
use support::scan::workspace_files;

const SPAWN_MARKERS: &[&str] = &[
    "CARGO_BIN_EXE_",
    "assert_cmd",
    "cargo_bin",
    "Command::new(\"lodeline",
];
/// A helper with one of these names would excuse the `Command` method of that name.
const COMMAND_METHODS: &[&str] = &[
    "new",
    "arg",
    "args",
    "env",
    "envs",
    "env_remove",
    "env_clear",
    "current_dir",
    "stdin",
    "stdout",
    "stderr",
    "output",
    "status",
    "spawn",
];
const HOOK_BIN: &str = "CARGO_BIN_EXE_lodeline-hook";
const EXEMPT_PREFIX: &str = "// home-isolation: exempt (";

fn has_exemption(source: &str) -> bool {
    source.lines().any(|line| {
        line.trim()
            .strip_prefix(EXEMPT_PREFIX)
            .and_then(|rest| rest.strip_suffix(')'))
            .is_some_and(|reason| !reason.trim().is_empty())
    })
}

/// The files in `files` that spawn a binary and neither isolate the home nor
/// carry an exemption.
fn leaking(files: &[(PathBuf, String)]) -> Vec<&Path> {
    files
        .iter()
        .filter(|(_, src)| SPAWN_MARKERS.iter().any(|m| src.contains(m)))
        .filter(|(_, src)| !(src.contains("\"HOME\"") && src.contains("\"USERPROFILE\"")))
        .filter(|(_, src)| !has_exemption(src))
        .map(|(path, _)| path.as_path())
        .collect()
}

/// A token of Rust source: a string literal, a word, or one punctuation mark.
struct Token {
    /// Byte offset in the source.
    at: usize,
    /// A string literal of any kind is written as `"content"`.
    text: String,
}

/// The tokens of `src` without comments and white space.
fn tokens(src: &str) -> Vec<Token> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(c) = src[at..].chars().next() {
        let rest = &src[at..];
        let hashes = rest
            .strip_prefix('r')
            .map(|r| r.len() - r.trim_start_matches('#').len())
            .filter(|n| rest[1 + n..].starts_with('"'));
        let (len, text) = if rest.starts_with("//") {
            (rest.find('\n').unwrap_or(rest.len()), None)
        } else if rest.starts_with("/*") {
            (rest.find("*/").map_or(rest.len(), |end| end + 2), None)
        } else if let Some(n) = hashes {
            let close = format!("\"{}", "#".repeat(n));
            let body = &rest[n + 2..];
            let end = body.find(&close).unwrap_or(body.len());
            let len = n + 2 + end + close.len();
            (len.min(rest.len()), Some(format!("\"{}\"", &body[..end])))
        } else if c == '"' {
            let mut escaped = false;
            let end = rest.char_indices().skip(1).find(|&(_, c)| {
                let closes = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                closes
            });
            let len = end.map_or(rest.len(), |(i, _)| i + 1);
            (len, Some(rest[..len].to_string()))
        } else if c == '\'' {
            // A char literal, so that a quote or a bracket in it is not read as one.
            let mut chars = rest.chars().skip(1);
            let len = match (chars.next(), chars.next()) {
                (Some('\\'), _) => rest[3..].find('\'').map_or(1, |i| i + 4),
                (Some(inner), Some('\'')) => inner.len_utf8() + 2,
                _ => 1,
            };
            (len, Some(rest[..len].to_string()))
        } else if word(c) {
            let len = rest.find(|c| !word(c)).unwrap_or(rest.len());
            (len, Some(rest[..len].to_string()))
        } else {
            let text = (!c.is_whitespace()).then(|| c.to_string());
            (c.len_utf8(), text)
        };
        out.extend(text.map(|text| Token { at, text }));
        at += len;
    }
    out
}

fn starts_with(tokens: &[Token], wanted: &[&str]) -> bool {
    tokens.len() >= wanted.len() && wanted.iter().zip(tokens).all(|(w, t)| t.text == *w)
}

fn has(tokens: &[Token], wanted: &[&str]) -> bool {
    (0..tokens.len()).any(|i| starts_with(&tokens[i..], wanted))
}

/// The white space before `at` on its line, when nothing else is before it.
fn indent(src: &str, at: usize) -> Option<&str> {
    let before = &src[src[..at].rfind('\n').map_or(0, |i| i + 1)..at];
    before.trim().is_empty().then_some(before)
}

/// The pieces of `tokens` that end at a `;` or at a `}` that begins its line.
fn statements<'a>(src: &str, tokens: &'a [Token]) -> Vec<&'a [Token]> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, token) in tokens.iter().enumerate() {
        if token.text == ";" || (token.text == "}" && indent(src, token.at).is_some()) {
            out.push(&tokens[start..=i]);
            start = i + 1;
        }
    }
    out.push(&tokens[start..]);
    out
}

/// Whether the statement names `run` as an argument, or `doctor` or `paths`.
fn names_user_list_command(statement: &[Token]) -> bool {
    let mut open = Vec::new();
    for (i, token) in statement.iter().enumerate() {
        match token.text.as_str() {
            "(" | "[" | "{" => open.push(i),
            ")" | "]" | "}" => {
                open.pop();
            }
            "\"doctor\"" | "\"paths\"" => return true,
            // In an array, or the argument of `.arg(`.
            "\"run\""
                if open.last().is_some_and(|&o| {
                    statement[o].text == "[" || (o > 0 && statement[o - 1].text == "arg")
                }) =>
            {
                return true
            }
            _ => {}
        }
    }
    false
}

/// The fns of `src` whose body passes the pin flag. A body ends at the first `}` that
/// begins a line with the indent of its `fn` line, as rustfmt writes it.
fn pin_helpers<'a>(src: &str, tokens: &'a [Token]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for (i, pair) in tokens.windows(2).enumerate() {
        let [keyword, name] = pair else { continue };
        if keyword.text != "fn" || COMMAND_METHODS.contains(&name.text.as_str()) {
            continue;
        }
        let line = &src[src[..keyword.at].rfind('\n').map_or(0, |n| n + 1)..];
        let margin = &line[..line.len() - line.trim_start().len()];
        let pins = tokens[i..]
            .iter()
            .take_while(|t| t.text != "}" || indent(src, t.at) != Some(margin))
            .any(|t| t.text == "\"--pin-user-home\"");
        if pins {
            out.push(name.text.as_str());
        }
    }
    out
}

/// The statements that start a command of the agent that reads the host's user list
/// and do not pin a home.
fn unpinned(files: &[(PathBuf, String)]) -> Vec<(&Path, String)> {
    let mut out = Vec::new();
    for (path, src) in files {
        if !src.contains("CARGO_BIN_EXE_lodeline\")") || has_exemption(src) {
            continue;
        }
        let tokens = tokens(src);
        let helpers = pin_helpers(src, &tokens);
        for statement in statements(src, &tokens) {
            if names_user_list_command(statement)
                && !has(statement, &["\"--pin-user-home\""])
                && !helpers.iter().any(|h| has(statement, &[h, "("]))
            {
                let text = src[statement[0].at..].split_inclusive(';').next().unwrap();
                out.push((path.as_path(), text.to_string()));
            }
        }
    }
    out
}

/// The line of each spawn of the hook that leaves the socket it uses at its default
/// path. A spawn runs from its `Command::new` to the first of: the next one, an `if`,
/// or the end of its fn.
fn default_socket(files: &[(PathBuf, String)]) -> Vec<(&Path, usize)> {
    const NEW: &[&str] = &["Command", ":", ":", "new", "("];
    let mut out = Vec::new();
    for (path, src) in files {
        if !src.contains(HOOK_BIN) || has_exemption(src) {
            continue;
        }
        let tokens = tokens(src);
        for i in 0..tokens.len() {
            let program = tokens.get(i + NEW.len());
            // A literal program name is not the hook.
            if !starts_with(&tokens[i..], NEW) || program.is_some_and(|t| t.text.starts_with('"')) {
                continue;
            }
            let rest = &tokens[i + NEW.len()..];
            let end = (0..rest.len())
                .find(|&j| {
                    starts_with(&rest[j..], NEW)
                        || rest[j].text == "if"
                        || (rest[j].text == "}" && indent(src, rest[j].at) == Some(""))
                })
                .unwrap_or(rest.len());
            let spawn = &rest[..end];
            let socket = if has(spawn, &["\"--enforce\""]) {
                "\"LODELINE_HOOK_DECIDE_SOCKET\""
            } else {
                "\"LODELINE_HOOK_SOCKET\""
            };
            if !has(spawn, &[".", "env", "(", socket, ","])
                || has(spawn, &[".", "env_remove", "(", socket])
            {
                out.push((
                    path.as_path(),
                    src[..tokens[i].at].matches('\n').count() + 1,
                ));
            }
        }
    }
    out
}

/// The case sources that `flags` judges differently from the expected answer.
fn misjudged(cases: &[(String, bool)], flags: impl Fn(&[(PathBuf, String)]) -> bool) -> Vec<&str> {
    cases
        .iter()
        .filter(|(src, flagged)| flags(&[(PathBuf::from("t.rs"), src.clone())]) != *flagged)
        .map(|(src, _)| src.as_str())
        .collect()
}

/// The sources under `tests/`, except this file.
fn test_sources() -> Vec<(PathBuf, String)> {
    let this = Path::new(file!()).file_name().unwrap().to_owned();
    workspace_files("tests")
        .into_iter()
        .filter(|p| p.file_name() != Some(&this))
        .map(|p| {
            let src = std::fs::read_to_string(&p).unwrap();
            (p, src)
        })
        .collect()
}

#[test]
fn binary_spawning_tests_isolate_the_home() {
    let files = test_sources();
    assert!(
        files.iter().any(|(_, s)| s.contains("CARGO_BIN_EXE_")),
        "found no binary-spawning test; the scan root is wrong"
    );
    let offenders = leaking(&files);
    assert!(
        offenders.is_empty(),
        "these tests start a binary without setting HOME and USERPROFILE to a scratch folder \
         (set both with .env(), or add `{EXEMPT_PREFIX}<reason>)` when the binary never reads a home): {offenders:#?}"
    );
}

#[test]
fn a_file_that_spawns_without_a_scratch_home_is_flagged() {
    let spawn = "Command::new(env!(\"CARGO_BIN_EXE_lodeline\"))";
    let cases = [
        (spawn.to_string(), true),
        (format!("{spawn}.env(\"HOME\", h)"), true),
        (
            format!("{spawn}.env(\"HOME\", h).env(\"USERPROFILE\", h)"),
            false,
        ),
        (
            format!("// home-isolation: exempt (prints its version)\n{spawn}"),
            false,
        ),
        (format!("// home-isolation: exempt ()\n{spawn}"), true),
        ("fn no_spawn() {}".to_string(), false),
    ];
    for (src, flagged) in cases {
        let files = [(PathBuf::from("t.rs"), src.clone())];
        assert_eq!(!leaking(&files).is_empty(), flagged, "source: {src}");
    }
}

#[test]
fn tests_that_start_the_agent_pin_the_user_home() {
    let files = test_sources();
    let offenders = unpinned(&files);
    assert!(
        offenders.is_empty(),
        "these tests start `lodeline run`, `doctor` or `show paths` without --pin-user-home, \
         so the binary reads the host's user list: {offenders:#?}"
    );
}

#[test]
fn a_file_that_starts_the_agent_without_a_pinned_home_is_flagged() {
    let spawn = "Command::new(env!(\"CARGO_BIN_EXE_lodeline\"))";
    let cases = [
        (format!("{spawn}.arg(\"run\")"), true),
        (format!("{spawn}.arg(\"doctor\")"), true),
        (format!("{spawn}.args([\"show\", \"paths\"])"), true),
        (
            format!("{spawn}.args([\"run\", \"--pin-user-home\", h])"),
            false,
        ),
        (format!("{spawn}.arg(\"reload\")"), false),
        (
            format!("{spawn}.env(\"XDG_RUNTIME_DIR\", h.join(\"run\"))"),
            false,
        ),
        (
            format!("// home-isolation: exempt (rejected by clap)\n{spawn}.arg(\"run\")"),
            false,
        ),
        (
            format!("{spawn}.args([\"run\", \"--pin-user-home\", h]);\n{spawn}.arg(\"doctor\");"),
            true,
        ),
        (
            format!(
                "fn pinned() {{\n    {spawn}.arg(\"--pin-user-home\");\n}}\n\
                 fn t() {{\n    pinned(&[\"doctor\"]);\n}}"
            ),
            false,
        ),
        (
            format!(
                "fn pinned() {{\n    {spawn}.arg(\"--pin-user-home\");\n}}\n\
                 fn t() {{\n    unpinned(&[\"doctor\"]);\n}}"
            ),
            true,
        ),
        (
            format!("{spawn}.args([\n    \"run\",\n    \"--poll\",\n]);"),
            true,
        ),
        (format!("{spawn}.args([\"--policy\", p, \"run\"]);"), true),
        (format!("{spawn}.arg(\n    \"run\",\n);"), true),
        (format!("{spawn}.arg(r\"run\");"), true),
        (format!("{spawn}.args([h.join(\"run\")]);"), false),
        (
            format!("{spawn}.arg(\"doctor\") // \"--pin-user-home\"\n;"),
            true,
        ),
        (
            format!("{spawn}.arg(\"doctor\") /* \"--pin-user-home\" */;"),
            true,
        ),
        (
            format!("{spawn}.env(\"U\", \"http://h\").args([\"doctor\", \"--pin-user-home\", h]);"),
            false,
        ),
        (
            format!(
                "fn output() {{\n    x(\"--pin-user-home\");\n}}\n\
                 fn t() {{\n    {spawn}.arg(\"doctor\").output();\n}}"
            ),
            true,
        ),
        // A quote inside a raw string or a char literal must not open a string.
        (
            format!("{spawn}.env(\"J\", r#\"a \" b\"#).arg(\"doctor\");"),
            true,
        ),
        (format!("{spawn}.arg('\"').arg(\"doctor\");"), true),
    ];
    let wrong = misjudged(&cases, |files| !unpinned(files).is_empty());
    assert!(wrong.is_empty(), "misjudged: {wrong:#?}");
}

#[test]
fn hook_spawns_set_a_scratch_socket() {
    let files = test_sources();
    assert!(
        files.iter().any(|(_, s)| s.contains(HOOK_BIN)),
        "found no test that starts the hook; the scan root is wrong"
    );
    let offenders = default_socket(&files);
    assert!(
        offenders.is_empty(),
        "these spawns of lodeline-hook can reach an agent that runs on this machine; set \
         LODELINE_HOOK_SOCKET (LODELINE_HOOK_DECIDE_SOCKET with --enforce) to a scratch \
         path: {offenders:#?}"
    );
}

#[test]
fn a_hook_spawn_on_a_default_socket_is_flagged() {
    let spawn = "Command::new(env!(\"CARGO_BIN_EXE_lodeline-hook\"))";
    let observe = ".env(\"LODELINE_HOOK_SOCKET\", s)";
    let decide = ".env(\"LODELINE_HOOK_DECIDE_SOCKET\", s)";
    let cases = [
        (spawn.to_string(), true),
        (format!("{spawn}{observe}"), false),
        (format!("{spawn}{decide}"), true),
        (format!("{spawn}.arg(\"--enforce\"){decide}"), false),
        (format!("{spawn}.arg(\"--enforce\"){observe}"), true),
        (format!("{spawn}{observe};\n{spawn};"), true),
        (
            format!("fn a() {{\n    {spawn};\n}}\nfn b() {{\n    x{observe};\n}}"),
            true,
        ),
        (
            format!("// home-isolation: exempt (prints its version)\n{spawn}"),
            false,
        ),
        (
            format!("let mut c = {spawn};\nif let Some(s) = stub {{\n    c{observe};\n}}"),
            true,
        ),
        (
            format!("{spawn}.env_remove(\"LODELINE_HOOK_SOCKET\");"),
            true,
        ),
        (
            format!("{spawn}{observe}.env_remove(\"LODELINE_HOOK_SOCKET\");"),
            true,
        ),
        (format!("{spawn} // {observe}\n;"), true),
        (format!("{spawn}.arg(\"LODELINE_HOOK_SOCKET\");"), true),
        (
            format!("{spawn}.env(\n    \"LODELINE_HOOK_SOCKET\",\n    s,\n);"),
            false,
        ),
    ];
    let wrong = misjudged(&cases, |files| !default_socket(files).is_empty());
    assert!(wrong.is_empty(), "misjudged: {wrong:#?}");

    let files = [(
        PathBuf::from("t.rs"),
        format!("fn t() {{\n    {spawn};\n}}"),
    )];
    assert_eq!(default_socket(&files), [(Path::new("t.rs"), 2)]);
}
