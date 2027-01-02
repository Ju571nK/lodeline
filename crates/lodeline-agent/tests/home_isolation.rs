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
//! moves. Each spawn of `lodeline-hook` has to set `LODELINE_HOOK_SOCKET`, or
//! `LODELINE_HOOK_DECIDE_SOCKET` when it passes `--enforce`.

use std::path::{Path, PathBuf};

mod support;
use support::scan::workspace_files;

const SPAWN_MARKERS: &[&str] = &[
    "CARGO_BIN_EXE_",
    "assert_cmd",
    "cargo_bin",
    "Command::new(\"lodeline",
];
const USER_LIST_COMMANDS: &[&str] = &["arg(\"run\")", "[\"run\"", "\"doctor\"", "\"paths\""];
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

/// The pieces of `src` that end at a `;` or at a line that closes a block, without
/// comment lines.
fn statements(src: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    for line in src.lines().filter(|l| !l.trim_start().starts_with("//")) {
        for piece in line.split_inclusive(';') {
            let current = out.last_mut().unwrap();
            current.push_str(piece);
            current.push('\n');
            if piece.ends_with(';') || piece.trim() == "}" {
                out.push(String::new());
            }
        }
    }
    out
}

/// The fns of `src` whose body names the pin flag. A body ends at the first `}` line
/// with the indent of its `fn` line, as rustfmt writes it.
fn pin_helpers(src: &str) -> Vec<&str> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (start, line) in lines.iter().enumerate() {
        let Some((_, rest)) = line.split_once("fn ") else {
            continue;
        };
        let close = format!("{}}}", &line[..line.len() - line.trim_start().len()]);
        let pins = lines[start..]
            .iter()
            .take_while(|l| **l != close)
            .any(|l| l.contains("--pin-user-home"));
        if pins {
            out.extend(rest.split(['(', '<']).next());
        }
    }
    out
}

fn calls(statement: &str, name: &str) -> bool {
    let call = format!("{name}(");
    statement
        .match_indices(&call)
        .any(|(at, _)| !statement[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// The statements that start a command of the agent that reads the host's user list
/// and do not pin a home.
fn unpinned(files: &[(PathBuf, String)]) -> Vec<(&Path, String)> {
    let mut out = Vec::new();
    for (path, src) in files {
        if !src.contains("CARGO_BIN_EXE_lodeline\")") || has_exemption(src) {
            continue;
        }
        let helpers = pin_helpers(src);
        for statement in statements(src) {
            if USER_LIST_COMMANDS.iter().any(|c| statement.contains(c))
                && !statement.contains("--pin-user-home")
                && !helpers.iter().any(|h| calls(&statement, h))
            {
                out.push((path.as_path(), statement.trim().to_string()));
            }
        }
    }
    out
}

/// The line of each spawn of the hook that leaves the socket it uses at its default
/// path. A spawn runs from its `Command::new` to the next one or to the end of its fn.
fn default_socket(files: &[(PathBuf, String)]) -> Vec<(&Path, usize)> {
    let mut out = Vec::new();
    for (path, src) in files {
        if !src.contains(HOOK_BIN) || has_exemption(src) {
            continue;
        }
        for (at, marker) in src.match_indices("Command::new(") {
            let spawn = src[at + marker.len()..]
                .split("Command::new(")
                .next()
                .unwrap();
            // A literal program name is not the hook.
            if spawn.starts_with('"') {
                continue;
            }
            let spawn = spawn.split("\n}").next().unwrap();
            let socket = if spawn.contains("\"--enforce\"") {
                "\"LODELINE_HOOK_DECIDE_SOCKET\""
            } else {
                "\"LODELINE_HOOK_SOCKET\""
            };
            if !spawn.contains(socket) {
                out.push((path.as_path(), src[..at].matches('\n').count() + 1));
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
