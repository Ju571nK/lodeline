//! An integration test that starts a workspace binary must point its home at a
//! scratch folder. Without that the binary reads the developer's real home.
//!
//! A file that spawns a binary has to set both `HOME` and `USERPROFILE`, or
//! carry a line `// home-isolation: exempt (<reason>)` that says why the
//! binaries it starts never read a home.
//!
//! The variables are not enough for the agent: it expands a `~` over the host's
//! user list. A file that starts `lodeline` and names `run`, `doctor` or `paths`
//! also has to pass `--pin-user-home`. The check reads the file, not each call.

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

/// The files in `files` that start a command of the agent that reads the host's
/// user list and never pin a home.
fn unpinned(files: &[(PathBuf, String)]) -> Vec<&Path> {
    files
        .iter()
        .filter(|(_, src)| src.contains("CARGO_BIN_EXE_lodeline\")"))
        .filter(|(_, src)| USER_LIST_COMMANDS.iter().any(|c| src.contains(c)))
        .filter(|(_, src)| !src.contains("--pin-user-home"))
        .filter(|(_, src)| !has_exemption(src))
        .map(|(path, _)| path.as_path())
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
    ];
    for (src, flagged) in cases {
        let files = [(PathBuf::from("t.rs"), src.clone())];
        assert_eq!(!unpinned(&files).is_empty(), flagged, "source: {src}");
    }
}
