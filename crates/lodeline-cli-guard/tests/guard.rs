use clap::{Parser, Subcommand};
use lodeline_cli_guard::parse_from;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Parser, Debug)]
#[command(name = "demo", version, about = "demo")]
struct Cli {
    #[arg(long, global = true)]
    config: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Plain,
    Needs {
        #[arg(long)]
        name: String,
    },
    Typed {
        #[arg(long, value_parser = ["a", "b"])]
        kind: String,
    },
    Nested {
        #[command(subcommand)]
        sub: Inner,
    },
    Pos {
        id: u8,
    },
}

#[derive(Subcommand, Debug)]
enum Inner {
    Leaf,
}

fn fail(args: &[&str]) -> clap::Error {
    parse_from::<Cli, _>(args.iter().copied()).expect_err("must be a usage error")
}

fn assert_guarded(args: &[&str], help: &str) {
    let e = fail(args);
    assert_eq!(e.exit_code(), 2, "{args:?}");
    let text = e.to_string();
    assert!(!text.contains(TOKEN), "{args:?}: {text}");
    assert!(text.contains("not echoed"), "{args:?}: {text}");
    assert!(text.contains(help), "{args:?}: {text}");
}

#[test]
fn a_stray_argument_is_not_echoed() {
    assert_guarded(&["demo", TOKEN], "demo --help");
    assert_guarded(&["demo", "plain", TOKEN], "demo plain --help");
    assert_guarded(
        &["demo", "nested", "leaf", TOKEN],
        "demo nested leaf --help",
    );
    assert_guarded(
        &["demo", "--config", "x", "plain", TOKEN],
        "demo plain --help",
    );
}

#[test]
fn a_value_in_the_wrong_slot_is_not_echoed() {
    assert_guarded(&["demo", "typed", "--kind", TOKEN], "demo typed --help");
    assert_guarded(&["demo", "pos", TOKEN], "demo pos --help");
    assert_guarded(&["demo", "--unknown", TOKEN, "plain"], "demo plain --help");
}

#[test]
fn the_usage_message_ends_with_exactly_one_newline() {
    for args in [&["demo", TOKEN][..], &["demo", "plain", TOKEN][..]] {
        let text = fail(args).to_string();
        assert!(text.ends_with("--help`\n"), "{args:?}: {text:?}");
        assert!(!text.ends_with("\n\n"), "{args:?}: {text:?}");
    }
}

#[test]
fn the_help_topic_path_is_followed() {
    assert_guarded(&["demo", "help", "nested", TOKEN], "demo nested --help");
}

#[cfg(unix)]
#[test]
fn a_non_utf8_argument_is_not_echoed_or_a_panic() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let bad = OsString::from_vec(vec![b'x', 0xff, b'y']);
    let args = vec![OsString::from("demo"), OsString::from("plain"), bad];
    let e = parse_from::<Cli, _>(args).expect_err("usage error");
    assert_eq!(e.exit_code(), 2);
    assert!(e.to_string().contains("demo plain --help"));
}

#[test]
fn missing_item_errors_name_only_the_cli_own_options() {
    for args in [&["demo", "needs"][..], &["demo"][..]] {
        let e = fail(args);
        assert_eq!(e.exit_code(), 2, "{args:?}");
        assert!(!e.to_string().contains("not echoed"), "{args:?}");
    }
    assert!(fail(&["demo", "needs"]).to_string().contains("--name"));
}

#[test]
fn help_and_version_are_unchanged() {
    for flag in ["--help", "--version"] {
        let e = fail(&["demo", flag]);
        assert_eq!(e.exit_code(), 0, "{flag}");
        assert!(!e.use_stderr());
        assert!(!e.to_string().contains("not echoed"));
    }
    assert!(fail(&["demo", "--help"]).to_string().contains("Usage:"));
    assert!(fail(&["demo", "--version"]).to_string().contains("demo"));
}

#[test]
fn valid_arguments_parse() {
    let cli = parse_from::<Cli, _>(["demo", "--config", "c", "needs", "--name", "n"]).unwrap();
    assert_eq!(cli.config.as_deref(), Some("c"));
    assert!(matches!(cli.command, Command::Needs { .. }));
}
