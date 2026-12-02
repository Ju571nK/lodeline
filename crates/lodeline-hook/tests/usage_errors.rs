//! A usage error of `lodeline-hook` never echoes the offending argument value.

// home-isolation: exempt (clap rejects every command line here before the binary reads a home)
use std::process::Command;

const TOKEN_SHAPED: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_lodeline-hook"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn usage_errors_do_not_echo_argument_values() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["claude-code", TOKEN_SHAPED],
            "lodeline-hook claude-code --help",
        ),
        (&[TOKEN_SHAPED], "lodeline-hook --help"),
        (
            &["claude-code", "--on-failure", TOKEN_SHAPED],
            "lodeline-hook claude-code --help",
        ),
        (
            &["codex", "--capture", TOKEN_SHAPED],
            "lodeline-hook codex --help",
        ),
    ];
    for (args, help) in cases {
        let (code, stdout, stderr) = run(args);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(!stderr.contains(TOKEN_SHAPED), "{args:?}: {stderr}");
        assert!(stderr.contains("not echoed"), "{args:?}: {stderr}");
        assert!(stderr.contains(help), "{args:?}: {stderr}");
        assert!(stderr.ends_with("--help`\n"), "{args:?}: {stderr:?}");
        assert!(!stderr.ends_with("\n\n"), "{args:?}: {stderr:?}");
    }
}

#[test]
fn help_and_version_still_succeed() {
    for flag in ["--help", "--version"] {
        let (code, stdout, stderr) = run(&[flag]);
        assert_eq!(code, Some(0), "{flag}: {stderr}");
        assert!(stdout.contains("lodeline-hook"), "{flag}: {stdout}");
        assert!(!stderr.contains("not echoed"), "{flag}: {stderr}");
    }
}

#[test]
fn no_subcommand_still_exits_2_with_nothing_on_stdout() {
    let (code, stdout, stderr) = run(&[]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(!stderr.contains("not echoed"), "{stderr}");
}
