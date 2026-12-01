//! A usage error of `lodeline-sender` never echoes the offending argument value.

// home-isolation: exempt (clap rejects every command line here before the binary reads a home)
use std::process::Command;

const TOKEN_SHAPED: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_lodeline-sender"))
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
        (&["start", TOKEN_SHAPED], "lodeline-sender start --help"),
        (&[TOKEN_SHAPED], "lodeline-sender --help"),
        (
            &["enroll", "enrollment.json", TOKEN_SHAPED],
            "lodeline-sender enroll --help",
        ),
        (
            &["dry-run", "--url", "https://example.invalid", TOKEN_SHAPED],
            "lodeline-sender dry-run --help",
        ),
        (
            &["csr", "--host-id", "h", TOKEN_SHAPED],
            "lodeline-sender csr --help",
        ),
    ];
    for (args, help) in cases {
        let (code, stdout, stderr) = run(args);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(!stderr.contains(TOKEN_SHAPED), "{args:?}: {stderr}");
        assert!(!stdout.contains(TOKEN_SHAPED), "{args:?}: {stdout}");
        assert!(stderr.contains("not echoed"), "{args:?}: {stderr}");
        assert!(stderr.contains(help), "{args:?}: {stderr}");
    }
}

#[test]
fn help_and_version_still_succeed() {
    for flag in ["--help", "--version"] {
        let (code, stdout, stderr) = run(&[flag]);
        assert_eq!(code, Some(0), "{flag}: {stderr}");
        assert!(stdout.contains("lodeline-sender"), "{flag}: {stdout}");
        assert!(!stderr.contains("not echoed"), "{flag}: {stderr}");
    }
}

#[test]
fn a_missing_required_option_is_still_named() {
    let (code, _, stderr) = run(&["dry-run"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("--url"), "{stderr}");
    assert!(!stderr.contains("not echoed"), "{stderr}");
}
