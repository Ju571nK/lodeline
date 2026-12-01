//! `lodeline-mcp --print-config <client>` never repeats an unknown client name.

// home-isolation: exempt (an unknown client is refused before the binary reads a home)
use std::process::Command;

const TOKEN_SHAPED: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn an_unknown_client_is_refused_without_echoing_the_name() {
    let out = Command::new(env!("CARGO_BIN_EXE_lodeline-mcp"))
        .args(["--print-config", TOKEN_SHAPED])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(out.stdout.is_empty());
    assert!(!stderr.contains(TOKEN_SHAPED), "{stderr}");
    assert!(
        stderr.contains("codex, claude, hermes, openclaw"),
        "{stderr}"
    );
}
