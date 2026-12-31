//! What `lodeline-sign keygen` does to the file system at `--out`.
// home-isolation: exempt (lodeline-sign reads only the paths on its command line)

use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

fn keygen(out: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lodeline-sign"))
        .args(["keygen", "--id", "k1", "--out"])
        .arg(out)
        .output()
        .unwrap()
}

#[track_caller]
fn assert_refused(out: &Output, path: &Path) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "keygen wrote over {path:?}");
    assert!(
        stderr.contains(&format!("{} already exists", path.display())),
        "stderr: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn keygen_creates_an_owner_only_key_file_under_a_permissive_umask() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let key = dir.path().join("k.json");

    let out = Command::new("/bin/sh")
        .args(["-c", r#"umask 000; exec "$0" keygen --id k1 --out "$1""#])
        .arg(env!("CARGO_BIN_EXE_lodeline-sign"))
        .arg(&key)
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = std::fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "mode {:o}", mode & 0o777);
}

#[test]
fn keygen_refuses_an_existing_file_and_leaves_its_bytes() {
    let dir = tempdir().unwrap();
    let key = dir.path().join("k.json");
    std::fs::write(&key, b"earlier key").unwrap();

    let out = keygen(&key);

    assert_refused(&out, &key);
    assert_eq!(std::fs::read(&key).unwrap(), b"earlier key");
}

#[cfg(unix)]
#[test]
fn keygen_refuses_a_symlink_and_leaves_the_target() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("target.json");
    let link = dir.path().join("k.json");
    std::fs::write(&target, b"earlier key").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let out = keygen(&link);

    assert_refused(&out, &link);
    assert_eq!(std::fs::read(&target).unwrap(), b"earlier key");
    assert!(link.is_symlink());
}

#[cfg(unix)]
#[test]
fn keygen_refuses_a_symlink_to_a_missing_file_and_creates_nothing() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("target.json");
    let link = dir.path().join("k.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let out = keygen(&link);

    assert_refused(&out, &link);
    assert!(!target.exists());
}
