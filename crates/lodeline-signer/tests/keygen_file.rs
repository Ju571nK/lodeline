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

#[cfg(unix)]
#[test]
fn keygen_removes_its_key_file_when_the_write_fails() {
    let dir = tempdir().unwrap();
    let key = dir.path().join("k.json");

    // The size limit makes the write fail; the ignored signal keeps the
    // process alive to see the error.
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            r#"trap '' XFSZ; ulimit -f 0; exec "$0" keygen --id k1 --out "$1""#,
        ])
        .arg(env!("CARGO_BIN_EXE_lodeline-sign"))
        .arg(&key)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains(&format!(
            "write {}; the partial file was removed",
            key.display()
        )),
        "stderr: {stderr}"
    );
    assert!(!key.exists(), "a partial key file was left");
}

#[cfg(unix)]
#[test]
fn keygen_creates_missing_folders_owner_only_and_keeps_existing_ones() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let existing = dir.path().join("existing");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
    let first = existing.join("a");
    let second = first.join("b");

    let out = Command::new("/bin/sh")
        .args(["-c", r#"umask 000; exec "$0" keygen --id k1 --out "$1""#])
        .arg(env!("CARGO_BIN_EXE_lodeline-sign"))
        .arg(second.join("k.json"))
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        [mode(&existing), mode(&first), mode(&second)].map(|m| format!("{m:o}")),
        ["755", "700", "700"]
    );
}
