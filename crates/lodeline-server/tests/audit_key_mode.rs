//! The audit signing key file is 0600 whatever the umask is. A umask and the
//! working directory are process wide, so this file holds one test.
#![cfg(unix)]

use lodeline_server::audit_key::AuditKey;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

#[test]
fn key_file_is_0600_under_any_umask() {
    // 0o277 also takes the owner's write bit, and 0o400 the read bit.
    for umask in [0o000, 0o277, 0o400] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-signing.key");
        // SAFETY: umask has no preconditions.
        let old = unsafe { libc::umask(umask) };
        let key = AuditKey::load_or_create(dir.path());
        // SAFETY: as above.
        unsafe { libc::umask(old) };

        assert!(key.is_some(), "umask {umask:o}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "umask {umask:o}");
    }

    // A `high_water_path` with no folder gives the key an empty one.
    let dir = tempfile::tempdir().unwrap();
    std::env::set_current_dir(dir.path()).unwrap();
    assert!(AuditKey::load_or_create(Path::new("")).is_some());
    assert!(dir.path().join("audit-signing.key").is_file());
}
