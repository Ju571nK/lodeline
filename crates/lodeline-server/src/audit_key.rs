//! Server audit-signing key: auto-generate on first boot, persist (0600),
//! reuse across boots. Lives in the server state dir (next to the high-water
//! file); signs `enrollment-audit.jsonl`, and its pubkey identifies the head of
//! any pre-existing `license-audit.jsonl` chain. measure-don't-block:
//! ANY failure returns `None` (audit signing disabled) — never panics.

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use std::path::Path;
use time::OffsetDateTime;

const KEY_FILE_NAME: &str = "audit-signing.key";
/// A key file is about 250 bytes, so a file over this cap is not a key file.
const MAX_KEY_FILE_BYTES: u64 = 4096;

#[derive(Serialize, Deserialize)]
struct AuditKeyFile {
    id: String,
    ed25519_secret_b64: String,
    ed25519_pubkey_b64: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

/// In-memory audit key: the decoded signing key + its public identity.
pub struct AuditKey {
    pub signing_key: SigningKey,
    pub pubkey_id: String,
    pub pubkey_b64: String,
}

impl AuditKey {
    /// Load `<dir>/audit-signing.key`, or generate + persist a fresh one when
    /// the file is missing or does not parse. A path that cannot be read as a
    /// regular file is left as it is.
    /// Returns `None` on any I/O/parse failure (signing disabled, never panics).
    pub fn load_or_create(dir: &Path) -> Option<AuditKey> {
        let path = dir.join(KEY_FILE_NAME);
        match read_key_file(&path) {
            Ok(bytes) => {
                let key = (bytes.len() as u64 <= MAX_KEY_FILE_BYTES)
                    .then(|| serde_json::from_slice::<AuditKeyFile>(&bytes).ok())
                    .flatten()
                    .and_then(into_key);
                match key {
                    Some(k) => return Some(k),
                    None => tracing::warn!(
                        path = %path.display(),
                        "audit key file does not parse or is over the size cap; regenerating"
                    ),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    found = %e,
                    "cannot read the audit key file; leaving it as it is"
                );
                return None;
            }
        }
        generate_and_persist(&path)
    }
}

/// Reads a regular file, following links, up to one byte over the cap.
fn read_key_file(path: &Path) -> io::Result<Vec<u8>> {
    // Checked before the open, so that a device is not opened.
    require_regular(&std::fs::metadata(path)?)?;
    read_opened(path)
}

/// Opens without blocking and checks what was opened, because the path can
/// change after the check in [`read_key_file`].
fn read_opened(path: &Path) -> io::Result<Vec<u8>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    non_blocking(&mut options);
    let file = options.open(path)?;
    require_regular(&file.metadata()?)?;
    let mut bytes = Vec::new();
    file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(unix)]
fn non_blocking(options: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    // Without O_NONBLOCK, opening a FIFO waits for a writer.
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
}

fn require_regular(metadata: &std::fs::Metadata) -> io::Result<()> {
    if metadata.is_file() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("not a regular file: {}", kind_name(metadata.file_type())),
    ))
}

#[cfg(unix)]
fn kind_name(kind: std::fs::FileType) -> &'static str {
    use std::os::unix::fs::FileTypeExt;
    if kind.is_dir() {
        "a directory"
    } else if kind.is_fifo() {
        "a FIFO"
    } else if kind.is_socket() {
        "a socket"
    } else if kind.is_char_device() || kind.is_block_device() {
        "a device"
    } else {
        "a special file"
    }
}

#[cfg(not(unix))]
fn kind_name(kind: std::fs::FileType) -> &'static str {
    if kind.is_dir() {
        "a directory"
    } else {
        "a special file"
    }
}

fn into_key(f: AuditKeyFile) -> Option<AuditKey> {
    let raw = data_encoding::BASE64
        .decode(f.ed25519_secret_b64.as_bytes())
        .ok()?;
    let arr: [u8; 32] = raw.as_slice().try_into().ok()?;
    Some(AuditKey {
        signing_key: SigningKey::from_bytes(&arr),
        pubkey_id: f.id,
        pubkey_b64: f.ed25519_pubkey_b64,
    })
}

fn random_suffix() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 6];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| CHARS[(*b as usize) % CHARS.len()] as char)
        .collect()
}

fn generate_and_persist(path: &Path) -> Option<AuditKey> {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let sk = SigningKey::from_bytes(&secret);
    let pubkey_b64 = data_encoding::BASE64.encode(&sk.verifying_key().to_bytes());
    let id = format!("lodeline-audit-{}", random_suffix());
    let file = AuditKeyFile {
        id: id.clone(),
        ed25519_secret_b64: data_encoding::BASE64.encode(&secret),
        ed25519_pubkey_b64: pubkey_b64.clone(),
        created_at: OffsetDateTime::now_utc(),
    };
    let bytes = serde_json::to_vec_pretty(&file).ok()?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok()?;
        }
    }
    write_key_file(path, &bytes).ok()?;
    Some(AuditKey {
        signing_key: sk,
        pubkey_id: id,
        pubkey_b64,
    })
}

/// Replaces `path` by renaming a finished 0600 file from the same folder onto
/// it, so the key is never on disk under a wider mode.
#[cfg(unix)]
fn write_key_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    // A rename would also replace a key that this server cannot write, such as
    // one that another account owns, or a link to one. Leave it in place.
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {
            std::fs::OpenOptions::new().write(true).open(path)?;
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    // Opened 0600 or narrower; dropped, and so removed, on any failure below.
    let mut tmp = tempfile::Builder::new()
        .prefix(".audit-signing-")
        .tempfile_in(dir)?;
    // A umask can take the owner's bits away, and the next boot reads the key.
    tmp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_key_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_then_reuses() {
        let dir = tempfile::tempdir().unwrap();
        let k1 = AuditKey::load_or_create(dir.path()).unwrap();
        assert!(k1.pubkey_id.starts_with("lodeline-audit-"));
        let k2 = AuditKey::load_or_create(dir.path()).unwrap();
        assert_eq!(k1.pubkey_id, k2.pubkey_id);
        assert_eq!(k1.pubkey_b64, k2.pubkey_b64);
    }

    #[test]
    fn pubkey_b64_decodes_to_32_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let k = AuditKey::load_or_create(dir.path()).unwrap();
        let raw = data_encoding::BASE64
            .decode(k.pubkey_b64.as_bytes())
            .unwrap();
        assert_eq!(raw.len(), 32);
    }

    #[test]
    fn corrupt_file_regenerates() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(KEY_FILE_NAME), b"not json").unwrap();
        let k = AuditKey::load_or_create(dir.path()).unwrap();
        assert!(k.pubkey_id.starts_with("lodeline-audit-"));
    }

    #[test]
    fn unwritable_dir_is_none_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let keydir = blocker.join("nope");
        assert!(AuditKey::load_or_create(&keydir).is_none());
    }

    #[cfg(unix)]
    fn names(dir: &Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect()
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn corrupt_file_is_replaced_not_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::write(&path, b"not json").unwrap();
        chmod(&path, 0o644);
        let other_name = dir.path().join("hard-link");
        std::fs::hard_link(&path, &other_name).unwrap();

        let k1 = AuditKey::load_or_create(dir.path()).unwrap();

        // Not assert_eq: a failure must not print the key.
        assert!(
            std::fs::read(&other_name).unwrap() == b"not json",
            "the corrupt file was rewritten in place"
        );
        assert_eq!(mode(&path), 0o600);
        let k2 = AuditKey::load_or_create(dir.path()).unwrap();
        assert_eq!(k1.pubkey_id, k2.pubkey_id);
        assert_eq!(k1.pubkey_b64, k2.pubkey_b64);
    }

    #[cfg(unix)]
    #[test]
    fn regeneration_replaces_a_symlink_and_leaves_its_target_alone() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"keep me").unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::os::unix::fs::symlink(&target, &path).unwrap();

        AuditKey::load_or_create(dir.path()).unwrap();

        assert!(
            std::fs::read(&target).unwrap() == b"keep me",
            "the key was written through the symlink"
        );
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(mode(&path), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn unwritable_folder_is_none_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        chmod(dir.path(), 0o500);
        // Root writes into a 0500 folder, so there is nothing to observe there.
        if std::fs::write(dir.path().join("probe"), b"x").is_ok() {
            return;
        }

        let key = AuditKey::load_or_create(dir.path());

        let left = names(dir.path());
        chmod(dir.path(), 0o700);
        assert!(key.is_none());
        assert!(left.is_empty(), "{left:?}");
    }

    #[cfg(unix)]
    #[test]
    fn failed_replacement_is_none_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(KEY_FILE_NAME).join("occupied")).unwrap();

        assert!(AuditKey::load_or_create(dir.path()).is_none());

        assert_eq!(names(dir.path()), [KEY_FILE_NAME]);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_this_server_cannot_write_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::write(&path, b"not json").unwrap();
        chmod(&path, 0o400);
        // Root opens a 0400 file for writing, so there is nothing to observe there.
        if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }

        assert!(AuditKey::load_or_create(dir.path()).is_none());

        assert_eq!(std::fs::read(&path).unwrap(), b"not json");
        assert_eq!(names(dir.path()), [KEY_FILE_NAME]);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_key_file_this_server_cannot_write_is_kept() {
        for target_mode in [0o400, 0o000] {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("target");
            std::fs::write(&target, b"not json").unwrap();
            chmod(&target, target_mode);
            // Root opens such a file for writing, so there is nothing to observe there.
            if std::fs::OpenOptions::new()
                .write(true)
                .open(&target)
                .is_ok()
            {
                return;
            }
            let path = dir.path().join(KEY_FILE_NAME);
            std::os::unix::fs::symlink(&target, &path).unwrap();

            let key = AuditKey::load_or_create(dir.path());

            assert!(key.is_none(), "target mode {target_mode:o}");
            assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
            chmod(&target, 0o600);
            assert!(
                std::fs::read(&target).unwrap() == b"not json",
                "the target changed"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_into_a_folder_this_server_cannot_search_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let closed = dir.path().join("closed");
        std::fs::create_dir(&closed).unwrap();
        let target = closed.join("target");
        std::fs::write(&target, b"not json").unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::os::unix::fs::symlink(&target, &path).unwrap();
        chmod(&closed, 0o000);
        // Root searches a 0000 folder, so there is nothing to observe there.
        if std::fs::metadata(&target).is_ok() {
            return;
        }

        let key = AuditKey::load_or_create(dir.path());

        chmod(&closed, 0o700);
        assert!(key.is_none());
        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
    }

    #[test]
    fn a_folder_at_the_key_path_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::create_dir(&path).unwrap();

        assert!(AuditKey::load_or_create(dir.path()).is_none());

        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    fn fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a NUL-terminated path that lives across the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    /// Runs `f` on a thread, so that a call that never returns fails the test.
    #[cfg(unix)]
    fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(f()));
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("still waiting on the FIFO")
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_at_the_key_path_is_refused_without_waiting() {
        use std::os::unix::fs::FileTypeExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        fifo(&path);
        let folder = dir.path().to_path_buf();

        let refused = within(move || AuditKey::load_or_create(&folder).is_none());

        assert!(refused);
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_fifo());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_something_other_than_a_regular_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        // A folder, a link loop and a device.
        for target in [folder.as_path(), &path, Path::new("/dev/null")] {
            std::os::unix::fs::symlink(target, &path).unwrap();

            let key = AuditKey::load_or_create(dir.path());

            assert!(key.is_none(), "{target:?}");
            assert_eq!(std::fs::read_link(&path).unwrap(), target);
            assert_eq!(names(dir.path()).len(), 2, "{target:?}");
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_key_file_is_followed() {
        let dir = tempfile::tempdir().unwrap();
        let first = AuditKey::load_or_create(dir.path()).unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        let target = dir.path().join("target");
        std::fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let second = AuditKey::load_or_create(dir.path()).unwrap();

        assert_eq!(first.pubkey_id, second.pubkey_id);
        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_this_server_cannot_read_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::write(&path, b"not json").unwrap();
        chmod(&path, 0o200);
        // Root reads a 0200 file, so there is nothing to observe there.
        if std::fs::File::open(&path).is_ok() {
            return;
        }

        let key = AuditKey::load_or_create(dir.path());

        assert!(key.is_none());
        chmod(&path, 0o600);
        assert!(
            std::fs::read(&path).unwrap() == b"not json",
            "the file changed"
        );
    }

    #[test]
    fn a_file_over_the_cap_is_regenerated() {
        let dir = tempfile::tempdir().unwrap();
        let first = AuditKey::load_or_create(dir.path()).unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        // Still valid JSON, so only its size can refuse it.
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.resize(5000, b' ');
        std::fs::write(&path, &bytes).unwrap();

        let second = AuditKey::load_or_create(dir.path()).unwrap();

        assert_ne!(first.pubkey_id, second.pubkey_id);
        assert!(std::fs::metadata(&path).unwrap().len() < 4096);
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn a_key_file_at_the_cap_is_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let first = AuditKey::load_or_create(dir.path()).unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.resize(MAX_KEY_FILE_BYTES as usize, b' ');
        std::fs::write(&path, &bytes).unwrap();

        let second = AuditKey::load_or_create(dir.path()).unwrap();

        assert_eq!(first.pubkey_id, second.pubkey_id);
    }

    #[test]
    fn no_more_than_one_byte_over_the_cap_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::write(&path, vec![b'x'; 100_000]).unwrap();

        let bytes = read_key_file(&path).unwrap();

        assert_eq!(bytes.len() as u64, MAX_KEY_FILE_BYTES + 1);
    }

    /// The FIFO can appear after the type check, so the open itself must not
    /// wait on it.
    #[cfg(unix)]
    #[test]
    fn a_fifo_that_appears_after_the_check_does_not_block_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        fifo(&path);

        let refused = within(move || read_opened(&path).map_err(|e| e.kind()));

        assert_eq!(refused, Err(io::ErrorKind::InvalidInput));
    }

    /// A socket cannot be opened at all, so this error shows that the type is
    /// checked before the open.
    #[cfg(unix)]
    #[test]
    fn a_socket_is_refused_before_it_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let _socket = std::os::unix::net::UnixListener::bind(&path).unwrap();

        let refused = read_key_file(&path).unwrap_err();

        assert_eq!(refused.to_string(), "not a regular file: a socket");
    }

    // `load_or_create` stops before the write for these paths, but a path can
    // change between its read and the write.
    #[cfg(unix)]
    #[test]
    fn a_write_that_cannot_replace_the_path_leaves_it_and_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::create_dir_all(path.join("occupied")).unwrap();
        assert!(write_key_file(&path, b"x").is_err());
        assert_eq!(names(dir.path()), [KEY_FILE_NAME]);

        std::fs::remove_dir_all(&path).unwrap();
        std::os::unix::fs::symlink(&path, &path).unwrap();
        assert!(write_key_file(&path, b"x").is_err());
        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
    }
}
