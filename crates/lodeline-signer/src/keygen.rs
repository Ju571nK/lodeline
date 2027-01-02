//! ed25519 keypair generation + on-disk format.

use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs::{DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use time::OffsetDateTime;

/// On-disk JSON shape for a signing keypair. Compatible with the agent's
/// keystore format for the `ed25519_pubkey_b64` field — operator copies
/// that one field into `policy-signing-pubkeys.pem` to enable verification.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SigningKeyFile {
    pub id: String,
    pub ed25519_secret_b64: String,
    pub ed25519_pubkey_b64: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl SigningKeyFile {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("read signing key file {}", path.display()))?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("parse signing key file {}", path.display()))
    }

    /// Decode the raw 32-byte secret and return an `ed25519_dalek::SigningKey`.
    pub fn signing_key(&self) -> Result<SigningKey> {
        let raw = data_encoding::BASE64
            .decode(self.ed25519_secret_b64.as_bytes())
            .context("decode ed25519_secret_b64")?;
        if raw.len() != 32 {
            anyhow::bail!("ed25519 secret must be 32 bytes, got {}", raw.len());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(SigningKey::from_bytes(&arr))
    }
}

/// Generate a fresh ed25519 keypair, write the JSON file, return it.
///
/// The file holds the secret. It must not exist yet, and on unix it is created
/// with mode 0600, and missing parent folders with mode 0700.
pub fn keygen(id: &str, out: &Path) -> Result<SigningKeyFile> {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let sk = SigningKey::from_bytes(&secret);
    let pk = sk.verifying_key();
    let file = SigningKeyFile {
        id: id.to_string(),
        ed25519_secret_b64: data_encoding::BASE64.encode(&secret),
        ed25519_pubkey_b64: data_encoding::BASE64.encode(&pk.to_bytes()),
        created_at: OffsetDateTime::now_utc(),
    };
    let bytes = serde_json::to_vec_pretty(&file).context("serialize signing key")?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            let mut folders = DirBuilder::new();
            folders.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut folders, 0o700);
            folders
                .create(parent)
                .with_context(|| format!("create dir {}", parent.display()))?;
        }
    }
    write_new_key_file(out, &bytes)?;
    Ok(file)
}

fn write_new_key_file(out: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = match options.open(out) {
        Err(e) if e.kind() == ErrorKind::AlreadyExists => anyhow::bail!(
            "{} already exists; keygen does not replace it",
            out.display()
        ),
        opened => opened.with_context(|| format!("create {}", out.display()))?,
    };
    fill_new_file(out, file, bytes)
}

/// Write `bytes` to the file this run created at `out`, and remove it if that
/// fails, so that no partial key file stays.
fn fill_new_file(out: &Path, mut file: impl Write, bytes: &[u8]) -> Result<()> {
    let Err(error) = file.write_all(bytes).and_then(|()| file.flush()) else {
        return Ok(());
    };
    drop(file);
    let path = out.display();
    let outcome = match std::fs::remove_file(out) {
        Ok(()) => format!("write {path}; the partial file was removed"),
        Err(e) => {
            format!("write {path}; could not remove the partial file ({e}), remove {path} by hand")
        }
    };
    Err(anyhow::Error::new(error).context(outcome))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn keygen_writes_loadable_file_with_matching_pubkey() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("k.json");
        let written = keygen("k1", &path).unwrap();
        let loaded = SigningKeyFile::load(&path).unwrap();
        assert_eq!(loaded.id, "k1");
        assert_eq!(loaded.ed25519_pubkey_b64, written.ed25519_pubkey_b64);

        let sk = loaded.signing_key().unwrap();
        let pk_from_sk = data_encoding::BASE64.encode(&sk.verifying_key().to_bytes());
        assert_eq!(pk_from_sk, loaded.ed25519_pubkey_b64);
    }

    #[test]
    fn keygen_secret_is_32_bytes_base64() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("k.json");
        let f = keygen("k", &path).unwrap();
        let raw = data_encoding::BASE64
            .decode(f.ed25519_secret_b64.as_bytes())
            .unwrap();
        assert_eq!(raw.len(), 32);
    }

    struct FullDisk {
        fails_at_flush: bool,
    }

    impl Write for FullDisk {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fails_at_flush {
                Ok(buf.len())
            } else {
                Err(ErrorKind::StorageFull.into())
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(ErrorKind::StorageFull.into())
        }
    }

    #[test]
    fn a_failed_write_or_flush_removes_the_file() {
        let dir = tempdir().unwrap();
        for fails_at_flush in [false, true] {
            let path = dir.path().join("k.json");
            std::fs::write(&path, b"partial").unwrap();

            let error = fill_new_file(&path, FullDisk { fails_at_flush }, b"key").unwrap_err();

            assert!(!path.exists(), "fails_at_flush={fails_at_flush}");
            assert_eq!(
                error.to_string(),
                format!("write {}; the partial file was removed", path.display())
            );
        }
    }

    #[test]
    fn a_failed_removal_says_to_remove_the_file_by_hand() {
        let dir = tempdir().unwrap();
        // `remove_file` refuses a folder.
        let path = dir.path().join("stays");
        std::fs::create_dir(&path).unwrap();
        let full = FullDisk {
            fails_at_flush: false,
        };

        let error = fill_new_file(&path, full, b"key").unwrap_err();

        let message = format!("{error:#}");
        assert!(path.exists());
        assert!(
            message.contains("could not remove the partial file")
                && message.contains(&format!("remove {} by hand", path.display())),
            "{message}"
        );
    }

    #[test]
    fn keygen_creates_parent_dir() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nested").join("k.json");
        keygen("k", &path).unwrap();
        assert!(path.exists());
    }
}
