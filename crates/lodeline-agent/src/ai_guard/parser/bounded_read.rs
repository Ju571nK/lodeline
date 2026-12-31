//! Reads of paths a user controls. A pipe or a device at such a path must not
//! stall the agent or grow its memory. Links are followed, as the OS does.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

/// The cap for a config file that has no smaller one of its own.
pub(crate) const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// How the error for a file over its cap ends.
pub(crate) const OVER_CAP: &str = "byte size cap";

/// Open `path` for reading only if it is a regular file.
pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    // Checked before the open, so that a device is never opened.
    require_regular(&std::fs::metadata(path)?)?;
    open_checked(path)
}

/// Open without blocking, then check what was opened: the path can change after
/// the check in [`open_regular`].
fn open_checked(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    non_blocking(&mut options);
    let file = options.open(path)?;
    require_regular(&file.metadata()?)?;
    Ok(file)
}

#[cfg(unix)]
fn non_blocking(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    // Without this, opening a pipe waits for a writer.
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
}

fn require_regular(metadata: &std::fs::Metadata) -> io::Result<()> {
    if metadata.is_file() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "not a regular file",
    ))
}

/// The first `limit` bytes of a regular file.
pub(crate) fn read_head(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// A whole regular file of at most `cap` bytes. A larger one is an error of
/// kind [`io::ErrorKind::FileTooLarge`].
pub(crate) fn read(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let bytes = read_head(path, cap + 1)?;
    if bytes.len() as u64 > cap {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("over the {cap} {OVER_CAP}"),
        ));
    }
    Ok(bytes)
}

/// [`read`] as UTF-8, with the error `std::fs::read_to_string` gives otherwise.
pub(crate) fn read_to_string(path: &Path, cap: u64) -> io::Result<String> {
    String::from_utf8(read(path, cap)?).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_at_the_cap_is_read_and_one_byte_over_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, "abcd").unwrap();
        assert_eq!(read(&path, 4).unwrap(), b"abcd");
        assert_eq!(
            read(&path, 3).unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
    }

    #[test]
    fn no_more_than_the_limit_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, "x".repeat(100_000)).unwrap();
        assert_eq!(read_head(&path, 5).unwrap().len(), 5);
    }

    #[test]
    fn a_folder_is_not_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            open_regular(dir.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_that_appears_after_the_check_does_not_block_the_open() {
        use crate::ai_guard::parser::user_file_read_tests::{fifo, within};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fifo(&path);
        let refused = within(move || open_checked(&path));
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    /// A socket cannot be opened at all, so this error shows that the type is
    /// checked before the open.
    #[cfg(unix)]
    #[test]
    fn a_special_file_is_refused_before_it_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let _socket = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(
            open_regular(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
