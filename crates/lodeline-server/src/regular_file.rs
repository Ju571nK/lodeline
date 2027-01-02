//! Opens a path only when it is a regular file, or a link to one, and never
//! waits on a FIFO or a device.
//!
//! A refusal has the kind [`io::ErrorKind::InvalidInput`], never `NotFound`,
//! which some callers read as an empty or absent file. On Windows the type
//! check applies and there is no non-blocking open.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::Path;
use std::sync::OnceLock;
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, SemaphorePermit};

/// The whole file, or its first `max` bytes.
pub(crate) fn read(path: &Path, max: Option<u64>) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    let (file, _) = open(path, options.read(true), false)?;
    read_up_to(file, max)
}

/// [`read`] of the whole file without the refusal warning, for reads that run
/// per request.
pub(crate) fn read_quietly(path: &Path) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    let (file, _) = open_quietly(path, options.read(true), false)?;
    read_up_to(file, None)
}

/// [`read`] of the whole file for request handlers, as [`bounded_off_runtime`].
pub(crate) async fn read_off_runtime(
    path: &Path,
) -> io::Result<(Vec<u8>, SemaphorePermit<'static>)> {
    let path = path.to_path_buf();
    bounded_off_runtime(move || read(&path, None)).await
}

/// [`off_runtime`] for work whose result grows with the files it reads. At most
/// one such result per runtime worker exists at a time: a request waits here,
/// off the workers, until a permit is free. Keep the permit until the result is
/// no longer held. The task holds it while it runs, also when the request is
/// dropped.
pub(crate) async fn bounded_off_runtime<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<(T, SemaphorePermit<'static>)> {
    static PERMITS: OnceLock<Semaphore> = OnceLock::new();
    let permit = PERMITS
        .get_or_init(|| Semaphore::new(Handle::current().metrics().num_workers()))
        .acquire()
        .await
        .map_err(io::Error::other)?;
    off_runtime(move || Ok((work()?, permit))).await
}

/// Runs file work on the blocking pool. A task that panics or is cancelled is
/// an error like a failed read, and never `NotFound`.
pub(crate) async fn off_runtime<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)))
}

pub(crate) fn read_up_to(mut file: File, max: Option<u64>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    match max {
        Some(max) => file.take(max).read_to_end(&mut bytes)?,
        None => file.read_to_end(&mut bytes)?,
    };
    Ok(bytes)
}

/// Checks the path before the open, so that a device is not opened, and logs a
/// refusal with the path. A missing path goes on to the open, which may create
/// it. `no_follow` refuses a symlink at the open (unix).
pub(crate) fn open(
    path: &Path,
    options: &mut OpenOptions,
    no_follow: bool,
) -> io::Result<(File, Metadata)> {
    open_quietly(path, options, no_follow).inspect_err(|e| {
        if e.kind() == io::ErrorKind::InvalidInput {
            tracing::warn!(path = %path.display(), found = %e, "refused to open the file");
        }
    })
}

fn open_quietly(
    path: &Path,
    options: &mut OpenOptions,
    no_follow: bool,
) -> io::Result<(File, Metadata)> {
    match std::fs::metadata(path) {
        Ok(metadata) => require_regular(&metadata)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    open_without_waiting(path, options, no_follow)
}

/// Opens without blocking and checks what was opened, because the path can
/// change after a check on it.
pub(crate) fn open_without_waiting(
    path: &Path,
    options: &mut OpenOptions,
    no_follow: bool,
) -> io::Result<(File, Metadata)> {
    #[cfg(unix)]
    set_unix_flags(options, no_follow);
    #[cfg(not(unix))]
    let _ = no_follow;
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    require_regular(&metadata)?;
    Ok((file, metadata))
}

#[cfg(unix)]
fn set_unix_flags(options: &mut OpenOptions, no_follow: bool) {
    use std::os::unix::fs::OpenOptionsExt;
    // Without O_NONBLOCK, opening a FIFO waits for the other end.
    let no_follow = if no_follow { libc::O_NOFOLLOW } else { 0 };
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | no_follow);
}

pub(crate) fn require_regular(metadata: &Metadata) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(path: &Path) -> (io::ErrorKind, String) {
        let e = read(path, None).unwrap_err();
        (e.kind(), e.to_string())
    }

    fn not_regular(what: &str) -> (io::ErrorKind, String) {
        (
            io::ErrorKind::InvalidInput,
            format!("not a regular file: {what}"),
        )
    }

    #[test]
    fn a_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(refusal(dir.path()), not_regular("a directory"));
    }

    #[tokio::test]
    async fn work_that_panics_is_an_error_and_not_a_missing_file() {
        let result = off_runtime::<()>(|| panic!("boom")).await;

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
    }

    #[test]
    fn a_missing_file_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert_eq!(refusal(&missing).0, io::ErrorKind::NotFound);
    }

    #[test]
    fn the_limit_stops_the_read_and_no_limit_reads_all() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, b"abcdef").unwrap();

        assert_eq!(read(&path, Some(4)).unwrap(), b"abcd");
        assert_eq!(read(&path, None).unwrap(), b"abcdef");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_is_followed_unless_the_caller_refuses_links() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert_eq!(read(&link, None).unwrap(), b"x");
        assert!(open(&link, OpenOptions::new().read(true), true).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_and_a_device_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();

        assert_eq!(refusal(&socket), not_regular("a socket"));
        assert_eq!(refusal(Path::new("/dev/null")), not_regular("a device"));
    }

    /// The FIFO can appear after the check on the path, so the open itself must
    /// not wait on it.
    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_by_the_check_and_by_the_open() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a NUL-terminated path that lives across the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();

        std::thread::spawn(move || {
            let checked = refusal(&path);
            let opened = open_without_waiting(&path, OpenOptions::new().read(true), false)
                .map_err(|e| e.kind());
            tx.send((checked, opened.map(|_| ())))
        });

        let (checked, opened) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("still waiting on the FIFO");
        assert_eq!(checked, not_regular("a FIFO"));
        assert_eq!(opened, Err(io::ErrorKind::InvalidInput));
    }
}
