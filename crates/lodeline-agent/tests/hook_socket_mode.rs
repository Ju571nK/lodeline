//! The hook socket is 0660 whatever the process umask.
//!
//! The umask is process-wide, so this file holds exactly one test and no other
//! test binary shares its process.

#[cfg(unix)]
mod unix_only {
    use lodeline_agent::hook_listener;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc;

    async fn socket_mode_under_umask(mask: libc::mode_t) -> u32 {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hook.sock");
        let (tx, _rx) = mpsc::channel(1);
        let previous = unsafe { libc::umask(mask) };
        let task = tokio::spawn(hook_listener::serve(
            sock.clone(),
            tx,
            "host-1".to_string(),
            lodeline_agent::hook_silence::new_map(),
        ));
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut mode = 0;
        while Instant::now() < deadline {
            if let Ok(meta) = std::fs::metadata(&sock) {
                mode = meta.permissions().mode() & 0o777;
                if mode == 0o660 {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        unsafe { libc::umask(previous) };
        task.abort();
        mode
    }

    #[tokio::test]
    async fn hook_socket_is_0660_under_any_umask() {
        for mask in [0o000, 0o077] {
            assert_eq!(socket_mode_under_umask(mask).await, 0o660, "umask {mask:o}");
        }
    }
}
