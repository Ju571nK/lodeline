//! The event scans run per request, so they skip an entry that is not a regular
//! file without logging it. The start-up rebuild logs it once.

use lodeline_server::boot_rebuild::rebuild_from_jsonl;
use lodeline_server::jsonl_scan::{find_by_id, scan, ScanFilters};
use std::sync::Mutex;

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;
impl std::io::Write for LogWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logged() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned()
}

#[test]
fn scans_skip_an_odd_entry_without_a_log_line_and_the_rebuild_logs_it() {
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(|| LogWriter)
            .with_ansi(false)
            .finish(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let host = dir.path().join("0190b8a0-1111-7abc-8def-000000000001");
    std::fs::create_dir_all(host.join("received-2026-05-17.jsonl")).unwrap();
    // A UUIDv7 of 2026-05-17, so that the search opens that day's name.
    let ms = (time::macros::datetime!(2026-05-17 12:00 UTC).unix_timestamp() as u128) * 1000;
    let id = uuid::Uuid::from_u128((ms << 80) | (0x7abc << 64) | (0x8def << 48));
    let filters = ScanFilters {
        limit: 10,
        ..Default::default()
    };

    assert!(scan(dir.path(), &filters).unwrap().events.is_empty());
    assert_eq!(find_by_id(dir.path(), id).unwrap(), None);
    assert_eq!(logged(), "");

    rebuild_from_jsonl(dir.path()).unwrap();
    let log = logged();
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(log.contains("received-2026-05-17.jsonl"), "{log}");
    assert!(log.contains("not a regular file: a directory"), "{log}");
}
