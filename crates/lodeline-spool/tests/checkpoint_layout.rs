//! The checkpoint file layout is frozen: existing checkpoints on disk must keep
//! loading, and a new one must keep writing the same bytes.

use lodeline_spool::{Checkpoint, DurableOffset};

const GOLDEN: &str = r#"{"segment":"events-0001.jsonl","byte_offset":4096}"#;

#[test]
fn advance_writes_the_frozen_layout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("checkpoint.json");
    let mut cp = Checkpoint::open(&path).unwrap();
    cp.advance(DurableOffset {
        segment: "events-0001.jsonl".into(),
        byte_offset: 4096,
    })
    .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), GOLDEN);
}

#[test]
fn a_frozen_layout_file_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("checkpoint.json");
    std::fs::write(&path, GOLDEN).unwrap();
    let cp = Checkpoint::open(&path).unwrap();
    assert_eq!(
        cp.position(),
        Some(DurableOffset {
            segment: "events-0001.jsonl".into(),
            byte_offset: 4096,
        })
    );
}
