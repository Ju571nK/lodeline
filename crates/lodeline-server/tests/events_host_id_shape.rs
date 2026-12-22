//! `POST /v1/events` accepts a `host_id` only when it is one safe path
//! component, because the server stores a host's events under
//! `events_out_dir/<host_id>/`. Driven in-process with no allowlist, so the
//! shape check is the only thing standing between the value and the disk.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use lodeline_server::app::{build_router, AppState};
use lodeline_server::auth::ReadToken;
use lodeline_server::fleet_index::FleetIndex;
use lodeline_server::persist::HighWater;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, Once};

const EVENT_ID: &str = "00000000-0000-0000-0000-00000000000a";

fn state(
    root: &Path,
    allowlist: Option<HashSet<String>>,
    require_cert_match: bool,
) -> Arc<AppState> {
    let events = root.join("events");
    std::fs::create_dir_all(&events).unwrap();
    Arc::new(AppState {
        events_out_dir: events,
        policy_bundle_path: root.join("signed-policy.json"),
        rule_packs_bundle_path: None,
        artifacts_dir: None,
        high_water_path: root.join("high-water.json"),
        allowlist: parking_lot::RwLock::new(allowlist),
        high_water: Mutex::new(HighWater::default()),
        fleet_index: FleetIndex::new(),
        read_token: ReadToken(None),
        active_window_days: 7,
        audit_key: None,
        audit_head: Mutex::new(None),
        allowlist_path: None,
        enroll: None,
        events_require_cert_host_match: require_cert_match,
    })
}

fn request_body(host_id: &str) -> serde_json::Value {
    serde_json::json!({
        "envelope": {"host_id": host_id, "schema_version": 1},
        "events": [{
            "event_id": EVENT_ID,
            "sequence": 1,
            "payload": {
                "schema_version": 1,
                "event_id": EVENT_ID,
                "ts": "2026-07-01T00:00:00Z",
                "host_id": host_id,
                "agent_version": "0.1.0",
                "severity": "warn",
                "source": {"kind": "agent"},
                "subject": {"kind": "self"},
                "evidence": {"kind": "host_id_conflict", "observed_status": 200},
                "target_id": null
            },
        }],
    })
}

async fn post(app: &axum::Router, host_id: &str) -> (StatusCode, serde_json::Value) {
    use tower::ServiceExt;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&request_body(host_id)).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn tree(root: &Path) -> BTreeSet<String> {
    fn walk(dir: &Path, root: &Path, out: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            out.insert(path.strip_prefix(root).unwrap().display().to_string());
            if path.is_dir() {
                walk(&path, root, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
}

fn bad_host_ids(root: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("parent traversal", "../x".to_string()),
        ("nested", "a/b".to_string()),
        (
            "absolute",
            root.join("absolute-target").to_string_lossy().into_owned(),
        ),
        ("dot dot", "..".to_string()),
        ("dot", ".".to_string()),
        ("empty", String::new()),
        ("leading dot", ".hidden".to_string()),
        ("256 bytes", "a".repeat(256)),
        ("backslash", "a\\b".to_string()),
        ("nul", "a\0b".to_string()),
    ]
}

#[tokio::test]
async fn a_host_id_that_is_not_one_path_component_is_refused_and_writes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let app = build_router(state(root.path(), None, false));
    let before = tree(root.path());
    for (name, host_id) in bad_host_ids(root.path()) {
        let (status, body) = post(&app, &host_id).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: body={body}");
        assert_eq!(body["error"], "invalid_host_id", "{name}");
        assert_eq!(tree(root.path()), before, "{name}: nothing was created");
    }
}

#[tokio::test]
async fn the_shape_check_runs_before_the_allowlist_and_the_cert_match() {
    let root = tempfile::tempdir().unwrap();
    let listed: HashSet<String> = ["somebody-else".to_string()].into_iter().collect();
    let app = build_router(state(root.path(), Some(listed), true));
    let (status, body) = post(&app, "../x").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    assert_eq!(body["error"], "invalid_host_id");
    let (status, body) = post(&app, "well-formed-but-unlisted").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "body={body}");
    assert_eq!(body["error"], "host_unknown");
}

#[tokio::test]
async fn uuid_hostname_and_machine_id_host_ids_are_still_accepted() {
    let root = tempfile::tempdir().unwrap();
    let app = build_router(state(root.path(), None, false));
    for host_id in [
        "018f9c1a-0000-7000-8000-0000000000c1",
        "build-01.corp.example.com",
        "Host_Name-7",
        "4c4c4544004d4c10805bc4c04f4d5a31",
        "a".repeat(255).as_str(),
    ] {
        let (status, body) = post(&app, host_id).await;
        assert_eq!(status, StatusCode::OK, "{host_id}: body={body}");
        assert_eq!(body["accepted"].as_array().unwrap().len(), 1);
        assert!(
            std::fs::read_dir(root.path().join("events").join(host_id))
                .unwrap()
                .count()
                > 0,
            "{host_id}: events stored under their own folder"
        );
    }
}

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

fn init_logging() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(|| LogWriter)
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .finish(),
        );
    });
}

#[tokio::test]
async fn a_refused_host_id_is_logged_without_its_value() {
    use lodeline_server::tls_accept::PeerIdentity;
    use tower::ServiceExt;
    init_logging();
    let root = tempfile::tempdir().unwrap();
    let app = build_router(state(root.path(), None, false));
    let host_id = "secret-marker/with space";
    let peer = Arc::new(PeerIdentity {
        fingerprint: "feedface".repeat(8),
        cn: Some("peer-cn-marker".to_string()),
        ..Default::default()
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .extension(peer)
                .body(Body::from(
                    serde_json::to_vec(&request_body(host_id)).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let log = String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned();
    let line = log
        .lines()
        .find(|l| l.contains("peer-cn-marker"))
        .unwrap_or_else(|| panic!("no refusal log line in {log:?}"));
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("host_id_len=24"), "{line}");
    assert!(line.contains(&"feedface".repeat(8)), "{line}");
    assert!(!line.contains("secret-marker"), "{line}");
}
