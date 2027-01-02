//! The server holds one file read per runtime worker for bundles and events: a
//! further request starts its read after an earlier one was handed back.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use lodeline_server::app::{build_router, AppState};
use lodeline_server::auth::ReadToken;
use lodeline_server::fleet_index::FleetIndex;
use lodeline_server::persist::HighWater;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tower::ServiceExt;

const HOST: &str = "0190b8a0-1111-7abc-8def-000000000001";
const EVENT_ID: &str = "019e3570-0000-7abc-8def-000000000001";
const DEADLINE: Duration = Duration::from_secs(10);

/// The limit belongs to the process, so the tests that depend on the order of
/// reads run one at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn app(dir: &Path) -> Router {
    build_router(Arc::new(AppState {
        events_out_dir: dir.join("events"),
        policy_bundle_path: dir.join("signed-policy.json"),
        rule_packs_bundle_path: Some(dir.join("signed-rule-packs.json")),
        artifacts_dir: None,
        high_water_path: dir.join(".high-water.json"),
        allowlist: parking_lot::RwLock::new(None),
        high_water: Mutex::new(HighWater::default()),
        fleet_index: FleetIndex::new(),
        read_token: ReadToken(Some("t".into())),
        active_window_days: 7,
        audit_key: None,
        audit_head: Mutex::new(None),
        allowlist_path: None,
        enroll: None,
        events_require_cert_host_match: false,
    }))
}

fn send(app: &Router, method: &str, uri: &str, body: Vec<u8>) -> JoinHandle<Response> {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Bearer t")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let app = app.clone();
    tokio::spawn(async move { app.oneshot(request).await.unwrap() })
}

async fn json_of(pending: JoinHandle<Response>) -> Value {
    let response = tokio::time::timeout(DEADLINE, pending)
        .await
        .expect("no answer")
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

async fn is_waiting(pending: &mut JoinHandle<Response>) -> bool {
    tokio::time::timeout(Duration::from_millis(200), pending)
        .await
        .is_err()
}

/// A runtime with one worker, so one read at a time, and a blocking pool of one
/// thread, so tasks run in the order they were submitted.
fn one_worker() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

/// With the pool held, sends `uri` twice and then queues a task that changes the
/// file. The second request must read what that task wrote: its read was not
/// queued behind the first one.
fn answers_around_a_file_change(
    uri: &str,
    file: PathBuf,
    before: String,
    after: String,
    abort_first: bool,
) -> (Option<Value>, Value) {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = file.ancestors().find(|a| a.join("root").exists()).unwrap();
    std::fs::write(&file, before).unwrap();
    let app = app(dir);
    one_worker().block_on(async {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let holder = tokio::task::spawn_blocking(move || held.recv_timeout(DEADLINE));
        let mut first = send(&app, "GET", uri, Vec::new());
        assert!(is_waiting(&mut first).await);
        let first = if abort_first {
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            None
        } else {
            Some(first)
        };
        let mut second = send(&app, "GET", uri, Vec::new());
        assert!(is_waiting(&mut second).await);
        let change = tokio::task::spawn_blocking(move || std::fs::write(file, after));

        release.send(()).unwrap();
        holder.await.unwrap().unwrap();
        change.await.unwrap().unwrap();
        let first = match first {
            Some(pending) => Some(json_of(pending).await),
            None => None,
        };
        (first, json_of(second).await)
    })
}

fn folder() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("root"), "").unwrap();
    std::fs::create_dir_all(dir.path().join("events").join(HOST)).unwrap();
    dir
}

fn bundle(version: u32) -> String {
    json!({"etag": format!("e{version}"), "policy_version": version}).to_string()
}

fn event(observed_status: u16) -> String {
    let event = json!({
        "schema_version": 1,
        "event_id": EVENT_ID,
        "ts": "2026-05-17T12:00:00Z",
        "host_id": HOST,
        "agent_version": "0.1.0",
        "severity": "warn",
        "source": {"kind": "agent"},
        "subject": {"kind": "self"},
        "evidence": {"kind": "host_id_conflict", "observed_status": observed_status},
        "target_id": null
    });
    format!("{event}\n")
}

/// Checks that the second of two requests for `uri` saw the changed bundle.
fn assert_bundle_reads_take_turns(file: &str, uri: &str, shown: &str, old: Value, new: Value) {
    let dir = folder();

    let (first, second) =
        answers_around_a_file_change(uri, dir.path().join(file), bundle(1), bundle(2), false);

    assert_eq!(first.unwrap().pointer(shown), Some(&old));
    assert_eq!(second.pointer(shown), Some(&new));
}

#[test]
fn policy_reads_are_bounded() {
    assert_bundle_reads_take_turns(
        "signed-policy.json",
        "/v1/policy?host_id=h-1",
        "/etag",
        json!("e1"),
        json!("e2"),
    );
}

#[test]
fn rule_pack_reads_are_bounded() {
    assert_bundle_reads_take_turns(
        "signed-rule-packs.json",
        "/v1/rule-packs?host_id=h-1",
        "/etag",
        json!("e1"),
        json!("e2"),
    );
}

#[test]
fn policy_meta_reads_are_bounded() {
    assert_bundle_reads_take_turns(
        "signed-policy.json",
        "/v1/policy/meta",
        "/policy_version",
        json!(1),
        json!(2),
    );
}

#[test]
fn compliance_reads_are_bounded() {
    let dir = folder();
    let file = dir.path().join("signed-policy.json");
    let app = app(dir.path());
    let batch = json!({
        "envelope": {"host_id": HOST, "schema_version": 1},
        "events": [{"event_id": EVENT_ID, "sequence": 1,
                    "payload": serde_json::from_str::<Value>(&event(200)).unwrap()}],
    });

    // The compliance answer shows the version in the rows of known hosts.
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    std::fs::write(&file, bundle(1)).unwrap();
    one_worker().block_on(async {
        let posted = send(
            &app,
            "POST",
            "/v1/events",
            serde_json::to_vec(&batch).unwrap(),
        );
        assert_eq!(posted.await.unwrap().status(), StatusCode::OK);

        let (release, held) = std::sync::mpsc::channel::<()>();
        let holder = tokio::task::spawn_blocking(move || held.recv_timeout(DEADLINE));
        let mut first = send(&app, "GET", "/v1/fleet/compliance", Vec::new());
        assert!(is_waiting(&mut first).await);
        let mut second = send(&app, "GET", "/v1/fleet/compliance", Vec::new());
        assert!(is_waiting(&mut second).await);
        let changed = file.clone();
        let change = tokio::task::spawn_blocking(move || std::fs::write(changed, bundle(2)));

        release.send(()).unwrap();
        holder.await.unwrap().unwrap();
        change.await.unwrap().unwrap();
        let shown = "/rows/0/server_current_policy_version";
        assert_eq!(json_of(first).await.pointer(shown), Some(&json!(1)));
        assert_eq!(json_of(second).await.pointer(shown), Some(&json!(2)));
    });
}

/// Checks that the second of two requests for `uri` saw the changed event file.
fn assert_event_reads_take_turns(uri: &str, shown: &str) {
    let dir = folder();
    let file = dir
        .path()
        .join("events")
        .join(HOST)
        .join("received-2026-05-17.jsonl");

    let (first, second) = answers_around_a_file_change(uri, file, event(200), event(301), false);

    assert_eq!(first.unwrap().pointer(shown), Some(&json!(200)));
    assert_eq!(second.pointer(shown), Some(&json!(301)));
}

#[test]
fn event_list_reads_are_bounded() {
    assert_event_reads_take_turns("/v1/events", "/events/0/evidence/observed_status");
}

#[test]
fn event_lookup_reads_are_bounded() {
    assert_event_reads_take_turns(
        &format!("/v1/events/{EVENT_ID}"),
        "/evidence/observed_status",
    );
}

#[test]
fn a_dropped_request_keeps_its_turn_until_its_read_ends() {
    let dir = folder();

    let (_, second) = answers_around_a_file_change(
        "/v1/policy?host_id=h-1",
        dir.path().join("signed-policy.json"),
        bundle(1),
        bundle(2),
        true,
    );

    assert_eq!(second["etag"], "e2");
}
