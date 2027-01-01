//! `/v1/policy/meta` and `/v1/fleet/compliance` on bundles made by the signer.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use lodeline_server::app::{build_router, AppState};
use lodeline_server::auth::ReadToken;
use lodeline_server::fleet_index::FleetIndex;
use lodeline_server::persist::HighWater;
use lodeline_signer::keygen::keygen;
use lodeline_signer::sign::{sign_to_file, SignArgs};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};
use time::macros::datetime;
use tower::ServiceExt;

const EVENT_ID: &str = "00000000-0000-0000-0000-00000000000a";

fn app_in(dir: &Path) -> axum::Router {
    build_router(Arc::new(AppState {
        events_out_dir: dir.join("events"),
        policy_bundle_path: dir.join("signed-policy.json"),
        rule_packs_bundle_path: None,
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

async fn call(app: &axum::Router, method: &str, uri: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Bearer t")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Reports that host `h-1` applied policy `version`.
async fn report_applied(app: &axum::Router, version: i64) {
    let events = json!({
        "envelope": {"host_id": "h-1", "schema_version": 1},
        "events": [{"event_id": EVENT_ID, "sequence": 1, "payload": {
            "schema_version": 1,
            "event_id": EVENT_ID,
            "ts": "2026-12-02T00:00:00Z",
            "host_id": "h-1",
            "agent_version": "0.1.0",
            "severity": "info",
            "source": {"kind": "agent"},
            "subject": {"kind": "self"},
            "evidence": {"kind": "policy_reloaded", "policy_version": version},
            "target_id": null
        }}],
    });
    let body = serde_json::to_vec(&events).unwrap();
    let (status, ack) = call(app, "POST", "/v1/events", body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ack["accepted"].as_array().unwrap().len(), 1, "{ack}");
}

/// Signs policy version 7 as `lodeline-sign` does, then applies `edit` to the file.
fn write_signed_bundle(dir: &Path, edit: impl FnOnce(&mut Value)) {
    let key = keygen("k1", &dir.join("key.json")).unwrap();
    let yaml = dir.join("policy.yaml");
    std::fs::write(&yaml, "version: 1\n").unwrap();
    let out = dir.join("signed-policy.json");
    sign_to_file(
        SignArgs {
            yaml_path: &yaml,
            key_file: &key,
            policy_version: 7,
            valid_until: datetime!(2027-06-01 0:00 UTC),
            now: datetime!(2026-12-01 8:00 UTC),
        },
        &out,
    )
    .unwrap();
    let mut bundle: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    edit(&mut bundle);
    std::fs::write(&out, serde_json::to_vec(&bundle).unwrap()).unwrap();
}

fn signed_meta() -> Value {
    json!({
        "policy_version": 7,
        "signed_at": "2026-12-01T08:00:00Z",
        "signing_pubkey_id": "k1",
        "valid_until": "2027-06-01T00:00:00Z",
    })
}

#[tokio::test]
async fn policy_meta_reports_the_signed_envelope() {
    let dir = tempfile::tempdir().unwrap();
    // The signer writes one instant to both times. Move the unsigned one away.
    write_signed_bundle(dir.path(), |b| {
        b["applied_at"] = json!("2026-12-03T00:00:00Z")
    });

    let (status, body) = call(&app_in(dir.path()), "GET", "/v1/policy/meta", vec![]).await;

    assert_eq!((status, body), (StatusCode::OK, signed_meta()));
}

#[tokio::test]
async fn compliance_reports_drift_from_a_signed_bundle() {
    let dir = tempfile::tempdir().unwrap();
    write_signed_bundle(dir.path(), |_| {});
    let app = app_in(dir.path());
    report_applied(&app, 5).await;

    let (status, body) = call(&app, "GET", "/v1/fleet/compliance", vec![]).await;

    assert_eq!(status, StatusCode::OK);
    let row = &body["rows"][0];
    assert_eq!(row["server_current_policy_version"], 7);
    assert_eq!(row["last_applied_policy_version"], 5);
    assert_eq!(row["version_drift"], 2);
}

#[tokio::test]
async fn the_signed_envelope_wins_over_top_level_fields() {
    let dir = tempfile::tempdir().unwrap();
    write_signed_bundle(dir.path(), |b| {
        b["policy_version"] = json!(99);
        b["signed_at"] = json!("2020-01-01T00:00:00Z");
        b["valid_until"] = json!("2020-01-02T00:00:00Z");
    });
    let app = app_in(dir.path());
    report_applied(&app, 5).await;

    let (_, meta) = call(&app, "GET", "/v1/policy/meta", vec![]).await;
    let (_, compliance) = call(&app, "GET", "/v1/fleet/compliance", vec![]).await;

    assert_eq!(meta, signed_meta());
    assert_eq!(compliance["rows"][0]["server_current_policy_version"], 7);
}

#[tokio::test]
async fn a_bundle_with_neither_shape_answers_null() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("signed-policy.json"), r#"{"etag":"e1"}"#).unwrap();
    let app = app_in(dir.path());
    report_applied(&app, 5).await;

    let (_, meta) = call(&app, "GET", "/v1/policy/meta", vec![]).await;
    let (_, compliance) = call(&app, "GET", "/v1/fleet/compliance", vec![]).await;

    assert_eq!(
        meta,
        json!({"policy_version": null, "signed_at": null,
               "signing_pubkey_id": null, "valid_until": null})
    );
    let row = &compliance["rows"][0];
    assert_eq!(row["server_current_policy_version"], Value::Null);
    assert_eq!(row["version_drift"], 0);
}

#[tokio::test]
async fn a_null_envelope_leaves_the_top_level_fields_in_force() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("signed-policy.json"),
        r#"{"signed_envelope":null,"policy_version":4,"signed_at":"2026-10-01T00:00:00Z"}"#,
    )
    .unwrap();

    let (_, meta) = call(&app_in(dir.path()), "GET", "/v1/policy/meta", vec![]).await;

    assert_eq!(meta["policy_version"], 4);
    assert_eq!(meta["signed_at"], "2026-10-01T00:00:00Z");
}

/// The compliance row of a host at `applied`, beside a bundle that names `server`.
/// The route does not verify, so the edited envelope is read as written.
async fn row_for(server: i64, applied: i64) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write_signed_bundle(dir.path(), |b| {
        b["signed_envelope"]["policy_version"] = json!(server)
    });
    let app = app_in(dir.path());
    report_applied(&app, applied).await;
    let (status, body) = call(&app, "GET", "/v1/fleet/compliance", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    body["rows"][0].clone()
}

#[tokio::test]
async fn an_out_of_range_applied_version_caps_the_drift() {
    for (server, applied) in [(7, i64::MIN), (i64::MAX, -1)] {
        let row = row_for(server, applied).await;
        assert_eq!(row["version_drift"], i64::MAX, "{server} {applied}");
    }
}

#[tokio::test]
async fn an_out_of_range_bundle_version_gives_no_drift() {
    let row = row_for(i64::MIN, 5).await;
    assert_eq!(row["version_drift"], 0);
}
