//! A request handler reads its files on the blocking pool, not on a runtime
//! worker. Each test runs a runtime with one worker thread and holds the only
//! thread of its blocking pool: the request has to wait for that thread while
//! the worker answers the health probe.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use lodeline_proxy_api::verifier::verifier_for;
use lodeline_server::app::{build_router, build_router_with_proxy, AppState};
use lodeline_server::auth::ReadToken;
use lodeline_server::config::{EnrollMintConfig, ServerConfig};
use lodeline_server::enroll::mint::MintApi;
use lodeline_server::enroll::EnrollState;
use lodeline_server::fleet_index::FleetIndex;
use lodeline_server::persist::HighWater;
use lodeline_server::proxy::ProxyContext;
use lodeline_server::tls_accept::PeerIdentity;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const HOST: &str = "0190b8a0-1111-7abc-8def-000000000001";
const EVENT_ID: &str = "019e3570-0000-7abc-8def-000000000001";
const DEADLINE: Duration = Duration::from_secs(10);

fn state_in(dir: &Path, enroll: Option<EnrollState>) -> AppState {
    AppState {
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
        enroll,
        events_require_cert_host_match: false,
    }
}

fn request(method: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Bearer t")
        .body(Body::empty())
        .unwrap()
}

/// `request` with the identity of a client certificate that no verifier file
/// names.
fn from_unlisted_caller(method: &str, uri: &str) -> Request<Body> {
    let mut request = request(method, uri);
    request.extensions_mut().insert(Arc::new(PeerIdentity {
        fingerprint: "c".repeat(64),
        ..Default::default()
    }));
    request
}

/// Sends `request` while the blocking pool is held, checks that it waits and
/// that the health probe answers meanwhile, then frees the pool.
fn answer_after_the_blocking_pool_is_free(
    app: Router,
    request_under_test: Request<Body>,
) -> (StatusCode, Value) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let holder = tokio::task::spawn_blocking(move || held.recv_timeout(DEADLINE));
        let mut pending = tokio::spawn(app.clone().oneshot(request_under_test));

        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut pending)
                .await
                .is_err(),
            "answered while the blocking pool was held"
        );
        let health = app.oneshot(request("GET", "/v1/healthz")).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        release.send(()).unwrap();
        holder.await.unwrap().unwrap();
        let response = tokio::time::timeout(DEADLINE, pending)
            .await
            .expect("no answer after the pool was freed")
            .unwrap()
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    })
}

fn read_route(dir: &Path, uri: &str) -> (StatusCode, Value) {
    let app = build_router(Arc::new(state_in(dir, None)));
    answer_after_the_blocking_pool_is_free(app, request("GET", uri))
}

fn write_bundles(dir: &Path) {
    let bundle = serde_json::to_vec(&json!({"etag": "e1", "policy_version": 7})).unwrap();
    for file in ["signed-policy.json", "signed-rule-packs.json"] {
        std::fs::write(dir.join(file), &bundle).unwrap();
    }
}

fn write_event(dir: &Path) {
    let folder = dir.join("events").join(HOST);
    std::fs::create_dir_all(&folder).unwrap();
    let event = json!({
        "schema_version": 1,
        "event_id": EVENT_ID,
        "ts": "2026-05-17T12:00:00Z",
        "host_id": HOST,
        "agent_version": "0.1.0",
        "severity": "warn",
        "source": {"kind": "agent"},
        "subject": {"kind": "self"},
        "evidence": {"kind": "host_id_conflict", "observed_status": 200},
        "target_id": null
    });
    std::fs::write(
        folder.join("received-2026-05-17.jsonl"),
        format!("{event}\n"),
    )
    .unwrap();
}

#[test]
fn the_policy_route_reads_off_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    write_bundles(dir.path());

    let (status, body) = read_route(dir.path(), "/v1/policy?host_id=h-1");

    assert_eq!((status, &body["etag"]), (StatusCode::OK, &json!("e1")));
}

#[test]
fn the_rule_packs_route_reads_off_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    write_bundles(dir.path());

    let (status, body) = read_route(dir.path(), "/v1/rule-packs?host_id=h-1");

    assert_eq!((status, &body["etag"]), (StatusCode::OK, &json!("e1")));
}

#[test]
fn the_policy_meta_route_reads_off_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    write_bundles(dir.path());

    let (status, body) = read_route(dir.path(), "/v1/policy/meta");

    assert_eq!(
        (status, &body["policy_version"]),
        (StatusCode::OK, &json!(7))
    );
}

#[test]
fn the_compliance_route_reads_off_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    write_bundles(dir.path());

    let (status, body) = read_route(dir.path(), "/v1/fleet/compliance");

    assert_eq!((status, &body["rows"]), (StatusCode::OK, &json!([])));
}

#[test]
fn the_event_list_route_reads_off_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    write_event(dir.path());

    let (status, body) = read_route(dir.path(), "/v1/events");

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["events"][0]["event_id"], EVENT_ID);
}

#[test]
fn the_event_lookup_route_reads_off_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    write_event(dir.path());

    let (status, body) = read_route(dir.path(), &format!("/v1/events/{EVENT_ID}"));

    assert_eq!(
        (status, &body["event_id"]),
        (StatusCode::OK, &json!(EVENT_ID))
    );
}

/// The server refuses a secret file that others can read (unix).
#[cfg(unix)]
fn owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
#[cfg(not(unix))]
fn owner_only(_path: &Path) {}

fn write_verifiers(path: &Path, scope: &str, key_ids: &[&str]) {
    let entries: Vec<Value> = key_ids
        .iter()
        .map(|id| {
            json!({
                "key_id": id,
                "name": "alice",
                "verifier": verifier_for(&format!("token-{id}")),
                "scope": scope,
                "caller_cert_fingerprint": "a".repeat(64),
            })
        })
        .collect();
    std::fs::write(
        path,
        serde_json::to_vec(&json!({"entries": entries})).unwrap(),
    )
    .unwrap();
    owner_only(path);
}

fn ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(vec![]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// A server with proxy management on, whose verifier file changed after the
/// boot load.
fn app_with_changed_management_verifiers(dir: &tempfile::TempDir) -> Router {
    let path = |name: &str| dir.path().join(name).display().to_string();
    let proxy_ca = ca("proxy-ca").pem();
    std::fs::write(dir.path().join("proxyca.crt"), &proxy_ca).unwrap();
    std::fs::write(
        dir.path().join("bundle.pem"),
        format!("{}{proxy_ca}", ca("host-ca").pem()),
    )
    .unwrap();
    let verifiers = dir.path().join("verifiers.json");
    write_verifiers(&verifiers, "identity", &["k1"]);
    let config: ServerConfig = serde_yaml::from_str(&format!(
        "bind: '127.0.0.1:0'\ntls_cert_path: '{}'\ntls_key_path: '{}'\nclient_ca_path: '{}'\n\
         events_out_dir: '{}'\npolicy_bundle_path: '{}'\n\
         proxy:\n  ca_path: '{}'\n  registry_path: '{}'\n  registry_init: true\n  \
         management_verifiers: '{}'\n",
        path("server.crt"),
        path("server.key"),
        path("bundle.pem"),
        dir.path().display(),
        path("signed-policy.json"),
        path("proxyca.crt"),
        path("proxies.json"),
        path("verifiers.json"),
    ))
    .unwrap();
    let proxy = Arc::new(ProxyContext::load(&config).unwrap().unwrap());
    let app = build_router_with_proxy(Arc::new(state_in(dir.path(), None)), Some(proxy));
    write_verifiers(&verifiers, "identity", &["k1", "k2"]);
    app
}

#[test]
fn a_changed_management_verifier_file_is_read_off_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_with_changed_management_verifiers(&dir);

    let (status, _) =
        answer_after_the_blocking_pool_is_free(app, from_unlisted_caller("POST", "/v1/proxies"));

    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A server with the token mint on, whose verifier file changed after the boot
/// load.
fn app_with_changed_mint_verifiers(dir: &tempfile::TempDir) -> Router {
    let file = |name: &str| dir.path().join(name);
    let enroll_ca = ca("enroll-ca");
    std::fs::write(file("ca.crt"), enroll_ca.pem()).unwrap();
    std::fs::write(file("ca.key"), enroll_ca.key().serialize_pem()).unwrap();
    owner_only(&file("ca.key"));
    std::fs::write(file("hosts.json"), r#"{"hosts":[]}"#).unwrap();
    write_verifiers(&file("mint.json"), "enroll", &["k1"]);
    let mut enroll = EnrollState::load(
        Some(&file("ca.crt")),
        Some(&file("ca.key")),
        Some(&file("tokens.json")),
        Some(&file("hosts.json")),
        true,
        Some(30),
        file("enrollment-audit.jsonl"),
        None,
    )
    .expect("enrollment must load");
    let mint = EnrollMintConfig {
        verifiers: file("mint.json"),
        ttl_seconds: None,
        max_tokens: None,
    };
    enroll.mint_api = Some(MintApi::boot(&mint, Some(&enroll), true).unwrap());
    let app = build_router(Arc::new(state_in(dir.path(), Some(enroll))));
    write_verifiers(&file("mint.json"), "enroll", &["k1", "k2"]);
    app
}

#[test]
fn a_changed_mint_verifier_file_is_read_off_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_with_changed_mint_verifiers(&dir);

    let (status, _) = answer_after_the_blocking_pool_is_free(
        app,
        from_unlisted_caller("POST", "/v1/enroll-tokens"),
    );

    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Sends `request` so that the blocking task it starts is cancelled: the task
/// goes to a runtime that has shut down.
fn answer_when_the_blocking_task_is_cancelled(app: Router, request: Request<Body>) -> StatusCode {
    let stopped = tokio::runtime::Runtime::new().unwrap();
    let handle = stopped.handle().clone();
    drop(stopped);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let _entered = handle.enter();
        app.oneshot(request).await.unwrap().status()
    })
}

/// A request with a token that the verifier file accepts, from the caller that
/// the file names.
fn from_listed_caller(method: &str, uri: &str) -> Request<Body> {
    let mut request = from_unlisted_caller(method, uri);
    request.extensions_mut().insert(Arc::new(PeerIdentity {
        fingerprint: "a".repeat(64),
        // An issuer other than the proxy CA, so that a listed caller counts as
        // a management caller.
        issuer_dn: Some("CN=host-ca".into()),
        ..Default::default()
    }));
    request
        .headers_mut()
        .insert("authorization", "Bearer token-k1".parse().unwrap());
    request
}

#[test]
fn a_cancelled_management_verifier_refresh_answers_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_with_changed_management_verifiers(&dir);

    let status =
        answer_when_the_blocking_task_is_cancelled(app, from_listed_caller("POST", "/v1/proxies"));

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[test]
fn a_cancelled_mint_verifier_refresh_answers_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_with_changed_mint_verifiers(&dir);

    let status = answer_when_the_blocking_task_is_cancelled(
        app,
        from_listed_caller("POST", "/v1/enroll-tokens"),
    );

    assert_eq!(status, StatusCode::NOT_FOUND);
}
