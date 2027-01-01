//! Files the server reads per request, on reload or at start-up, and the event
//! files it appends to, are opened only when they are regular files. Every call
//! runs on a thread with a deadline, so that a read
//! that never returns fails the test instead of hanging the suite.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use lodeline_server::app::{build_router, AppState};
use lodeline_server::auth::ReadToken;
use lodeline_server::fleet_index::FleetIndex;
use lodeline_server::persist::HighWater;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const POLICY_FILE: &str = "signed-policy.json";
const RULE_PACKS_FILE: &str = "signed-rule-packs.json";
const EVENT_ID: &str = "00000000-0000-0000-0000-00000000000a";

fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the call did not return in time")
}

fn state_in(dir: &Path) -> Arc<AppState> {
    Arc::new(AppState {
        events_out_dir: dir.join("events"),
        policy_bundle_path: dir.join(POLICY_FILE),
        rule_packs_bundle_path: Some(dir.join(RULE_PACKS_FILE)),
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
    })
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A batch with one event from `h-1`.
fn one_event() -> Vec<u8> {
    let events = json!({
        "envelope": {"host_id": "h-1", "schema_version": 1},
        "events": [{"event_id": EVENT_ID, "sequence": 1, "payload": {
            "schema_version": 1,
            "event_id": EVENT_ID,
            "ts": "2026-05-11T00:00:00Z",
            "host_id": "h-1",
            "agent_version": "0.1.0",
            "severity": "warn",
            "source": {"kind": "agent"},
            "subject": {"kind": "self"},
            "evidence": {"kind": "host_id_conflict", "observed_status": 200},
            "target_id": null
        }}],
    });
    serde_json::to_vec(&events).unwrap()
}

/// `GET uri` on a server whose folder is `dir`, after one host has reported.
fn get(dir: &Path, uri: &'static str) -> (StatusCode, Value) {
    let state = state_in(dir);
    within(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let app = build_router(state);
            let (status, _) = call(&app, "POST", "/v1/events", one_event()).await;
            assert_eq!(status, StatusCode::OK);
            call(&app, "GET", uri, Vec::new()).await
        })
    })
}

/// Puts something other than a regular file at both bundle paths, then checks
/// that each route gives the answer it gives for a file it cannot read.
fn assert_routes_refuse(make: impl Fn(&Path), still_there: impl Fn(&Path) -> bool) {
    let dir = tempfile::tempdir().unwrap();
    for file in [POLICY_FILE, RULE_PACKS_FILE] {
        make(&dir.path().join(file));
    }

    let (status, body) = get(dir.path(), "/v1/policy?host_id=h-1");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "policy");
    assert_eq!(body["error"], "bundle_read_failed", "policy");

    let (status, body) = get(dir.path(), "/v1/policy/meta");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "policy meta");
    assert_eq!(
        body["error"]["message"], "bundle read failed",
        "policy meta"
    );

    let (status, body) = get(dir.path(), "/v1/fleet/compliance");
    assert_eq!(status, StatusCode::OK, "compliance");
    assert_eq!(body["rows"][0]["host_id"], "h-1", "compliance");
    assert_eq!(
        body["rows"][0]["server_current_policy_version"],
        Value::Null,
        "compliance"
    );

    let (status, body) = get(dir.path(), "/v1/rule-packs?host_id=h-1");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "rule packs");
    assert_eq!(body["error"], "bundle_read_failed", "rule packs");

    for file in [POLICY_FILE, RULE_PACKS_FILE] {
        assert!(still_there(&dir.path().join(file)), "{file} changed");
    }
}

#[test]
fn a_directory_at_a_bundle_path_gets_the_unreadable_answer() {
    assert_routes_refuse(|p| std::fs::create_dir(p).unwrap(), Path::is_dir);
}

fn write_bundles(dir: &Path) {
    let bundle = serde_json::to_vec(&json!({"etag": "e1", "policy_version": 7})).unwrap();
    for file in [POLICY_FILE, RULE_PACKS_FILE] {
        std::fs::write(dir.join(file), &bundle).unwrap();
    }
}

fn assert_routes_serve(dir: &Path) {
    let (status, body) = get(dir, "/v1/policy?host_id=h-1");
    assert_eq!((status, &body["etag"]), (StatusCode::OK, &json!("e1")));
    let (status, body) = get(dir, "/v1/policy/meta");
    assert_eq!(
        (status, &body["policy_version"]),
        (StatusCode::OK, &json!(7))
    );
    let (status, body) = get(dir, "/v1/fleet/compliance");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["rows"][0]["server_current_policy_version"], 7);
    let (status, body) = get(dir, "/v1/rule-packs?host_id=h-1");
    assert_eq!((status, &body["etag"]), (StatusCode::OK, &json!("e1")));
}

#[test]
fn regular_bundle_files_are_served() {
    let dir = tempfile::tempdir().unwrap();
    write_bundles(dir.path());
    assert_routes_serve(dir.path());
}

#[cfg(unix)]
mod unix {
    use super::*;
    use lodeline_server::audit_key::AuditKey;
    use lodeline_server::boot_rebuild::rebuild_from_jsonl;
    use lodeline_server::jsonl_scan::{find_by_id, scan, ScanFilters};
    use lodeline_server::persist::receive_times_path;
    use lodeline_server::proxy::audit::{AuditEntry, MgmtAudit, AUDIT_FILE};
    use lodeline_server::proxy::verifiers::{AuthOutcome, MgmtAuth};
    use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
    use std::path::PathBuf;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a NUL-terminated path that lives across the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    fn is_fifo(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_fifo())
    }

    fn is_dev_zero_link(path: &Path) -> bool {
        std::fs::read_link(path).is_ok_and(|t| t == Path::new("/dev/zero"))
    }

    #[test]
    fn a_fifo_at_a_bundle_path_gets_the_unreadable_answer() {
        assert_routes_refuse(fifo, is_fifo);
    }

    #[test]
    fn a_link_to_dev_zero_at_a_bundle_path_gets_the_unreadable_answer() {
        assert_routes_refuse(|p| symlink("/dev/zero", p).unwrap(), is_dev_zero_link);
    }

    #[test]
    fn links_to_regular_bundle_files_are_served() {
        let dir = tempfile::tempdir().unwrap();
        write_bundles(dir.path());
        for file in [POLICY_FILE, RULE_PACKS_FILE] {
            let target = dir.path().join(format!("{file}.target"));
            std::fs::rename(dir.path().join(file), &target).unwrap();
            symlink(&target, dir.path().join(file)).unwrap();
        }
        assert_routes_serve(dir.path());
    }

    const HOSTS: [&str; 4] = [
        "0190b8a0-1111-7abc-8def-000000000001",
        "0190b8a0-2222-7abc-8def-000000000002",
        "0190b8a0-3333-7abc-8def-000000000003",
        "0190b8a0-4444-7abc-8def-000000000004",
    ];
    const DAY_FILE: &str = "received-2026-05-17.jsonl";

    fn fifo_and_directory() -> [Obstacle; 2] {
        let [fifo, directory, _] = obstacles();
        [fifo, directory]
    }

    fn dev_zero() -> [Obstacle; 1] {
        let [_, _, link] = obstacles();
        [link]
    }

    fn untouched(what: &str, path: &Path) -> bool {
        match what {
            "fifo" => is_fifo(path),
            "directory" => path.is_dir(),
            _ => is_dev_zero_link(path),
        }
    }

    /// An event of 2026-05-17 whose id carries that day.
    fn event_id(seq: u128) -> uuid::Uuid {
        let ms = (time::macros::datetime!(2026-05-17 12:00 UTC).unix_timestamp() as u128) * 1000;
        uuid::Uuid::from_u128((ms << 80) | (0x7abc << 64) | (0x8def << 48) | seq)
    }

    fn host_meta_line(host_id: &str) -> String {
        let line = json!({
            "schema_version": 1,
            "event_id": event_id(1),
            "ts": "2026-05-17T12:00:00Z",
            "host_id": host_id,
            "agent_version": "0.5.0",
            "severity": "info",
            "source": {"kind": "agent"},
            "subject": {"kind": "self"},
            "evidence": {
                "kind": "host_meta_snapshot",
                "snapshot": {
                    "hostname": "alice",
                    "os_name": null, "os_version": null, "kernel_version": null,
                    "architecture": null, "interfaces": [],
                    "default_gateway_v4": null, "default_gateway_v6": null,
                    "dns_servers": []
                },
                "is_reattestation": false
            },
            "target_id": null
        });
        format!("{line}\n")
    }

    fn good_file(events: &Path, host_id: &str) -> PathBuf {
        let folder = events.join(host_id);
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join(DAY_FILE);
        std::fs::write(&path, host_meta_line(host_id)).unwrap();
        path
    }

    fn hostnames(events: &Path) -> Vec<(String, Option<String>)> {
        let events = events.to_path_buf();
        let map = within(move || rebuild_from_jsonl(&events).unwrap());
        let mut names: Vec<_> = map
            .iter()
            .map(|(id, h)| (id.clone(), h.hostname().map(str::to_string)))
            .collect();
        names.sort();
        names
    }

    fn assert_rebuild_skips_event_files<const N: usize>(odd: [Obstacle; N]) {
        let dir = tempfile::tempdir().unwrap();
        good_file(dir.path(), HOSTS[0]);
        let mut paths = Vec::new();
        for (i, (what, make)) in odd.into_iter().enumerate() {
            let path = dir
                .path()
                .join(HOSTS[0])
                .join(format!("received-2026-05-1{i}.jsonl"));
            make(&path);
            paths.push((what, path));
        }

        assert_eq!(
            hostnames(dir.path()),
            [(HOSTS[0].to_string(), Some("alice".to_string()))]
        );
        for (what, path) in paths {
            assert!(untouched(what, &path), "{what}");
        }
    }

    #[test]
    fn rebuild_skips_a_fifo_and_a_directory_among_the_event_files() {
        assert_rebuild_skips_event_files(fifo_and_directory());
    }

    #[test]
    fn rebuild_skips_a_link_to_dev_zero_among_the_event_files() {
        assert_rebuild_skips_event_files(dev_zero());
    }

    fn assert_rebuild_ignores_receive_times<const N: usize>(odd: [Obstacle; N]) {
        for (what, make) in odd {
            let dir = tempfile::tempdir().unwrap();
            let events = good_file(dir.path(), HOSTS[0]);
            let path = receive_times_path(&events);
            make(&path);

            assert_eq!(
                hostnames(dir.path()),
                [(HOSTS[0].to_string(), Some("alice".to_string()))],
                "{what}"
            );
            assert!(untouched(what, &path), "{what}");
        }
    }

    #[test]
    fn rebuild_ignores_a_fifo_or_a_directory_at_a_receive_times_path() {
        assert_rebuild_ignores_receive_times(fifo_and_directory());
    }

    #[test]
    fn rebuild_ignores_a_link_to_dev_zero_at_a_receive_times_path() {
        assert_rebuild_ignores_receive_times(dev_zero());
    }

    /// One host with a good file, and one host per odd entry with it at the
    /// same day's name, so a scan or a search has to pass it.
    fn assert_scans_skip<const N: usize>(odd: [Obstacle; N]) {
        let dir = tempfile::tempdir().unwrap();
        good_file(dir.path(), HOSTS[0]);
        let mut paths = Vec::new();
        for (host, (what, make)) in HOSTS[1..].iter().zip(odd) {
            let folder = dir.path().join(host);
            std::fs::create_dir(&folder).unwrap();
            make(&folder.join(DAY_FILE));
            paths.push((what, folder.join(DAY_FILE)));
        }
        let events = dir.path().to_path_buf();

        let (page, found, absent) = within(move || {
            let filters = ScanFilters {
                limit: 10,
                ..Default::default()
            };
            (
                scan(&events, &filters).unwrap(),
                find_by_id(&events, event_id(1)).unwrap(),
                // Reads every file of the day before it gives up.
                find_by_id(&events, event_id(2)).unwrap(),
            )
        });

        let expected = json!(event_id(1));
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0]["event_id"], expected);
        assert_eq!(found.unwrap()["event_id"], expected);
        assert_eq!(absent, None);
        for (what, path) in paths {
            assert!(untouched(what, &path), "{what}");
        }
    }

    #[test]
    fn scans_skip_a_fifo_and_a_directory_among_the_event_files() {
        assert_scans_skip(fifo_and_directory());
    }

    #[test]
    fn scans_skip_a_link_to_dev_zero_among_the_event_files() {
        assert_scans_skip(dev_zero());
    }

    /// Posts one event of `h-1` after `make` put something at the path of its
    /// event file, or of that file's receive times, for today and tomorrow.
    fn post_with(
        make: fn(&Path),
        at: fn(&Path) -> PathBuf,
    ) -> (tempfile::TempDir, StatusCode, Value) {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("events").join("h-1");
        std::fs::create_dir_all(&folder).unwrap();
        let today = time::OffsetDateTime::now_utc().date();
        for day in [today, today.next_day().unwrap()] {
            make(&at(&folder.join(format!("received-{day}.jsonl"))));
        }
        let state = state_in(dir.path());
        let (status, body) = within(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                call(&build_router(state), "POST", "/v1/events", one_event()).await
            })
        });
        (dir, status, body)
    }

    #[test]
    fn a_batch_for_an_event_file_that_is_not_a_regular_file_is_not_stored() {
        for (what, make) in obstacles() {
            let (_dir, status, body) = post_with(make, Path::to_path_buf);

            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
            assert_eq!(body["error"], "persist_failed", "{what}");
        }
    }

    #[test]
    fn a_batch_is_stored_when_the_receive_times_path_is_not_a_regular_file() {
        for (what, make) in obstacles() {
            let (dir, status, _) = post_with(make, receive_times_path);

            assert_eq!(status, StatusCode::OK, "{what}");
            let folder = dir.path().join("events").join("h-1");
            let stored: Vec<String> = std::fs::read_dir(folder)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|e| e == "jsonl") && p.is_file())
                .map(|p| std::fs::read_to_string(p).unwrap())
                .collect();
            assert_eq!(stored.len(), 1, "{what}");
            assert!(stored[0].contains(EVENT_ID), "{what}");
        }
    }

    fn write_verifiers(path: &Path) {
        let entries = json!({"entries": [{
            "key_id": "k1",
            "name": "alice",
            "verifier": lodeline_proxy_api::verifier::verifier_for("tok"),
            "scope": "identity",
            "caller_cert_fingerprint": FP,
        }]});
        std::fs::write(path, serde_json::to_vec(&entries).unwrap()).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn authenticate(auth: &MgmtAuth) -> AuthOutcome {
        auth.authenticate(FP, Some("tok"), time::OffsetDateTime::now_utc())
    }

    type Obstacle = (&'static str, fn(&Path));

    fn obstacles() -> [Obstacle; 3] {
        [
            ("fifo", fifo),
            ("directory", |p| std::fs::create_dir(p).unwrap()),
            ("link to /dev/zero", |p| symlink("/dev/zero", p).unwrap()),
        ]
    }

    #[test]
    fn a_verifier_path_that_is_not_a_regular_file_refuses_the_boot_load() {
        for (what, make) in obstacles() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("verifiers.json");
            make(&path);
            let load = path.clone();

            let refused = within(move || MgmtAuth::load(&load).is_err());

            assert!(refused, "{what}");
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{what}");
        }
    }

    #[test]
    fn a_reload_of_a_path_that_is_not_a_regular_file_denies_all() {
        for (what, make) in obstacles() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("verifiers.json");
            write_verifiers(&path);
            let auth = Arc::new(MgmtAuth::load(&path).unwrap());
            assert!(matches!(authenticate(&auth), AuthOutcome::Ok(_)), "{what}");
            std::fs::remove_file(&path).unwrap();
            make(&path);

            // The path a request takes, then the path SIGHUP takes.
            let reload = auth.clone();
            within(move || reload.refresh_if_changed());
            assert_eq!(authenticate(&auth), AuthOutcome::Denied, "{what}");
            let reload = auth.clone();
            within(move || reload.reload());
            assert_eq!(authenticate(&auth), AuthOutcome::Denied, "{what}");
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{what}");
        }
    }

    fn open_audit(dir: &Path) -> anyhow::Result<MgmtAudit> {
        MgmtAudit::open(dir, AuditKey::load_or_create(dir).unwrap())
    }

    fn entry() -> AuditEntry {
        AuditEntry {
            action: "proxy.enable".into(),
            ..Default::default()
        }
    }

    #[test]
    fn an_audit_path_that_is_not_a_regular_file_refuses_the_boot_open() {
        for (what, make) in obstacles() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(AUDIT_FILE);
            make(&path);
            let folder = dir.path().to_path_buf();

            let refused = within(move || open_audit(&folder).is_err());

            assert!(refused, "{what}");
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{what}");
        }
    }

    /// An open audit log whose file has been replaced by `make`.
    fn replaced_audit(make: fn(&Path), appended: bool) -> (tempfile::TempDir, Arc<MgmtAudit>) {
        let dir = tempfile::tempdir().unwrap();
        let audit = open_audit(dir.path()).unwrap();
        let path: PathBuf = dir.path().join(AUDIT_FILE);
        if appended {
            audit.append(entry()).unwrap();
            std::fs::remove_file(&path).unwrap();
        }
        make(&path);
        (dir, Arc::new(audit))
    }

    #[test]
    fn an_audit_read_of_a_path_that_is_not_a_regular_file_is_an_error() {
        for (what, make) in obstacles() {
            let (_dir, audit) = replaced_audit(make, false);

            let refused = within(move || audit.read(0, 10).is_err());

            assert!(refused, "{what}");
        }
    }

    #[test]
    fn an_audit_append_to_a_path_that_is_not_a_regular_file_is_an_error() {
        for (what, make) in obstacles() {
            // A first append reads the tail; a later one only opens for append.
            for appended in [false, true] {
                let (_dir, audit) = replaced_audit(make, appended);

                let refused = within(move || audit.append(entry()).is_err());

                assert!(refused, "{what}, appended before: {appended}");
            }
        }
    }

    #[test]
    fn a_regular_audit_file_is_appended_and_read() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open_audit(dir.path()).unwrap();
        audit.append(entry()).unwrap();

        let (records, next) = audit.read(0, 10).unwrap();

        assert_eq!((records.len(), next), (1, None));
        assert!(open_audit(dir.path()).is_ok());
    }
}
