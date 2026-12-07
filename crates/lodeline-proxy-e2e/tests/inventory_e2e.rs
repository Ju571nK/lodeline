#![cfg(unix)]
//! T-13c (#312): the inventory on the PRODUCTION path.
//!
//! The proxy is the real `lifecycle::run_tuned` (registry opened next to the
//! spool, relay observation sink, registry client with the real mTLS transport,
//! status probe), in front of a fake MCP upstream that pages `tools/list`, and
//! talking over loopback rustls mTLS to the real `lodeline-server` proxy routes. A
//! complete `tools/list` through the relay must become a baseline snapshot on the
//! server's read view; a changed listing must become drift; the status report
//! must carry the registry's real counts. A last test starts the REAL
//! `lodeline-proxy` binary (built without `test-util`).
//!
//! Requirements: PX-005, PX-006, PX-010; acceptance AC-02, AC-05.
//! Real-time polling with tuned short intervals; no paused clock.
//! The PKI/server helpers are copied from `spool_ingest_e2e.rs` (sharing them is
//! tracked in #284). Missing openssl, or no proxy binary, FAILS under `CI`.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lodeline_proxy::bootstrap::Bootstrap;
use lodeline_proxy::ingest_client::IngestParams;
use lodeline_proxy::lifecycle::{run_tuned, RunTuning};
use lodeline_proxy::registry_client::RegistryParams;
use lodeline_proxy::route::TableHandle;
use lodeline_proxy_api::verifier::verifier_for;
use lodeline_server::proxy::identity::proxy_san;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod common;
use common::{
    client_ext, fingerprint, mgmt_identity, mtls_client, pki, report_policy_v1, Pki, Server, Tweak,
};

const T_ID: &str = "tok-identity-inv";
const T_CFG: &str = "tok-config-inv";
const READ_BEARER: &str = "read-bearer";
const PROXY: &str = "px-inv";
const CLIENT_TOKEN: &str = "client-tok";
/// Message of the upstream JSON-RPC error that `NAMES[1]` calls get.
const ERROR_CANARY: &str = "upstream-error-message-canary-8d3f";
const WAIT: Duration = Duration::from_secs(30);

// ------------------------------------------------------------ fake MCP upstream

/// Names are canaries: they must never reach the server's views.
const NAMES: [&str; 4] = [
    "alphatoolcanary1",
    "betatoolcanary2",
    "gammatoolcanary3",
    "deltatoolcanary4",
];

struct UpState {
    /// `(name, description)` in listing order.
    tools: Vec<(String, String)>,
    page_size: usize,
    calls: usize,
}

struct Upstream {
    port: u16,
    state: Arc<Mutex<UpState>>,
}

impl Upstream {
    fn set_tools(&self, tools: &[(&str, &str)]) {
        self.state.lock().unwrap().tools = owned(tools);
    }
}

fn owned(tools: &[(&str, &str)]) -> Vec<(String, String)> {
    tools
        .iter()
        .map(|(n, d)| (n.to_string(), d.to_string()))
        .collect()
}

fn answer(state: &Mutex<UpState>, body: &[u8]) -> Vec<u8> {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let id = v["id"].clone();
    let result = if v["method"] == "initialize" {
        json!({"protocolVersion":"2025-11-25", "capabilities":{"tools":{}}, "serverInfo":{"name":"fixture","version":"1"}})
    } else if v["method"] == "tools/call" {
        state.lock().unwrap().calls += 1;
        if v["params"]["name"] == NAMES[1] {
            return serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": ERROR_CANARY}})).unwrap();
        }
        json!({"content":[{"type":"text","text":"private-result-canary"}]})
    } else if v["method"] == "tools/list" {
        let s = state.lock().unwrap();
        let offset: usize = v["params"]["cursor"]
            .as_str()
            .and_then(|c| c.strip_prefix('o'))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let end = (offset + s.page_size).min(s.tools.len());
        let tools: Vec<Value> = s.tools[offset.min(end)..end]
            .iter()
            .map(|(n, d)| json!({"name": n, "description": d, "inputSchema": {"type": "object"}}))
            .collect();
        let mut r = json!({ "tools": tools });
        if end < s.tools.len() {
            r["nextCursor"] = json!(format!("o{end}"));
        }
        r
    } else {
        json!({})
    };
    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "result": result})).unwrap()
}

async fn upstream(tools: &[(&str, &str)], page_size: usize) -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(UpState {
        tools: owned(tools),
        page_size,
        calls: 0,
    }));
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let st = st.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let (head_end, want) = loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let want = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + want {
                            break (i + 4, want);
                        }
                    }
                };
                let request = &buf[head_end..head_end + want];
                let v: Value = serde_json::from_slice(request).unwrap_or(Value::Null);
                let body = answer(&st, request);
                if v["params"]["wait"] == true {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
                let _ = s.shutdown().await;
            });
        }
    });
    Upstream { port, state }
}

// ---------------------------------------------------------------- harness

fn spec(up_port: u16, policy: Option<Value>) -> Value {
    let mut spec = json!({
        "schema_version": 1,
        "proxy_id": PROXY,
        "allowed_origins": ["https://app.example.com"],
        "routes": [{
            "route_id": "r1",
            "upstream_id": "up1",
            "upstream_url": format!("http://127.0.0.1:{up_port}/mcp"),
            "upstream_protocol": "2025-11-25",
            "credential_ref": "gh",
        }],
        "principals": [{
            "principal_id": "claude",
            "verifiers": [{"key_id": "k1", "verifier": verifier_for(CLIENT_TOKEN)}],
            "routes": ["r1"],
        }],
    });
    if let Some(p) = policy {
        spec["routes"][0]["policy"] = p;
    }
    spec
}

struct H {
    pki: Pki,
    proxy_cert: (PathBuf, PathBuf),
    srv: Server,
    host: reqwest::Client,
    up: Upstream,
    started: std::time::Instant,
}

async fn mgmt_call(
    c: &reqwest::Client,
    port: u16,
    method: &str,
    path: &str,
    bearer: &str,
    body: Value,
) -> (u16, String) {
    let r = c
        .request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("https://127.0.0.1:{port}{path}"),
        )
        .bearer_auth(bearer)
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

impl H {
    async fn new(tools: &[(&str, &str)], page_size: usize) -> Option<H> {
        Self::with_policy(tools, page_size, None).await
    }

    async fn with_policy(
        tools: &[(&str, &str)],
        page_size: usize,
        policy: Option<Value>,
    ) -> Option<H> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let pki = pki("inv")?;
        let up = upstream(tools, page_size).await;
        let mgmt_cert = mgmt_identity(&pki, T_ID, T_CFG);
        let proxy_cert = pki.leaf("proxyca", "proxy", PROXY, &client_ext(&proxy_san(PROXY)));
        // The read API takes a host certificate (not the management caller's).
        let host_cert = pki.leaf("hostca", "host", "host-1", &client_ext("host-1"));
        let host = mtls_client(&pki.p("hostca.crt"), &host_cert.0, &host_cert.1);
        let tweak: Tweak = Arc::new(|_| {});
        let srv = Server::start(&pki, 0, true, &tweak).await;
        let mgmt = mtls_client(&pki.p("hostca.crt"), &mgmt_cert.0, &mgmt_cert.1);
        let (st, b) = mgmt_call(
            &mgmt,
            srv.port,
            "POST",
            "/v1/proxies",
            T_ID,
            json!({"proxy_id": PROXY, "display_name": "inv"}),
        )
        .await;
        assert_eq!(st, 201, "register: {b}");
        let (st, b) = mgmt_call(
            &mgmt,
            srv.port,
            "POST",
            &format!("/v1/proxies/{PROXY}/fingerprints"),
            T_ID,
            json!({"fingerprint": fingerprint(&proxy_cert.0)}),
        )
        .await;
        assert_eq!(st, 200, "fingerprint: {b}");
        if policy.is_some() {
            report_policy_v1(&pki, &proxy_cert, srv.port, PROXY).await;
        }
        let (st, b) = mgmt_call(
            &mgmt,
            srv.port,
            "PUT",
            &format!("/v1/proxies/{PROXY}/config"),
            T_CFG,
            json!({"expected_revision": 0, "config": spec(up.port, policy)}),
        )
        .await;
        assert_eq!(st, 200, "config put: {b}");
        Some(H {
            started: std::time::Instant::now(),
            pki,
            proxy_cert,
            srv,
            host,
            up,
        })
    }

    fn bootstrap_yaml(&self, listen: &str) -> String {
        let d = self.pki.dir.path();
        let secret = d.join("upstream-secret");
        std::fs::write(&secret, "UPSTREAM-SECRET-VALUE\n").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        format!(
            "proxy_id: {PROXY}\nlisten: \"{listen}\"\n\
             control_plane_url: \"https://127.0.0.1:{}\"\n\
             state_dir: {}\nclient_cert_file: {}\nclient_key_file: {}\nca_file: {}\n\
             credentials:\n  gh:\n    secret_file: {}\n    upstream_origins: [\"http://127.0.0.1:{}\"]\n",
            self.srv.port,
            self.state_dir().display(),
            self.proxy_cert.0.display(),
            self.proxy_cert.1.display(),
            self.pki.p("hostca.crt").display(),
            secret.display(),
            self.up.port,
        )
    }

    fn state_dir(&self) -> PathBuf {
        self.pki.dir.path().join("proxy-state")
    }

    /// What to print when the state_dir lock cannot be taken: the lock file,
    /// its holders (best effort, `lsof`) and how long this test has run.
    fn lock_report(&self) -> String {
        let lock = self.state_dir().join(lodeline_proxy::state_dir::LOCK_FILE);
        let holders = Command::new("lsof")
            .arg(&lock)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_else(|e| format!("lsof failed: {e}"));
        format!(
            "lock file {} exists={} len={:?}; test running for {:?}; own pid {}; holders:\n{holders}",
            lock.display(),
            lock.exists(),
            std::fs::metadata(&lock).map(|m| m.len()).ok(),
            self.started.elapsed(),
            std::process::id(),
        )
    }

    /// Latest applied status snapshot the server holds.
    fn status(&self) -> Option<lodeline_proxy_api::ProxyStatus> {
        self.srv.ctx.store.entry(PROXY).and_then(|e| e.status)
    }

    /// An item list of the server's read API (host mTLS + read bearer).
    async fn items(&self, path: &str) -> Vec<Value> {
        let r = self
            .host
            .get(format!("https://127.0.0.1:{}{path}", self.srv.port))
            .bearer_auth(READ_BEARER)
            .send()
            .await
            .unwrap();
        let (st, t) = (r.status().as_u16(), r.text().await.unwrap());
        assert_eq!(st, 200, "{path}: {t}");
        for n in NAMES {
            assert!(!t.contains(n), "a tool name reached the read view");
        }
        serde_json::from_str::<Value>(&t).unwrap()["items"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn snapshots(&self) -> Vec<Value> {
        self.items(&format!("/v1/proxies/{PROXY}/inventory-snapshots"))
            .await
    }

    async fn drift(&self) -> Vec<Value> {
        self.items(&format!("/v1/proxies/{PROXY}/drift")).await
    }
}

async fn eventually<F: std::future::Future<Output = bool>>(what: &str, mut f: impl FnMut() -> F) {
    let start = Instant::now();
    while start.elapsed() < WAIT {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for: {what}");
}

// ------------------------------------------------------------ proxy runner

fn tuning(listener: std::net::TcpListener, registry_poll: Duration) -> RunTuning {
    let mut t = RunTuning {
        listener: Some(listener),
        ..RunTuning::default()
    };
    t.sync.poll = Duration::from_millis(150);
    t.sync.retry = Duration::from_millis(150);
    t.report.heartbeat = Duration::from_millis(200);
    t.report.retry = Duration::from_millis(150);
    t.report.max_backoff = Duration::from_millis(500);
    t.report.min_spacing = Duration::from_millis(50);
    t.ingest = IngestParams {
        poll: Duration::from_millis(30),
        retry: Duration::from_millis(100),
        max_backoff: Duration::from_millis(400),
        min_spacing: Duration::from_millis(10),
    };
    t.registry = RegistryParams {
        poll: registry_poll,
        retry: Duration::from_millis(100),
        max_backoff: Duration::from_millis(400),
        min_spacing: Duration::from_millis(20),
    };
    t
}

struct Running {
    listen: u16,
    session: tokio::sync::Mutex<Option<String>>,
    spool: Option<lodeline_proxy::spool::Spool>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

/// The proxy through `lifecycle::run_tuned`, which is the production `run_inner`.
/// The registry client idles for `registry_poll` between steps.
async fn start_proxy(h: &H, registry_poll: Duration) -> Running {
    let px = common::retry_locked(|| async move {
        let b = Bootstrap::from_yaml(&h.bootstrap_yaml("127.0.0.1:0"), h.pki.dir.path())
            .expect("bootstrap loads");
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = sock.local_addr().unwrap().port();
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let mut tune = tuning(sock, registry_poll);
        let (spool_tx, spool_rx) = tokio::sync::oneshot::channel();
        tune.spool_out = Some(spool_tx);
        let task = tokio::spawn(async move {
            run_tuned(
                &b,
                TableHandle::new(),
                async move {
                    let _ = rx.await;
                },
                tune,
            )
            .await
        });
        let spool = match tokio::time::timeout(WAIT, spool_rx).await {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => match task.await {
                Ok(Err(e)) => return Err(e),
                Ok(Ok(())) => panic!("the proxy stopped before its spool opened"),
                Err(e) => panic!("the proxy task failed before its spool opened: {e}"),
            },
            Err(_) => {
                task.abort();
                panic!("the proxy did not open its spool within {WAIT:?}")
            }
        };
        Ok(Running {
            listen,
            session: tokio::sync::Mutex::new(None),
            spool: Some(spool),
            stop: Some(stop),
            task: Some(task),
        })
    })
    .await
    .unwrap_or_else(|e| panic!("the proxy starts: {e}\n{}", h.lock_report()));
    eventually("the proxy forwards", || async {
        px.call(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .await
            .0
            == 200
    })
    .await;
    px
}

impl Running {
    /// One request through the relay: `(status, body)`.
    async fn call(&self, body: Value) -> (u16, Value) {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        self.call_on(&client, body).await
    }

    /// [`Running::call`] on `client`, so a load loop reuses its connection.
    async fn call_on(&self, client: &reqwest::Client, body: Value) -> (u16, Value) {
        let url = format!("http://127.0.0.1:{}/mcp/r1", self.listen);
        let mut session = self.session.lock().await;
        if session.is_none() {
            let r = client.post(&url).bearer_auth(CLIENT_TOKEN)
                .json(&json!({"jsonrpc":"2.0","id":"initialize","method":"initialize", "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}))
                .send().await;
            let Ok(r) = r else { return (0, Value::Null) };
            *session = r
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            if session.is_none() {
                return (r.status().as_u16(), Value::Null);
            }
        }
        let sid = session.clone().unwrap();
        drop(session);
        let r = client
            .post(&url)
            .header("mcp-session-id", sid)
            .header("mcp-protocol-version", "2025-11-25")
            .bearer_auth(CLIENT_TOKEN)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await;
        match r {
            Ok(r) => {
                let st = r.status().as_u16();
                (st, r.json().await.unwrap_or(Value::Null))
            }
            Err(_) => (0, Value::Null),
        }
    }

    /// A complete `tools/list` through the relay, following `nextCursor`.
    async fn list_all(&self) -> usize {
        let (mut cursor, mut total, mut id) = (None::<String>, 0, 10);
        loop {
            id += 1;
            let mut req = json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"});
            if let Some(c) = &cursor {
                req["params"] = json!({ "cursor": c });
            }
            let (st, v) = self.call(req).await;
            assert_eq!(st, 200, "tools/list: {v}");
            total += v["result"]["tools"].as_array().map_or(0, Vec::len);
            match v["result"]["nextCursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => return total,
            }
        }
    }

    async fn stop(mut self) {
        let _ = self.stop.take().expect("running").send(());
        let r = tokio::time::timeout(Duration::from_secs(20), self.task.take().expect("running"))
            .await
            .expect("proxy stops within the grace")
            .expect("proxy task joins");
        r.expect("proxy run returns Ok");
    }
}

// ------------------------------------------------------------------- tests

/// A complete, paged `tools/list` through the relay becomes a baseline snapshot
/// on the server; a changed listing becomes drift; the status report carries the
/// registry's real counts (T-13c on the production path: the sink, the engine,
/// the registry client, the probe).
#[tokio::test]
async fn a_listing_through_the_relay_becomes_a_baseline_and_then_drift() {
    let Some(h) = H::new(
        &[
            (NAMES[0], "first tool"),
            (NAMES[1], "second tool"),
            (NAMES[2], "third tool"),
        ],
        2,
    )
    .await
    else {
        return;
    };

    // Phase 1: the registry client idles for a long while, so the entries the
    // listing mints stay pending and the status report shows them.
    let px = start_proxy(&h, Duration::from_secs(120)).await;
    // Let the client's first (idle) step happen before the listing completes.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(px.list_all().await, 3);
    eventually("status shows the three pending entries", || async {
        h.status().is_some_and(|s| {
            s.registry.pending_entries.get() == 3
                && !s.registry.sync_stalled
                && s.registry.quarantined_entries.map(|v| v.get()) == Some(0)
                && s.registry.poisoned_entries.map(|v| v.get()) == Some(0)
                && s.registry.discarded_reports.map(|v| v.get()) == Some(0)
        })
    })
    .await;
    assert!(
        h.snapshots().await.is_empty(),
        "nothing is uploaded while the client idles"
    );
    px.stop().await;

    // Phase 2: a restart. The entries and the queued report were durable.
    let px = start_proxy(&h, Duration::from_millis(50)).await;
    eventually("the baseline snapshot is on the server", || async {
        h.snapshots().await.len() == 1
    })
    .await;
    let snaps = h.snapshots().await;
    assert_eq!(snaps[0]["member_count"], 3);
    assert_eq!(snaps[0]["comparison_state"], "baseline");
    assert_eq!(snaps[0]["is_first_baseline"], true);
    eventually("nothing is pending any more", || async {
        h.status()
            .is_some_and(|s| s.registry.pending_entries.get() == 0 && !s.registry.sync_stalled)
    })
    .await;
    assert!(h.drift().await.is_empty(), "a baseline is not drift");

    // Phase 3: the upstream changes one tool and adds another.
    h.up.set_tools(&[
        (NAMES[0], "first tool"),
        (NAMES[1], "second tool CHANGED"),
        (NAMES[2], "third tool"),
        (NAMES[3], "fourth tool"),
    ]);
    assert_eq!(px.list_all().await, 4);
    eventually("drift records are on the server", || async {
        !h.drift().await.is_empty()
    })
    .await;
    let drift = h.drift().await;
    let mut kinds: Vec<&str> = drift
        .iter()
        .map(|d| d["change"].as_str().unwrap())
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, vec!["added", "changed"], "{drift:?}");
    assert_eq!(h.snapshots().await.len(), 2);
    assert_eq!(h.snapshots().await[0]["member_count"], 4, "newest first");
    px.stop().await;
    assert!(h.srv.stop().await > 0);
}

/// A listing that never completes (the client stops after the first page) changes
/// nothing on the server and is closed as incomplete when the proxy stops.
#[tokio::test]
async fn an_unfinished_listing_never_becomes_a_snapshot() {
    let Some(h) = H::new(
        &[
            (NAMES[0], "first tool"),
            (NAMES[1], "second tool"),
            (NAMES[2], "third tool"),
        ],
        2,
    )
    .await
    else {
        return;
    };
    let px = start_proxy(&h, Duration::from_secs(120)).await;
    let (st, v) = px
        .call(json!({"jsonrpc": "2.0", "id": 21, "method": "tools/list"}))
        .await;
    assert_eq!(st, 200);
    assert!(v["result"]["nextCursor"].is_string());
    // The shutdown ends the open chain (`session_ended`) and queues a report.
    px.stop().await;
    let (store, _) =
        lodeline_proxy::registry_store::RegistryStore::open(&h.state_dir(), PROXY).unwrap();
    let reports: Vec<Value> = store
        .pending_reports(100)
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0]["completeness"], "incomplete");
    assert_eq!(reports[0]["incomplete_reason"], "session_ended");
    assert!(h.snapshots().await.is_empty());
}

/// H1: the client skips ahead with a cursor the proxy never handed out. The
/// upstream answers it happily and the last page has no `nextCursor`, but the
/// relay's keyed cursor tag does not match, so the listing is NOT complete.
#[tokio::test]
async fn a_forged_cursor_never_completes_a_listing() {
    let Some(h) = H::new(
        &[
            (NAMES[0], "first tool"),
            (NAMES[1], "second tool"),
            (NAMES[2], "third tool"),
        ],
        2,
    )
    .await
    else {
        return;
    };
    let px = start_proxy(&h, Duration::from_secs(120)).await;
    let (st, v) = px
        .call(json!({"jsonrpc": "2.0", "id": 31, "method": "tools/list"}))
        .await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["nextCursor"], "o2");
    // "o1" is a valid cursor for the upstream but not the one it was handed.
    let (st, v) = px
        .call(json!({"jsonrpc": "2.0", "id": 32, "method": "tools/list",
                     "params": {"cursor": "o1"}}))
        .await;
    assert_eq!(st, 200);
    assert!(v["result"]["nextCursor"].is_null());
    px.stop().await;
    let (store, _) =
        lodeline_proxy::registry_store::RegistryStore::open(&h.state_dir(), PROXY).unwrap();
    let reports: Vec<Value> = store
        .pending_reports(100)
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0]["completeness"], "incomplete");
    assert_eq!(reports[0]["incomplete_reason"], "cursor_invalid");
    assert!(h.snapshots().await.is_empty());
}

/// Calls of `method` from `clients` concurrent clients, `calls` each, through
/// the relay; returns how many were answered 503.
async fn refused_under_load(
    px: &Arc<Running>,
    method: &'static str,
    clients: u64,
    calls: u64,
) -> u64 {
    let mut tasks = Vec::new();
    for c in 0..clients {
        let px = px.clone();
        tasks.push(tokio::spawn(async move {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();
            let mut refused = 0;
            for i in 0..calls {
                let mut body = json!({"jsonrpc": "2.0", "id": c * 1000 + i, "method": method});
                if method == "tools/call" {
                    body["params"] = json!({"name": NAMES[0], "arguments": {}});
                }
                let (st, v) = px.call_on(&client, body).await;
                match st {
                    200 => {}
                    503 => refused += 1,
                    other => panic!("{method} answered {other}: {v}"),
                }
            }
            refused
        }));
    }
    let mut refused = 0;
    for t in tasks {
        refused += t.await.unwrap();
    }
    refused
}

/// Concurrent `tools/call` through the relay on a healthy registry are never
/// refused. At the per-principal call limit (8) more registry lookups overlap
/// than there are blocking-read slots, and an overlap is not a registry that
/// cannot answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_tool_calls_on_a_healthy_registry_are_not_refused() {
    let Some(h) = H::new(&[(NAMES[0], "first tool")], 10).await else {
        return;
    };
    let px = Arc::new(start_proxy(&h, Duration::from_secs(120)).await);
    assert_eq!(px.list_all().await, 1);
    let (clients, calls) = (8, 100);
    let refused = refused_under_load(&px, "tools/call", clients, calls).await;
    assert_eq!(refused, 0, "of {} tools/call", clients * calls);
    Arc::into_inner(px).expect("no clients left").stop().await;
    assert!(h.srv.stop().await > 0);
}

/// Sustained concurrent load keeps every call: the audit writer keeps up with
/// completions, so its bounded queue never fills and no start is refused.
/// More calls than the queue holds, for a call that needs no registry lookup
/// (`ping`) and one that does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sustained_concurrent_calls_are_not_refused() {
    let Some(h) = H::new(&[(NAMES[0], "first tool")], 10).await else {
        return;
    };
    let px = Arc::new(start_proxy(&h, Duration::from_secs(120)).await);
    assert_eq!(px.list_all().await, 1);
    let (clients, calls) = (8, 400);
    for method in ["ping", "tools/call"] {
        let refused = refused_under_load(&px, method, clients, calls).await;
        assert_eq!(refused, 0, "of {} {method}", clients * calls);
    }
    Arc::into_inner(px).expect("no clients left").stop().await;
    assert!(h.srv.stop().await > 0);
}

// ------------------------------------------------------- the real binary

/// Build (a no-op when current) and locate the real `lodeline-proxy` binary, built
/// WITHOUT the `test-util` feature: the release code path. Failing to build or
/// find it fails the test.
fn proxy_binary() -> Option<PathBuf> {
    Some(common::real_proxy_binary().unwrap_or_else(|e| panic!("{e}")))
}

/// Kills the child if the test fails before it stopped it.
struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A REAL `lodeline-proxy` process (no test knobs, default pacing) turns a complete
/// `tools/list` into a baseline snapshot on the server, and stops cleanly.
#[tokio::test]
async fn real_lodeline_proxy_process_reports_a_baseline() {
    let Some(h) = H::new(&[(NAMES[0], "first tool"), (NAMES[1], "second tool")], 1).await else {
        return;
    };
    let cfg_path = h.pki.p("proxy.yaml");
    // The real binary binds its configured address: pick a free port.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = free.local_addr().unwrap().port();
    drop(free);
    std::fs::write(&cfg_path, h.bootstrap_yaml(&format!("127.0.0.1:{listen}"))).unwrap();
    let Some(bin) = proxy_binary() else {
        return;
    };
    let log = std::fs::File::create(h.pki.p("proxy.log")).unwrap();
    let child = Arc::new(Mutex::new(Child(
        Command::new(bin)
            .args(["run", "--config"])
            .arg(&cfg_path)
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .spawn()
            .expect("spawns the real proxy"),
    )));
    let px = Running {
        listen,
        session: tokio::sync::Mutex::new(None),
        spool: None,
        stop: None,
        task: None,
    };
    let alive = |child: &Arc<Mutex<Child>>| {
        if let Ok(Some(st)) = child.lock().unwrap().0.try_wait() {
            panic!("the proxy exited early: {st}");
        }
    };
    eventually("the real process forwards", || async {
        alive(&child);
        px.call(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .await
            .0
            == 200
    })
    .await;
    assert_eq!(px.list_all().await, 2);
    eventually("the baseline snapshot is on the server", || async {
        alive(&child);
        h.snapshots().await.len() == 1
    })
    .await;
    let kill = Command::new("kill")
        .args(["-TERM", &child.lock().unwrap().0.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    let start = Instant::now();
    let st = loop {
        if let Some(st) = child.lock().unwrap().0.try_wait().unwrap() {
            break st;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "no clean stop");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(st.success(), "clean exit, got {st}");
}

/// T-13d AC-03/05/06: actual relay events, local metadata lookup, replay,
/// duplicate acknowledgement, privacy and a full-spool dispatch oracle.
#[tokio::test]
async fn real_invocations_replay_deduplicate_and_refuse_before_dispatch() {
    use lodeline_proxy::config_sync::MtlsFetcher;
    use lodeline_proxy::ingest_client::{EventSource, IngestTransport};
    let Some(h) = H::new(&[(NAMES[0], "private-description-canary")], 10).await else {
        return;
    };
    let px = start_proxy(&h, Duration::from_millis(30)).await;
    let spool = px.spool.as_ref().unwrap().clone();
    eventually("initial events delivered", || async {
        spool.snapshot().unsent_events == 0
    })
    .await;
    spool.set_delivery_paused_for_test(true);
    assert_eq!(px.list_all().await, 1);
    // Inventory observation finishes off the I/O runtime; wait for the local
    // complete baseline before resolving a tool by its private name.
    eventually("local inventory complete", || async {
        h.status()
            .is_some_and(|s| s.registry.pending_entries.get() > 0)
            || !h.snapshots().await.is_empty()
    })
    .await;
    let (call, cancel) = tokio::join!(
        px.call(json!({"jsonrpc":"2.0","id":70,"method":"tools/call","params":{"name":NAMES[0],"arguments":{"private-argument-canary":"secret"},"wait":true}})),
        async {
            eventually("tool dispatched", || async {h.up.state.lock().unwrap().calls == 1}).await;
            px.call(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":70}})).await
        }
    );
    assert_eq!(call.0, 200);
    assert_eq!(cancel.0, 200);
    eventually("all relay events spooled", || async {
        spool.snapshot().unsent_events >= 5
    })
    .await;
    let before = h.up.state.lock().unwrap().calls;
    spool.set_capacity_for_test(0, 0);
    assert_eq!(
        px.call(json!({"jsonrpc":"2.0","id":71,"method":"tools/call","params":{"name":NAMES[0]}}))
            .await
            .0,
        503
    );
    assert_eq!(
        h.up.state.lock().unwrap().calls,
        before,
        "spool refusal never dispatches"
    );
    spool.set_capacity_for_test(1 << 30, 0);
    px.stop().await;
    drop(spool);
    // Reopen durable events as a restarted process, while no delivery loop is
    // running. This also proves stop drained the invocation writer.
    let bootstrap =
        Bootstrap::from_yaml(&h.bootstrap_yaml("127.0.0.1:0"), h.pki.dir.path()).unwrap();
    let lifecycle = common::retry_locked(|| async {
        Ok(lodeline_proxy::lifecycle::Lifecycle::start(&bootstrap)?)
    })
    .await
    .unwrap_or_else(|e| panic!("the proxy restarts: {e}\n{}", h.lock_report()));
    let mut source = lifecycle.open_spool(&Default::default()).unwrap();
    let events = source.next_events(100, &Default::default());
    let raw = serde_json::to_string(&events).unwrap();
    for canary in [
        NAMES[0],
        "private-description-canary",
        "private-argument-canary",
        "private-result-canary",
        CLIENT_TOKEN,
        "UPSTREAM-SECRET-VALUE",
    ] {
        assert!(!raw.contains(canary), "raw content in audit spool");
    }
    let vals: Vec<Value> = events
        .iter()
        .map(|e| serde_json::to_value(e).unwrap())
        .collect();
    let started = vals
        .iter()
        .find(|e| e["event_type"] == "invocation.started" && e["payload"]["method"] == "tools/call")
        .unwrap();
    assert_eq!(started["payload"]["route_revision"], 1);
    assert_eq!(started["payload"]["upstream_id"], "up1");
    assert_eq!(started["payload"]["protocol_version"], "2025-11-25");
    assert_eq!(started["payload"]["tool"]["status"], "identified");
    let inv = started["payload"]["invocation_id"].as_str().unwrap();
    let kinds: Vec<_> = vals
        .iter()
        .filter(|e| e["payload"]["invocation_id"] == inv)
        .map(|e| e["event_type"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "invocation.started",
            "invocation.cancel_requested",
            "invocation.completed"
        ]
    );
    // Simulate an ACK lost after server commit, then resend the same durable
    // batch. Production delivery is paused, so both replies are deterministic.
    let transport = MtlsFetcher::from_bootstrap(&bootstrap)
        .unwrap()
        .with_timeout(Duration::from_secs(5));
    let body = serde_json::to_vec(&json!({"events":events})).unwrap();
    for duplicate in [false, true] {
        let reply = transport.post_events(body.clone()).await.unwrap();
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        let v: Value = serde_json::from_slice(&reply.body).unwrap();
        let key = if duplicate {
            "duplicate_event_ids"
        } else {
            "accepted_event_ids"
        };
        assert_eq!(v[key].as_array().unwrap().len(), vals.len());
    }
    assert_eq!(
        source.snapshot().unsent_events,
        vals.len() as u64,
        "ACK deliberately lost locally"
    );
    source.close().await;
    drop(source);
    drop(lifecycle);
    let px = start_proxy(&h, Duration::from_millis(30)).await;
    eventually("replayed events acknowledged", || async {
        px.spool.as_ref().unwrap().snapshot().unsent_events == 0
    })
    .await;
    let items = h
        .items(&format!("/v1/proxy-invocations?proxy_id={PROXY}"))
        .await;
    let row = items.iter().find(|r| r["invocation_id"] == inv).unwrap();
    assert_eq!(row["lifecycle"], "completed");
    assert_eq!(row["outcome"], "success");
    assert_eq!(row["cancel_observed"], true);
    let query = serde_json::to_string(&items).unwrap();
    for canary in [
        NAMES[0],
        "private-argument-canary",
        "private-result-canary",
        CLIENT_TOKEN,
    ] {
        assert!(!query.contains(canary));
    }
    px.stop().await;
}

/// P2 slice 1 on the production path: rules in the applied config put a
/// `would_deny` decision on the durable start of a matching call and on no other,
/// both calls are answered as without rules, and no tool name, argument, result
/// or credential reaches the spool.
#[tokio::test]
async fn would_deny_rules_are_recorded_on_the_start_and_change_nothing() {
    use lodeline_proxy::ingest_client::EventSource;
    const ARG: &str = "raw-argument-canary-41c7";
    const ARG_ERR: &str = "raw-error-argument-canary-9b20";
    let policy = json!({"rules": [
        {"rule_id": "no-alpha", "effect": "deny", "enforcement": "would_deny",
         "match": {"tools": [NAMES[0]]}},
        {"rule_id": "claude-only-alpha-beta", "effect": "deny", "enforcement": "would_deny",
         "match": {"tools_except": [NAMES[0], NAMES[1]], "principals": ["claude"]}},
    ]});
    let Some(h) = H::with_policy(
        &[
            (NAMES[0], "private-description-canary"),
            (NAMES[1], "err tool"),
            (NAMES[2], "third"),
        ],
        10,
        Some(policy),
    )
    .await
    else {
        return;
    };
    let px = start_proxy(&h, Duration::from_millis(30)).await;
    let spool = px.spool.as_ref().unwrap().clone();
    eventually("initial events delivered", || async {
        spool.snapshot().unsent_events == 0
    })
    .await;
    spool.set_delivery_paused_for_test(true);
    assert_eq!(px.list_all().await, 3);
    eventually("local inventory complete", || async {
        h.status()
            .is_some_and(|s| s.registry.pending_entries.get() > 0)
            || !h.snapshots().await.is_empty()
    })
    .await;
    let call = |id: u64, name: &str, arg: &str| json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":{"k":arg}}});
    let (st, ok) = px.call(call(80, NAMES[0], ARG)).await;
    assert_eq!(st, 200);
    assert!(ok.to_string().contains("private-result-canary"), "{ok}");
    let (st, err) = px.call(call(81, NAMES[1], ARG_ERR)).await;
    assert_eq!(st, 200);
    assert!(err.to_string().contains(ERROR_CANARY), "{err}");
    let (st, third) = px.call(call(82, NAMES[2], ARG)).await;
    assert_eq!(st, 200);
    assert!(
        third.to_string().contains("private-result-canary"),
        "{third}"
    );
    assert_eq!(
        h.up.state.lock().unwrap().calls,
        3,
        "every call is forwarded"
    );
    eventually("all relay events spooled", || async {
        spool.snapshot().unsent_events >= 6
    })
    .await;
    px.stop().await;
    drop(spool);
    let bootstrap =
        Bootstrap::from_yaml(&h.bootstrap_yaml("127.0.0.1:0"), h.pki.dir.path()).unwrap();
    let lifecycle = common::retry_locked(|| async {
        Ok(lodeline_proxy::lifecycle::Lifecycle::start(&bootstrap)?)
    })
    .await
    .unwrap_or_else(|e| panic!("the proxy restarts: {e}\n{}", h.lock_report()));
    let mut source = lifecycle.open_spool(&Default::default()).unwrap();
    let events = source.next_events(100, &Default::default());
    let raw = serde_json::to_string(&events).unwrap();
    for canary in [
        ARG,
        ARG_ERR,
        NAMES[0],
        NAMES[1],
        NAMES[2],
        "private-description-canary",
        "private-result-canary",
        ERROR_CANARY,
        CLIENT_TOKEN,
        "UPSTREAM-SECRET-VALUE",
    ] {
        assert!(!raw.contains(canary), "{canary} in the audit spool");
    }
    let vals: Vec<Value> = events
        .iter()
        .map(|e| serde_json::to_value(e).unwrap())
        .collect();
    let starts: Vec<&Value> = vals
        .iter()
        .filter(|e| {
            e["event_type"] == "invocation.started" && e["payload"]["method"] == "tools/call"
        })
        .collect();
    assert_eq!(starts.len(), 3);
    let decision = |i: usize| starts[i]["payload"].get("decision").cloned();
    assert_eq!(
        decision(0),
        Some(json!({"kind": "would_deny", "rule_id": "no-alpha"}))
    );
    assert_eq!(
        decision(1),
        None,
        "the second tool is excluded by tools_except"
    );
    assert_eq!(
        decision(2),
        Some(json!({"kind": "would_deny", "rule_id": "claude-only-alpha-beta"}))
    );
    for e in vals
        .iter()
        .filter(|e| e["event_type"] != "invocation.started")
    {
        assert!(e["payload"].get("decision").is_none());
    }
    source.close().await;
}

/// AC-05 on the real binary: canaries in the arguments, the result and an
/// upstream JSON-RPC error message must not appear in any byte of the state
/// directory after a clean stop, nor in the process log at the default level
/// (`RUST_LOG` unset, so `info`).
#[tokio::test]
async fn call_canaries_reach_neither_the_state_dir_bytes_nor_the_default_log() {
    const ARG: &str = "raw-argument-canary-41c7";
    const ARG_ERR: &str = "raw-error-argument-canary-9b20";
    const RESULT: &str = "private-result-canary";
    let Some(h) = H::new(
        &[
            (NAMES[0], "private-description-canary"),
            (NAMES[1], "err tool"),
        ],
        10,
    )
    .await
    else {
        return;
    };
    let cfg_path = h.pki.p("proxy.yaml");
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = free.local_addr().unwrap().port();
    drop(free);
    std::fs::write(&cfg_path, h.bootstrap_yaml(&format!("127.0.0.1:{listen}"))).unwrap();
    let Some(bin) = proxy_binary() else {
        return;
    };
    let log_path = h.pki.p("canary-proxy.log");
    let child = Arc::new(Mutex::new(Child(
        Command::new(bin)
            .args(["run", "--config"])
            .arg(&cfg_path)
            .env_remove("RUST_LOG")
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&log_path).unwrap())
            .spawn()
            .expect("spawns the real proxy"),
    )));
    let px = Running {
        listen,
        session: tokio::sync::Mutex::new(None),
        spool: None,
        stop: None,
        task: None,
    };
    let alive = |child: &Arc<Mutex<Child>>| {
        if let Ok(Some(st)) = child.lock().unwrap().0.try_wait() {
            panic!("the proxy exited early: {st}");
        }
    };
    eventually("the real process forwards", || async {
        alive(&child);
        px.call(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .await
            .0
            == 200
    })
    .await;
    assert_eq!(px.list_all().await, 2);
    eventually("the baseline snapshot is on the server", || async {
        alive(&child);
        h.snapshots().await.len() == 1
    })
    .await;
    let (st, ok) = px
        .call(json!({"jsonrpc":"2.0","id":80,"method":"tools/call","params":{"name":NAMES[0],"arguments":{"k":ARG}}}))
        .await;
    assert_eq!(st, 200);
    assert!(
        ok.to_string().contains(RESULT),
        "the result reaches the client: {ok}"
    );
    let (st, err) = px
        .call(json!({"jsonrpc":"2.0","id":81,"method":"tools/call","params":{"name":NAMES[1],"arguments":{"k":ARG_ERR}}}))
        .await;
    assert_eq!(st, 200);
    assert!(
        err.to_string().contains(ERROR_CANARY),
        "the error reaches the client: {err}"
    );
    assert_eq!(h.up.state.lock().unwrap().calls, 2);
    eventually("both calls are on the server", || async {
        let rows = h
            .items(&format!("/v1/proxy-invocations?proxy_id={PROXY}"))
            .await;
        rows.iter().any(|r| r["outcome"] == "success")
            && rows.iter().any(|r| r["outcome"] != "success")
    })
    .await;
    let kill = Command::new("kill")
        .args(["-TERM", &child.lock().unwrap().0.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    let start = Instant::now();
    let st = loop {
        if let Some(st) = child.lock().unwrap().0.try_wait().unwrap() {
            break st;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "no clean stop");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(st.success(), "clean exit, got {st}");

    // Call content must be nowhere in the state dir. The tool name and
    // description come from the listing, and the local metadata registry keeps
    // them on purpose (see `registry_store.rs`), so only that store may hold them.
    let call_canaries = [
        ARG,
        ARG_ERR,
        RESULT,
        ERROR_CANARY,
        CLIENT_TOKEN,
        "UPSTREAM-SECRET-VALUE",
    ];
    let listing_canaries = ["private-description-canary", NAMES[0], NAMES[1]];
    let canaries: Vec<&str> = call_canaries.into_iter().chain(listing_canaries).collect();
    let mut files = Vec::new();
    let mut dirs = vec![h.state_dir()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                files.push(p);
            }
        }
    }
    let find = |hay: &[u8], needle: &str| hay.windows(needle.len()).any(|w| w == needle.as_bytes());
    let mut all = Vec::new();
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        let registry = f
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("registry.sqlite3"));
        for c in call_canaries {
            assert!(
                !find(&bytes, c),
                "{c} found in the bytes of {}",
                f.display()
            );
        }
        for c in listing_canaries {
            assert!(
                registry || !find(&bytes, c),
                "{c} found in the bytes of {}",
                f.display()
            );
        }
        all.extend_from_slice(&bytes);
    }
    // Controls: the scan reads real content. The spool holds the event type
    // and the upstream id of the calls (neither is private).
    for marker in ["invocation.started", "up1"] {
        assert!(
            find(&all, marker),
            "control marker {marker} is not in {} state files",
            files.len()
        );
    }
    let log = std::fs::read(&log_path).unwrap();
    for c in &canaries {
        assert!(!find(&log, c), "{c} found in the proxy log");
    }
    assert!(!log.is_empty(), "control: the default log has lines");
}

/// README "Not-yet-synced refs": an event 424 makes the producer upload the
/// pending entries from local state. The server reaches "the proxy believes the
/// entry is acked but the server lacks it" for real: it restarts with its
/// `proxy-metadata.sqlite` gone (the store is then created empty) while the
/// proxy registry and the ledger survive. A tool call naming the acked ref must
/// still reach the server: the entry is uploaded again and the event accepted.
#[tokio::test]
async fn an_event_424_uploads_an_entry_the_server_lost() {
    let Some(mut h) = H::new(&[(NAMES[0], "first tool")], 10).await else {
        return;
    };
    let px = start_proxy(&h, Duration::from_millis(30)).await;
    let spool = px.spool.as_ref().unwrap().clone();
    assert_eq!(px.list_all().await, 1);
    eventually("the baseline is on the server", || async {
        h.snapshots().await.len() == 1
    })
    .await;
    eventually("the entry is acked and the spool drained", || async {
        h.status()
            .is_some_and(|s| s.registry.pending_entries.get() == 0)
            && spool.snapshot().unsent_events == 0
    })
    .await;
    assert_eq!(h.srv.ctx.metadata.count(PROXY).unwrap(), 1);

    let port = h.srv.stop().await;
    for f in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(h.pki.dir.path().join(format!("proxy-metadata.sqlite{f}")));
    }
    let tweak: Tweak = Arc::new(|_| {});
    let mut up = None;
    for _ in 0..20 {
        up = Server::try_start(&h.pki, port, false, &tweak).await;
        if up.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    h.srv = up.expect("server rebinds its port");
    assert_eq!(
        h.srv.ctx.metadata.count(PROXY).unwrap(),
        0,
        "the server lost the entry"
    );

    let (st, v) = px
        .call(json!({"jsonrpc":"2.0","id":80,"method":"tools/call","params":{"name":NAMES[0]}}))
        .await;
    assert_eq!(st, 200, "{v}");
    eventually(
        "the entry is uploaded again and the start accepted",
        || async {
            h.srv.ctx.metadata.count(PROXY).unwrap() == 1 && spool.snapshot().unsent_events == 0
        },
    )
    .await;
    px.stop().await;
}
