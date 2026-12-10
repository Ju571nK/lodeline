#![cfg(unix)]
//! Slice S4 (modern request path), end to end on the production path.
//!
//! The proxy is the real `lifecycle::run_tuned` in front of a fake MCP upstream
//! that records every request it gets. It talks over loopback rustls mTLS to the
//! real `lodeline-server` proxy routes. The route `era` goes in through the
//! management API and the result is read from the server's read API: a real
//! proxy reports `era_v1`, the server accepts a `modern` route for it, a modern
//! request reaches the upstream byte for byte, the server ledger stores the
//! revision `2026-07-28`, and a rollback to `legacy` answers the modern request
//! with the empty 400 of B1 again.
//!
//! Real-time polling with tuned short intervals; no paused clock.
//! The PKI/server helpers are copied from `server_proxy_would_deny_e2e.rs`
//! (sharing them is tracked in #284). Missing openssl FAILS under `CI`.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lodeline_proxy::bootstrap::Bootstrap;
use lodeline_proxy::ingest_client::IngestParams;
use lodeline_proxy::lifecycle::{run_tuned, RunTuning};
use lodeline_proxy::route::TableHandle;
use lodeline_proxy_api::verifier::verifier_for;
use lodeline_proxy_api::Capability;
use lodeline_server::proxy::identity::proxy_san;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod common;
use common::{client_ext, fingerprint, mgmt_identity, mtls_client, pki, Pki, Server, Tweak};

const T_ID: &str = "tok-identity-md";
const T_CFG: &str = "tok-config-md";
const READ_BEARER: &str = "read-bearer";
const PROXY: &str = "px-md";
const TOKEN: &str = "client-tok-alice";
const WAIT: Duration = Duration::from_secs(30);
const VERSION: &str = "2026-07-28";

/// One request the fake upstream got.
#[derive(Clone)]
struct Seen {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

type Requests = Arc<Mutex<Vec<Seen>>>;

/// A fake upstream that answers every request with a JSON-RPC result and keeps
/// what it was sent, `initialize` aside.
async fn upstream() -> (u16, Requests) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Requests = Arc::default();
    let keep = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let keep = keep.clone();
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
                            break (i, want);
                        }
                    }
                };
                let request = buf[head_end + 4..head_end + 4 + want].to_vec();
                let v: Value = serde_json::from_slice(&request).unwrap_or(Value::Null);
                let result = match v["method"].as_str() {
                    Some("initialize") => json!({"protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"}}),
                    Some("tools/call") => json!({"content": [{"type": "text", "text": "done"}]}),
                    _ => json!({}),
                };
                if v["method"] != "initialize" {
                    let headers = String::from_utf8_lossy(&buf[..head_end])
                        .lines()
                        .skip(1)
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                        .collect();
                    keep.lock().unwrap().push(Seen {
                        headers,
                        body: request,
                    });
                }
                let body =
                    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": v["id"], "result": result}))
                        .unwrap();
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
    (port, seen)
}

/// The config of revision `rev`; `era` is left out for `legacy`.
fn spec(up_port: u16, era: Option<&str>) -> Value {
    let mut route = json!({
        "route_id": "r1",
        "upstream_id": "up1",
        "upstream_url": format!("http://127.0.0.1:{up_port}/mcp"),
        "upstream_protocol": "2025-11-25",
        "credential_ref": "gh",
    });
    if let Some(e) = era {
        route["era"] = json!(e);
    }
    json!({
        "schema_version": 1,
        "proxy_id": PROXY,
        "allowed_origins": ["https://app.example.com"],
        "routes": [route],
        "principals": [{
            "principal_id": "alice",
            "verifiers": [{"key_id": "k1", "verifier": verifier_for(TOKEN)}],
            "routes": ["r1"],
        }],
    })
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

struct Rig {
    pki: Pki,
    srv: Server,
    mgmt: reqwest::Client,
    host: reqwest::Client,
    listen: u16,
    up_port: u16,
    seen: Requests,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn rig() -> Option<Rig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pki = pki("md")?;
    let (up_port, seen) = upstream().await;
    let mgmt_cert = mgmt_identity(&pki, T_ID, T_CFG);
    let proxy_cert = pki.leaf("proxyca", "proxy", PROXY, &client_ext(&proxy_san(PROXY)));
    let host_cert = pki.leaf("hostca", "host", "host-1", &client_ext("host-1"));
    let host = mtls_client(&pki.p("hostca.crt"), &host_cert.0, &host_cert.1);
    let tweak: Tweak = Arc::new(|_| {});
    let srv = Server::start(&pki, 0, true, &tweak).await;
    let mgmt = mtls_client(&pki.p("hostca.crt"), &mgmt_cert.0, &mgmt_cert.1);
    let steps = [
        (
            "POST",
            "/v1/proxies".to_string(),
            T_ID,
            json!({"proxy_id": PROXY, "display_name": "md"}),
            201,
        ),
        (
            "POST",
            format!("/v1/proxies/{PROXY}/fingerprints"),
            T_ID,
            json!({"fingerprint": fingerprint(&proxy_cert.0)}),
            200,
        ),
        (
            "PUT",
            format!("/v1/proxies/{PROXY}/config"),
            T_CFG,
            json!({"expected_revision": 0, "config": spec(up_port, None)}),
            200,
        ),
    ];
    for (method, path, bearer, body, want) in steps {
        let (st, b) = call(&mgmt, srv.port, method, &path, bearer, body).await;
        assert_eq!(st, want, "{method} {path}: {b}");
    }

    let secret = pki.p("upstream-secret");
    std::fs::write(&secret, "UPSTREAM-SECRET-VALUE\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let state_dir: PathBuf = pki.p("proxy-state");
    let yaml = format!(
        "proxy_id: {PROXY}\nlisten: \"127.0.0.1:0\"\n\
         control_plane_url: \"https://127.0.0.1:{}\"\n\
         state_dir: {}\nclient_cert_file: {}\nclient_key_file: {}\nca_file: {}\n\
         credentials:\n  gh:\n    secret_file: {}\n    upstream_origins: [\"http://127.0.0.1:{up_port}\"]\n",
        srv.port,
        state_dir.display(),
        proxy_cert.0.display(),
        proxy_cert.1.display(),
        pki.p("hostca.crt").display(),
        secret.display(),
    );
    let b = Bootstrap::from_yaml(&yaml, pki.dir.path()).expect("bootstrap loads");
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = sock.local_addr().unwrap().port();
    let mut tune = RunTuning {
        listener: Some(sock),
        ..RunTuning::default()
    };
    tune.sync.poll = Duration::from_millis(150);
    tune.sync.retry = Duration::from_millis(150);
    tune.report.heartbeat = Duration::from_millis(200);
    tune.report.retry = Duration::from_millis(150);
    tune.report.max_backoff = Duration::from_millis(500);
    tune.report.min_spacing = Duration::from_millis(50);
    tune.ingest = IngestParams {
        poll: Duration::from_millis(30),
        retry: Duration::from_millis(100),
        max_backoff: Duration::from_millis(400),
        min_spacing: Duration::from_millis(10),
    };
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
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
    Some(Rig {
        pki,
        srv,
        mgmt,
        host,
        listen,
        up_port,
        seen,
        stop,
        task,
    })
}

async fn call(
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

/// Spacing, key order and an escaped character differ from what a JSON library
/// writes, so a proxy that parsed and re-encoded the body would change it.
fn raw_modern_call(id: u32, name: &str) -> String {
    format!(
        "{{ \"params\" : {{\"arguments\": {{\"q\":\"caf\\u00e9  x\"}},  \"name\":\"{name}\", \"_meta\":{{\"io.modelcontextprotocol/protocolVersion\":\"{VERSION}\"}}}},\n \"method\":\"tools/call\" , \"id\": {id}, \"jsonrpc\":\"2.0\" }}"
    )
}

impl Rig {
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp/r1", self.listen)
    }

    /// A modern `tools/call`; `None` while the proxy is not answering at all.
    async fn modern_call(&self, id: u32, name: &str) -> Option<(u16, Vec<u8>)> {
        let r = reqwest::Client::new()
            .post(self.url())
            .bearer_auth(TOKEN)
            .header("content-type", "application/json")
            .header("mcp-protocol-version", VERSION)
            .header("mcp-method", "tools/call")
            .header("mcp-name", name)
            .header("mcp-session-id", "ignored-by-a-modern-route")
            .body(raw_modern_call(id, name))
            .send()
            .await
            .ok()?;
        assert!(
            r.headers().get("mcp-session-id").is_none(),
            "a modern answer never carries a session id"
        );
        let status = r.status().as_u16();
        Some((status, r.bytes().await.ok()?.to_vec()))
    }

    /// The legacy handshake: a session id, or `None`.
    async fn legacy_session(&self) -> (u16, Option<String>) {
        let r = reqwest::Client::new()
            .post(self.url())
            .bearer_auth(TOKEN)
            .header("accept", "application/json, text/event-stream")
            .json(
                &json!({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "fixture", "version": "1"}}}),
            )
            .send()
            .await
            .unwrap();
        let sid = r
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        (r.status().as_u16(), sid)
    }

    /// PUT the config with `era` as revision `rev`, on top of `rev - 1`.
    async fn put_era(&self, rev: i64, era: Option<&str>) -> (u16, String) {
        call(
            &self.mgmt,
            self.srv.port,
            "PUT",
            &format!("/v1/proxies/{PROXY}/config"),
            T_CFG,
            json!({"expected_revision": rev - 1, "config": spec(self.up_port, era)}),
        )
        .await
    }

    async fn calls(&self) -> Vec<Value> {
        let r = self
            .host
            .get(format!(
                "https://127.0.0.1:{}/v1/proxy-invocations?proxy_id={PROXY}&method=tools/call",
                self.srv.port
            ))
            .bearer_auth(READ_BEARER)
            .send()
            .await
            .unwrap();
        let (st, t) = (r.status().as_u16(), r.text().await.unwrap());
        assert_eq!(st, 200, "{t}");
        assert!(
            !t.contains("echo-canary"),
            "a tool name reached the read view"
        );
        serde_json::from_str::<Value>(&t).unwrap()["items"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(20), self.task)
            .await
            .expect("proxy stops within the grace")
            .expect("proxy task joins")
            .expect("proxy run returns Ok");
        drop(self.pki);
    }
}

/// A real proxy reports `era_v1`, a real server accepts a `modern` route for
/// it, a modern request flows to the upstream untouched, and the server ledger
/// shows the revision `2026-07-28`. A rollback to `legacy` answers B1 again; a
/// `dual` route serves both clients.
#[tokio::test]
async fn a_modern_route_goes_from_the_config_put_to_the_server_ledger() {
    let Some(rig) = rig().await else {
        return;
    };

    eventually(
        "the server holds era_v1 from the proxy's own report",
        || async {
            rig.srv
                .ctx
                .store
                .entry(PROXY)
                .is_some_and(|e| e.capabilities.contains(&Capability::EraV1))
        },
    )
    .await;
    assert_eq!(
        rig.srv.ctx.store.entry(PROXY).unwrap().capabilities,
        vec![Capability::PolicyV1, Capability::EraV1]
    );
    eventually("revision 1 (legacy) serves a session", || async {
        rig.legacy_session().await.1.is_some()
    })
    .await;
    // On a legacy route a modern marker is the empty 400 of B1.
    let (st, body) = rig.modern_call(1, "echo-canary").await.unwrap();
    assert_eq!((st, body.len()), (400, 0));

    // Opt in.
    let (st, b) = rig.put_era(2, Some("modern")).await;
    assert_eq!(st, 200, "{b}");
    eventually("the modern route answers a modern call", || async {
        matches!(rig.modern_call(2, "echo-canary").await, Some((200, _)))
    })
    .await;
    let before = rig.seen.lock().unwrap().len();
    let (st, reply) = rig.modern_call(3, "echo-canary").await.unwrap();
    assert_eq!(st, 200);
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["result"]["content"][0]["text"], "done");
    {
        let seen = rig.seen.lock().unwrap();
        assert_eq!(seen.len(), before + 1);
        let last = seen.last().unwrap();
        assert_eq!(
            last.body,
            raw_modern_call(3, "echo-canary").as_bytes(),
            "the upstream got the bytes the client sent"
        );
        let h = |k: &str| {
            last.headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(h("mcp-protocol-version"), Some(VERSION));
        assert_eq!(h("mcp-method"), Some("tools/call"));
        assert_eq!(h("mcp-name"), Some("echo-canary"));
        assert_eq!(
            h("mcp-session-id"),
            None,
            "no session id reaches the upstream"
        );
    }
    // A legacy client is refused by a modern route.
    assert_eq!(rig.legacy_session().await, (400, None));

    eventually("the server ledger shows 2026-07-28", || async {
        rig.calls()
            .await
            .iter()
            .any(|r| r["protocol_version"] == VERSION && r["outcome"] == "success")
    })
    .await;
    let rows = rig.calls().await;
    assert!(
        rows.iter().all(|r| r["protocol_version"] == VERSION),
        "every call of the modern route is stored with the revision: {rows:?}"
    );

    // Roll back: the modern marker is the empty 400 again.
    let (st, b) = rig.put_era(3, None).await;
    assert_eq!(st, 200, "{b}");
    eventually("the rolled back route answers B1", || async {
        matches!(rig.modern_call(4, "echo-canary").await, Some((400, b)) if b.is_empty())
    })
    .await;
    assert!(rig.legacy_session().await.1.is_some());

    // Dual: both clients, side by side.
    let (st, b) = rig.put_era(4, Some("dual")).await;
    assert_eq!(st, 200, "{b}");
    eventually("the dual route serves a modern call", || async {
        matches!(rig.modern_call(5, "echo-canary").await, Some((200, _)))
    })
    .await;
    assert!(rig.legacy_session().await.1.is_some());

    rig.stop().await;
}
