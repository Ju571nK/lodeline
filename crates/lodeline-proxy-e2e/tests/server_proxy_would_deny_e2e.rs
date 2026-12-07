#![cfg(unix)]
//! P2 slice 1 (S6): would-deny rules from the config PUT to the server query,
//! on the production path.
//!
//! The proxy is the real `lifecycle::run_tuned` in front of a fake MCP upstream
//! that records the raw bytes of every `tools/call` it receives. It talks over
//! loopback rustls mTLS to the real `lodeline-server` proxy routes. The route
//! policy goes in through the management API, the events travel through the
//! spool and the real ingest client, and the result is read from the server's
//! read API.
//!
//! Requirements: PX-017, PX-018; acceptance AC-05. A rule only records: every
//! call reaches the upstream with the bytes the client sent.
//! Real-time polling with tuned short intervals; no paused clock.
//! The PKI/server helpers are copied from `inventory_e2e.rs` (sharing them is
//! tracked in #284). Missing openssl FAILS under `CI`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lodeline_proxy::bootstrap::Bootstrap;
use lodeline_proxy::ingest_client::IngestParams;
use lodeline_proxy::lifecycle::{run_tuned, RunTuning};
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

const T_ID: &str = "tok-identity-wd";
const T_CFG: &str = "tok-config-wd";
const READ_BEARER: &str = "read-bearer";
const PROXY: &str = "px-wd";
const WAIT: Duration = Duration::from_secs(30);

/// Tool names are canaries: they must never reach the server's views.
const ALPHA: &str = "alphatoolcanarywd1";
const BETA: &str = "betatoolcanarywd2";
const GAMMA: &str = "gammatoolcanarywd3";
const OTHER: &str = "othertoolcanarywd4";
const CLAUDE: (&str, &str) = ("claude", "client-tok-claude");
const CODEX: (&str, &str) = ("codex", "client-tok-codex");

type Bodies = Arc<Mutex<Vec<Vec<u8>>>>;

/// A fake upstream that answers `initialize` and `tools/call` and keeps the raw
/// body of each `tools/call`.
async fn upstream() -> (u16, Bodies) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Bodies = Arc::default();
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
                let (start, want) = loop {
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
                let request = buf[start..start + want].to_vec();
                let v: Value = serde_json::from_slice(&request).unwrap_or(Value::Null);
                let result = match v["method"].as_str() {
                    Some("initialize") => json!({"protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"}}),
                    Some("tools/call") => json!({"content": [{"type": "text", "text": "done"}]}),
                    _ => json!({}),
                };
                if v["method"] == "tools/call" {
                    keep.lock().unwrap().push(request);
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

fn rule(id: &str, matcher: Value) -> Value {
    json!({"rule_id": id, "effect": "deny", "enforcement": "would_deny", "match": matcher})
}

/// Rules in config order. `first-alpha` and `second-alpha` both match an ALPHA
/// call, so the recorded rule shows which one the proxy picks.
fn policy() -> Value {
    json!({"rules": [
        rule("first-alpha", json!({"tools": [ALPHA]})),
        rule("second-alpha", json!({"tools": [ALPHA]})),
        rule("anything-else", json!({"tools_except": [ALPHA, BETA, GAMMA]})),
        rule("codex-gamma", json!({"tools": [GAMMA], "principals": ["codex"]})),
    ]})
}

fn spec(up_port: u16) -> Value {
    let principal = |(id, token): (&str, &str)| {
        json!({
            "principal_id": id,
            "verifiers": [{"key_id": "k1", "verifier": verifier_for(token)}],
            "routes": ["r1"],
        })
    };
    json!({
        "schema_version": 1,
        "proxy_id": PROXY,
        "allowed_origins": ["https://app.example.com"],
        "routes": [{
            "route_id": "r1",
            "upstream_id": "up1",
            "upstream_url": format!("http://127.0.0.1:{up_port}/mcp"),
            "upstream_protocol": "2025-11-25",
            "credential_ref": "gh",
            "policy": policy(),
        }],
        "principals": [principal(CLAUDE), principal(CODEX)],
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

struct Rig {
    pki: Pki,
    srv: Server,
    host: reqwest::Client,
    listen: u16,
    seen: Bodies,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn rig() -> Option<Rig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pki = pki("wd")?;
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
            json!({"proxy_id": PROXY, "display_name": "wd"}),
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
            json!({"expected_revision": 0, "config": spec(up_port)}),
            200,
        ),
    ];
    for (method, path, bearer, body, want) in steps {
        if method == "PUT" {
            report_policy_v1(&pki, &proxy_cert, srv.port, PROXY).await;
        }
        let (st, b) = mgmt_call(&mgmt, srv.port, method, &path, bearer, body).await;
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
        host,
        listen,
        seen,
        stop,
        task,
    })
}

impl Rig {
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
        for name in [ALPHA, BETA, GAMMA, OTHER] {
            assert!(!t.contains(name), "a tool name reached the read view");
        }
        serde_json::from_str::<Value>(&t).unwrap()["items"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn calls(&self, filter: &str) -> Vec<Value> {
        self.items(&format!(
            "/v1/proxy-invocations?proxy_id={PROXY}&method=tools/call{filter}"
        ))
        .await
    }

    async fn by_rule(&self, rule: &str) -> BTreeMap<(String, String), usize> {
        tally(&self.calls(&format!("&decision_rule={rule}")).await)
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

/// One principal's session through the relay.
struct Client {
    token: &'static str,
    listen: u16,
    session: Option<String>,
}

impl Client {
    async fn connect(listen: u16, token: &'static str) -> Client {
        let http = reqwest::Client::new();
        let url = format!("http://127.0.0.1:{listen}/mcp/r1");
        let start = Instant::now();
        loop {
            let r = http
                .post(&url)
                .bearer_auth(token)
                .header("accept", "application/json, text/event-stream")
                .json(
                    &json!({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {
                    "protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "fixture", "version": "1"}}}),
                )
                .send()
                .await;
            if let Ok(r) = r {
                let sid = r
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                if sid.is_some() {
                    return Client {
                        token,
                        listen,
                        session: sid,
                    };
                }
            }
            assert!(
                start.elapsed() < WAIT,
                "the proxy never opened a session for {token}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Sends `body` as given and returns `(status, reply)`.
    async fn send(&self, body: String) -> (u16, Value) {
        let r = reqwest::Client::new()
            .post(format!("http://127.0.0.1:{}/mcp/r1", self.listen))
            .header("mcp-session-id", self.session.clone().unwrap())
            .header("mcp-protocol-version", "2025-11-25")
            .bearer_auth(self.token)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }
}

/// Spacing, key order and an escaped character differ from what a JSON library
/// writes, so a proxy that parsed and re-encoded the body would change it.
fn raw_call(id: u32, name: &str) -> String {
    format!(
        "{{ \"params\" : {{\"arguments\": {{\"q\":\"caf\\u00e9  x\"}},  \"name\":\"{name}\"}},\n \"method\":\"tools/call\" , \"id\": {id}, \"jsonrpc\":\"2.0\" }}"
    )
}

fn decision_of(row: &Value) -> Option<(String, String)> {
    let d = &row["decision"];
    if d.is_null() {
        return None;
    }
    Some((
        d["kind"].as_str().unwrap().to_string(),
        d["rule_id"].as_str().unwrap().to_string(),
    ))
}

/// Counts of `(actor, rule_id or "none")` over `rows`.
fn tally(rows: &[Value]) -> BTreeMap<(String, String), usize> {
    let mut m = BTreeMap::new();
    for r in rows {
        let actor = r["actor"]["actor_id"].as_str().unwrap().to_string();
        let rule = decision_of(r).map_or("none".to_string(), |(kind, rule)| {
            assert_eq!(kind, "would_deny");
            rule
        });
        *m.entry((actor, rule)).or_default() += 1;
    }
    m
}

fn expect(pairs: &[(&str, &str, usize)]) -> BTreeMap<(String, String), usize> {
    pairs
        .iter()
        .map(|(a, r, n)| ((a.to_string(), r.to_string()), *n))
        .collect()
}

/// A rule on a tool name, a rule on `tools_except` and a rule with principals.
/// The matching calls and the other calls are all forwarded with the bytes the
/// client sent. The server shows the first matching rule on each matching start
/// and `null` on the others, and the two filters pick the right records.
#[tokio::test]
async fn would_deny_rules_reach_the_server_query_and_change_nothing() {
    let Some(rig) = rig().await else {
        return;
    };
    let claude = Client::connect(rig.listen, CLAUDE.1).await;
    let codex = Client::connect(rig.listen, CODEX.1).await;

    let sent = [
        (&claude, 1, ALPHA),
        (&claude, 2, BETA),
        (&claude, 3, OTHER),
        (&claude, 4, GAMMA),
        (&codex, 5, GAMMA),
    ];
    let mut bodies = Vec::new();
    for (client, id, name) in sent {
        let body = raw_call(id, name);
        let (st, reply) = client.send(body.clone()).await;
        assert_eq!(st, 200, "{name}: {reply}");
        assert_eq!(reply["result"]["content"][0]["text"], "done", "{name}");
        bodies.push(body.into_bytes());
    }
    assert_eq!(
        *rig.seen.lock().unwrap(),
        bodies,
        "the upstream received every call with the bytes the client sent"
    );

    eventually("five completed calls on the server", || async {
        rig.calls("&lifecycle=completed").await.len() == 5
    })
    .await;
    let all = rig.calls("").await;
    for row in &all {
        assert_eq!(
            row["outcome"], "success",
            "a rule never changes the outcome"
        );
        assert_eq!(row["delivery_state"], "sent");
        assert!(row["reason"].is_null());
    }
    assert_eq!(
        tally(&all),
        expect(&[
            ("claude", "first-alpha", 1),
            ("claude", "none", 2),
            ("claude", "anything-else", 1),
            ("codex", "codex-gamma", 1),
        ]),
        "alpha takes the first of two matching rules, beta and the gamma call of the \
         other principal match nothing, an unlisted tool matches tools_except, and the \
         principal rule matches only its principal"
    );

    let by_rule = |rule: &'static str| rig.by_rule(rule);
    assert_eq!(
        by_rule("first-alpha").await,
        expect(&[("claude", "first-alpha", 1)])
    );
    assert_eq!(
        by_rule("anything-else").await,
        expect(&[("claude", "anything-else", 1)])
    );
    assert_eq!(
        by_rule("codex-gamma").await,
        expect(&[("codex", "codex-gamma", 1)])
    );
    assert!(
        by_rule("second-alpha").await.is_empty(),
        "a later rule that also matches is never the recorded one"
    );

    let with = rig.calls("&has_decision=true").await;
    assert_eq!(with.len(), 3);
    assert!(with.iter().all(|r| decision_of(r).is_some()));
    let without = rig.calls("&has_decision=false").await;
    assert_eq!(
        tally(&without),
        expect(&[("claude", "none", 2)]),
        "the calls no rule matched have no decision"
    );

    rig.stop().await;
}
