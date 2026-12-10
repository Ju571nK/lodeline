#![cfg(unix)]
//! #267: the real `lodeline-server` proxy control plane and the real `lodeline-proxy`
//! running together on loopback, over real rustls mTLS (openssl-minted PKI).
//!
//! Both sides run in-process through their library APIs: the server through
//! `build_router_with_proxy` behind `axum_server` + `PeerCertAcceptor`, the
//! proxy through `lifecycle::run_tuned` (test-only pacing knob). The stub
//! upstream is a tiny plain-HTTP loopback listener. Real-time polling with
//! generous timeouts. Only the TTL tests move the clock, with `skip_clock`.
//!
//! Flow (issue #267): register + config + fingerprint -> proxy starts and
//! applies -> 200 / 401 -> status report visible on the server -> new revision
//! picked up -> disable (401, report refused) -> enable (forwarding resumes).

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lodeline_proxy::bootstrap::Bootstrap;
use lodeline_proxy::lifecycle::{read_status, run_tuned, RunTuning};
use lodeline_proxy::route::TableHandle;
use lodeline_proxy_api::status::ConfigState;
use lodeline_proxy_api::status::LastUpdateError;
use lodeline_proxy_api::verifier::verifier_for;
use lodeline_server::proxy::identity::proxy_san;
use lodeline_server::proxy::ProxyContext;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod common;
use common::{client_ext, fingerprint, mgmt_identity, mtls_client_pooled, pki, Pki, Tweak};

const T_ID: &str = "tok-identity-e2e";
const T_CFG: &str = "tok-config-e2e";
const PROXY_ID: &str = "px-e2e";
const TOK_A: &str = "client-token-a";
const TOK_B: &str = "client-token-b";
const WAIT: Duration = Duration::from_secs(40);

// ----------------------------------------------------------------- server

/// Makes the server accept a proxy's config fetch and never answer it. A held
/// request is counted in `inflight` until its connection is dropped; `entered`
/// counts every request held so far.
#[derive(Default)]
struct ConfigHold {
    on: AtomicBool,
    inflight: AtomicUsize,
    entered: AtomicUsize,
}

struct HeldRequest<'a>(&'a ConfigHold);

impl Drop for HeldRequest<'_> {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn hold_config_fetch(
    axum::extract::State(hold): axum::extract::State<Arc<ConfigHold>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if hold.on.load(Ordering::SeqCst)
        && req.method() == axum::http::Method::GET
        && req.uri().path() == "/v1/proxy-config"
    {
        hold.entered.fetch_add(1, Ordering::SeqCst);
        hold.inflight.fetch_add(1, Ordering::SeqCst);
        let _held = HeldRequest(&hold);
        std::future::pending::<()>().await;
    }
    next.run(req).await
}

struct Server {
    port: u16,
    inner: Option<common::Server>,
    pki_tweak: Tweak,
    mgmt: reqwest::Client,
    hold: Arc<ConfigHold>,
}

impl Server {
    async fn start(pki: &Pki) -> Server {
        Self::start_with(pki, Arc::new(|_| {})).await
    }

    async fn start_with(pki: &Pki, tweak: Tweak) -> Server {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mgmt_cert = mgmt_identity(pki, T_ID, T_CFG);
        let hold = Arc::new(ConfigHold::default());
        let srv = Self::try_start(pki, 0, true, &tweak, &hold)
            .await
            .expect("server must bind");
        let mgmt = mtls_client_pooled(&pki.p("hostca.crt"), &mgmt_cert.0, &mgmt_cert.1);
        Server {
            port: srv.port,
            inner: Some(srv),
            pki_tweak: tweak,
            mgmt,
            hold,
        }
    }

    async fn try_start(
        pki: &Pki,
        port: u16,
        first: bool,
        tweak: &Tweak,
        hold: &Arc<ConfigHold>,
    ) -> Option<common::Server> {
        let hold = hold.clone();
        common::Server::try_start_with(pki, port, first, tweak, |app| {
            app.layer(axum::middleware::from_fn_with_state(
                hold,
                hold_config_fetch,
            ))
        })
        .await
    }

    fn ctx(&self) -> Arc<ProxyContext> {
        self.inner.as_ref().expect("server is up").ctx.clone()
    }

    /// Stop the server and wait until its port refuses connections and the
    /// state it held is released.
    async fn down(&mut self) {
        let port = self.inner.take().expect("server is up").stop().await;
        eventually("the stopped server refuses connections", || async move {
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
        })
        .await;
    }

    /// Start the server again on the same port and the same state files.
    async fn up(&mut self, pki: &Pki) {
        for _ in 0..20 {
            if let Some(s) =
                Self::try_start(pki, self.port, false, &self.pki_tweak, &self.hold).await
            {
                self.inner = Some(s);
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("server could not rebind port {}", self.port);
    }

    fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.port)
    }

    /// Management call: returns (status, parsed JSON body or null).
    async fn mgmt(
        &self,
        method: &str,
        path: &str,
        bearer: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let mut rb = self.mgmt.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            self.url(path),
        );
        rb = rb.bearer_auth(bearer);
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let r = rb.send().await.unwrap();
        let status = r.status().as_u16();
        let bytes = r.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }
}

// --------------------------------------------------------------- upstream

/// Plain-HTTP loopback upstream: answers every request with 200 and counts them.
struct Upstream {
    port: u16,
    hits: Arc<AtomicUsize>,
}

async fn upstream() -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let h3 = h2.clone();
            tokio::spawn(async move {
                // Read one request (head + Content-Length body), answer, close.
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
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
                            break;
                        }
                    }
                }
                h3.fetch_add(1, Ordering::SeqCst);
                let start = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let v: serde_json::Value = serde_json::from_slice(&buf[start..]).unwrap();
                let result = if v["method"] == "initialize" {
                    serde_json::json!({"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}})
                } else {
                    serde_json::json!({})
                };
                let body = serde_json::to_vec(
                    &serde_json::json!({"jsonrpc":"2.0","id":v["id"],"result":result}),
                )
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
    Upstream { port, hits }
}

// ------------------------------------------------------------------ proxy

fn spec(up_port: u16, tokens: &[(&str, &str)], limit_bytes: i64) -> serde_json::Value {
    let principals: Vec<_> = tokens
        .iter()
        .map(|(pid, tok)| {
            serde_json::json!({
                "principal_id": pid,
                "verifiers": [{"key_id": format!("k-{pid}"), "verifier": verifier_for(tok)}],
                "routes": ["r1"],
            })
        })
        .collect();
    serde_json::json!({
        "schema_version": 1,
        "proxy_id": PROXY_ID,
        "allowed_origins": ["https://app.example.com"],
        "routes": [{
            "route_id": "r1",
            "upstream_id": "up1",
            "upstream_url": format!("http://127.0.0.1:{up_port}/mcp"),
            "upstream_protocol": "2025-11-25",
            "credential_ref": "gh",
            "limits": {"max_request_bytes": limit_bytes},
        }],
        "principals": principals,
    })
}

struct RunningProxy {
    table: TableHandle,
    listen: u16,
    state_dir: PathBuf,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    client: reqwest::Client,
}

impl RunningProxy {
    /// POST /mcp/r1 with a bearer; returns the status.
    async fn call(&self, bearer: &str) -> u16 {
        let url = format!("http://127.0.0.1:{}/mcp/r1", self.listen);
        let init = self.client.post(&url).bearer_auth(bearer)
            .json(&serde_json::json!({"jsonrpc":"2.0","id":"initialize","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}))
            .send().await;
        let Ok(init) = init else { return 0 };
        let Some(sid) = init.headers().get("mcp-session-id").cloned() else {
            return init.status().as_u16();
        };
        self.client
            .post(&url)
            .header("mcp-session-id", sid)
            .header("mcp-protocol-version", "2025-11-25")
            .bearer_auth(bearer)
            .header("content-type", "application/json")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .send()
            .await
            .map(|r| r.status().as_u16())
            .unwrap_or(0)
    }

    async fn shutdown(self) {
        let _ = self.stop.send(());
        let r = tokio::time::timeout(Duration::from_secs(20), self.task)
            .await
            .expect("proxy stops within the grace")
            .expect("proxy task joins");
        r.expect("proxy run returns Ok");
    }
}

/// Fast pacing so the whole flow takes seconds (test-only knob).
fn tuning(listener: std::net::TcpListener) -> RunTuning {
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
    t
}

fn start_proxy(
    pki: &Pki,
    server_port: u16,
    up_port: u16,
    proxy_cert: &(PathBuf, PathBuf),
) -> RunningProxy {
    let d = pki.dir.path();
    let state_dir = d.join("proxy-state");
    let secret = d.join("upstream-secret");
    std::fs::write(&secret, "UPSTREAM-SECRET-VALUE\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Bound here and handed to the proxy (test-util `RunTuning::listener`), so
    // there is no bind-then-release port race. The bootstrap `listen` is unused.
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = sock.local_addr().unwrap().port();
    let yaml = format!(
        "proxy_id: {PROXY_ID}\nlisten: \"127.0.0.1:0\"\n\
         control_plane_url: \"https://127.0.0.1:{server_port}\"\n\
         state_dir: {}\nclient_cert_file: {}\nclient_key_file: {}\nca_file: {}\n\
         credentials:\n  gh:\n    secret_file: {}\n    upstream_origins: [\"http://127.0.0.1:{up_port}\"]\n",
        state_dir.display(),
        proxy_cert.0.display(),
        proxy_cert.1.display(),
        pki.p("hostca.crt").display(),
        secret.display(),
    );
    let b = Bootstrap::from_yaml(&yaml, d).expect("bootstrap loads");
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    let table = TableHandle::new();
    let run_table = table.clone();
    let task = tokio::spawn(async move {
        run_tuned(
            &b,
            run_table,
            async move {
                let _ = rx.await;
            },
            tuning(sock),
        )
        .await
    });
    RunningProxy {
        table,
        listen,
        state_dir,
        stop,
        task,
        client: reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap(),
    }
}

async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while start.elapsed() < WAIT {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

// ------------------------------------------------------------------- test

#[tokio::test]
async fn server_and_proxy_walk_the_whole_lifecycle() {
    let Some(pki) = pki("e2e") else { return };
    let mut srv = Server::start(&pki).await;
    let up = upstream().await;

    // 1. Register, fingerprint, config.
    let proxy_cert = pki.leaf(
        "proxyca",
        "proxy",
        PROXY_ID,
        &client_ext(&proxy_san(PROXY_ID)),
    );
    let (st, _) = srv
        .mgmt(
            "POST",
            "/v1/proxies",
            T_ID,
            Some(serde_json::json!({"proxy_id": PROXY_ID, "display_name": "e2e"})),
        )
        .await;
    assert_eq!(st, 201, "register");
    let (st, _) = srv
        .mgmt(
            "POST",
            &format!("/v1/proxies/{PROXY_ID}/fingerprints"),
            T_ID,
            Some(serde_json::json!({"fingerprint": fingerprint(&proxy_cert.0)})),
        )
        .await;
    assert_eq!(st, 200, "fingerprint");
    let cfg_path = format!("/v1/proxies/{PROXY_ID}/config");
    let put = |expected: u64, s: serde_json::Value| serde_json::json!({"expected_revision": expected, "config": s});
    let (st, body) = srv
        .mgmt(
            "PUT",
            &cfg_path,
            T_CFG,
            Some(put(0, spec(up.port, &[("alice", TOK_A)], 65536))),
        )
        .await;
    assert_eq!(st, 200, "config put: {body}");
    assert_eq!(body["revision"], 1);
    let hash1 = body["config_hash"].as_str().unwrap().to_string();

    // 2. Proxy starts from a bootstrap that points at the server.
    let px = start_proxy(&pki, srv.port, up.port, &proxy_cert);

    // 3. Right bearer reaches the upstream (200); wrong bearer is 401.
    eventually("first config applied and forwarding", || async {
        px.call(TOK_A).await == 200
    })
    .await;
    assert!(up.hits.load(Ordering::SeqCst) >= 1);
    let before = up.hits.load(Ordering::SeqCst);
    assert_eq!(px.call("wrong-token").await, 401);
    assert_eq!(
        up.hits.load(Ordering::SeqCst),
        before,
        "a 401 never reaches the upstream"
    );
    assert_eq!(px.call(TOK_B).await, 401, "token B is not configured yet");
    // The per-route limit from the server config is enforced (65536 bytes).
    let big = px
        .client
        .post(format!("http://127.0.0.1:{}/mcp/r1", px.listen))
        .bearer_auth(TOK_A)
        .header("content-type", "application/json")
        .body(vec![b' '; 70_000])
        .send()
        .await
        .unwrap();
    assert_eq!(big.status().as_u16(), 413, "request over the route limit");

    // 4. The status report reaches the server: applied revision + config hash.
    let ctx = srv.ctx();
    let h1 = hash1.clone();
    eventually("server sees applied revision 1 and its hash", || async {
        ctx.store
            .entry(PROXY_ID)
            .and_then(|e| e.status)
            .is_some_and(|s| {
                s.config.state == ConfigState::Valid
                    && s.config.applied_revision.map(|r| r.get()) == Some(1)
                    && s.config
                        .config_hash
                        .as_ref()
                        .map(|h| h.as_str().to_string())
                        == Some(h1.clone())
            })
    })
    .await;
    assert!(ctx.store.last_seen(PROXY_ID).is_some());

    // 5. A new revision (adds token B) is picked up.
    let (st, body) = srv
        .mgmt(
            "PUT",
            &cfg_path,
            T_CFG,
            Some(put(
                1,
                spec(up.port, &[("alice", TOK_A), ("bob", TOK_B)], 65536),
            )),
        )
        .await;
    assert_eq!(st, 200, "second config put: {body}");
    assert_eq!(body["revision"], 2);
    let hash2 = body["config_hash"].as_str().unwrap().to_string();
    assert_ne!(hash1, hash2);
    eventually("token B accepted after revision 2", || async {
        px.call(TOK_B).await == 200
    })
    .await;
    let (ctx, h2) = (srv.ctx(), hash2.clone());
    eventually("server sees applied revision 2 and its hash", || async {
        ctx.store
            .entry(PROXY_ID)
            .and_then(|e| e.status)
            .is_some_and(|s| {
                s.config.applied_revision.map(|r| r.get()) == Some(2)
                    && s.config
                        .config_hash
                        .as_ref()
                        .map(|h| h.as_str().to_string())
                        == Some(h2.clone())
            })
    })
    .await;

    // Scope rule (control-plane.md section 1.3 / H3): disable is safe-direction and
    // needs the `config` scope; enable restores trust and needs `identity`.
    // 6. Disable: forwarding stops on the next fetch; the report is refused.
    let (st, _) = srv
        .mgmt(
            "POST",
            &format!("/v1/proxies/{PROXY_ID}/disable"),
            T_CFG,
            None,
        )
        .await;
    assert_eq!(st, 200, "disable");
    eventually("401 after disable", || async {
        px.call(TOK_A).await == 401
    })
    .await;
    assert_eq!(px.call(TOK_B).await, 401);
    let sd = px.state_dir.clone();
    eventually("proxy publishes config_state disabled", || async {
        read_status(&sd).is_some_and(|s| s.config_state == ConfigState::Disabled && !s.forwarding)
    })
    .await;
    // What this proves: (a) once its view is `disabled` the proxy sends no report
    // by design, so `last_seen` stays frozen across several heartbeats (the proxy
    // goes silent); (b) the server refuses a status POST that carries the proxy
    // certificate (403 `disabled`). It does NOT exercise the proxy's own Rejected
    // path: a proxy-sent report can only be refused in the race window between the
    // server-side disable and the proxy's next fetch, which cannot be made
    // deterministic here. The status_report unit test covers Rejected.
    let local = read_status(&px.state_dir).expect("local status file");
    assert_eq!(local.config_state, ConfigState::Disabled);
    assert!(!local.forwarding);
    assert_eq!(
        local.last_update_error, None,
        "a disabled answer is not an update error"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    let frozen = srv.ctx().store.last_seen(PROXY_ID);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(
        srv.ctx().store.last_seen(PROXY_ID),
        frozen,
        "the proxy sends no report while disabled"
    );
    let direct = mtls_client_pooled(&pki.p("hostca.crt"), &proxy_cert.0, &proxy_cert.1)
        .post(srv.url("/v1/proxy-status"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(direct.status().as_u16(), 403);
    let eb: serde_json::Value = direct.json().await.unwrap();
    assert_eq!(eb["error"]["code"], "disabled");
    let hits_disabled = up.hits.load(Ordering::SeqCst);

    // 7. Re-enable: forwarding resumes and reports flow again.
    let (st, _) = srv
        .mgmt(
            "POST",
            &format!("/v1/proxies/{PROXY_ID}/enable"),
            T_ID,
            None,
        )
        .await;
    assert_eq!(st, 200, "enable");
    eventually("200 again after enable", || async {
        px.call(TOK_A).await == 200
    })
    .await;
    assert!(up.hits.load(Ordering::SeqCst) > hits_disabled);
    let (ctx, before_seen) = (srv.ctx(), frozen.clone());
    eventually("reports accepted again", || async {
        ctx.store.last_seen(PROXY_ID) != before_seen
    })
    .await;

    // The server exposes no per-proxy read DTO (no GET /v1/proxies/{id}); its only
    // read route for this plane is the management audit stream. Check it records
    // the lifecycle the test drove, through the HTTP route a manager would use.
    let r = srv
        .mgmt
        .get(srv.url("/v1/proxy-management-audit"))
        .bearer_auth("read-bearer")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let audit: serde_json::Value = r.json().await.unwrap();
    let actions: Vec<&str> = audit["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["action"].as_str())
        .collect();
    for want in [
        "proxy.register",
        "proxy.config_put",
        "proxy.disable",
        "proxy.enable",
    ] {
        assert!(actions.contains(&want), "audit lacks {want}: {actions:?}");
    }

    px.shutdown().await;
    srv.down().await;
}

// ------------------------------------------------- restart and rollback

fn cfg_path() -> String {
    format!("/v1/proxies/{PROXY_ID}/config")
}

/// Registers the proxy, pins its certificate and puts revision 1 (`TOK_A`).
/// Returns the proxy's client certificate and key.
async fn enroll(srv: &Server, pki: &Pki, up_port: u16) -> (PathBuf, PathBuf) {
    let cert = pki.leaf(
        "proxyca",
        "proxy",
        PROXY_ID,
        &client_ext(&proxy_san(PROXY_ID)),
    );
    let (st, _) = srv
        .mgmt(
            "POST",
            "/v1/proxies",
            T_ID,
            Some(serde_json::json!({"proxy_id": PROXY_ID, "display_name": "e2e"})),
        )
        .await;
    assert_eq!(st, 201, "register");
    let (st, _) = srv
        .mgmt(
            "POST",
            &format!("/v1/proxies/{PROXY_ID}/fingerprints"),
            T_ID,
            Some(serde_json::json!({"fingerprint": fingerprint(&cert.0)})),
        )
        .await;
    assert_eq!(st, 200, "fingerprint");
    put_config(srv, 0, up_port, &[("alice", TOK_A)]).await;
    cert
}

/// PUTs a config at `expected` and returns its `config_hash`.
async fn put_config(srv: &Server, expected: u64, up_port: u16, tokens: &[(&str, &str)]) -> String {
    let (st, body) = srv
        .mgmt(
            "PUT",
            &cfg_path(),
            T_CFG,
            Some(serde_json::json!({
                "expected_revision": expected,
                "config": spec(up_port, tokens, 65536),
            })),
        )
        .await;
    assert_eq!(st, 200, "config put: {body}");
    assert_eq!(body["revision"], expected + 1);
    body["config_hash"].as_str().unwrap().to_string()
}

/// The proxy's persisted `applied.json` as (revision, config_hash).
fn applied_file(state_dir: &std::path::Path) -> Option<(i64, String)> {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state_dir.join("applied.json")).ok()?).ok()?;
    Some((
        v["revision"].as_i64()?,
        v["config_hash"].as_str()?.to_string(),
    ))
}

/// The proxy's persisted status-sequence bound.
fn sequence_bound(state_dir: &std::path::Path) -> Option<i64> {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state_dir.join("sequence.json")).ok()?).ok()?;
    v["bound"].as_i64()
}

/// The regular files directly in `dir` (the server's state files and the PKI),
/// copied to `backup`.
fn snapshot(dir: &std::path::Path, backup: &std::path::Path) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), backup.join(e.file_name())).unwrap();
        }
    }
}

/// Puts the files of `snapshot` back and removes the files created since, so
/// the server boots as it was when the backup was taken.
fn restore(dir: &std::path::Path, backup: &std::path::Path) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() && !backup.join(e.file_name()).exists() {
            std::fs::remove_file(e.path()).unwrap();
        }
    }
    for e in std::fs::read_dir(backup).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), dir.join(e.file_name())).unwrap();
    }
}

/// While the server is down the proxy keeps forwarding on its last good config.
/// When the server is back the proxy fetches again: a revision put after the
/// restart is applied. The config TTL is at least 60 s, so the expiry itself
/// is not waited for here.
#[tokio::test]
async fn proxy_serves_the_last_config_while_the_server_is_down_and_recovers() {
    let Some(pki) = pki("e2e") else { return };
    let mut srv = Server::start(&pki).await;
    let up = upstream().await;
    let proxy_cert = enroll(&srv, &pki, up.port).await;
    let px = start_proxy(&pki, srv.port, up.port, &proxy_cert);
    eventually("revision 1 applied and forwarding", || async {
        px.call(TOK_A).await == 200
    })
    .await;
    assert_eq!(px.call(TOK_B).await, 401, "token B is not configured yet");

    srv.down().await;
    let sd = px.state_dir.clone();
    eventually("the proxy sees the failed fetches", || async {
        read_status(&sd).is_some_and(|s| s.last_update_error == Some(LastUpdateError::FetchFailed))
    })
    .await;
    let local = read_status(&px.state_dir).unwrap();
    assert_eq!(local.config_state, ConfigState::Valid);
    assert!(local.forwarding, "the last good config is still served");
    let before = up.hits.load(Ordering::SeqCst);
    assert_eq!(px.call(TOK_A).await, 200, "served while the server is down");
    assert!(up.hits.load(Ordering::SeqCst) > before);
    assert_eq!(px.call(TOK_B).await, 401, "no new config while it is down");

    srv.up(&pki).await;
    let hash2 = put_config(&srv, 1, up.port, &[("alice", TOK_A), ("bob", TOK_B)]).await;
    eventually("token B accepted after the server is back", || async {
        px.call(TOK_B).await == 200
    })
    .await;
    assert_eq!(px.call(TOK_A).await, 200);
    let sd = px.state_dir.clone();
    eventually("the fetch error clears", || async {
        read_status(&sd).is_some_and(|s| {
            s.config_state == ConfigState::Valid && s.forwarding && s.last_update_error.is_none()
        })
    })
    .await;
    assert_eq!(applied_file(&px.state_dir), Some((2, hash2)));

    px.shutdown().await;
    srv.down().await;
}

/// A proxy of this build reports `era_v1`, so the server accepts a config with a
/// `modern` or `dual` route for it and stores it. A server that has not seen the
/// capability refuses the same PUT (`proxy_config_e2e.rs`).
#[tokio::test]
async fn the_server_accepts_a_modern_route_for_a_proxy_that_reports_era_v1() {
    let Some(pki) = pki("e2e") else { return };
    let srv = Server::start(&pki).await;
    let up = upstream().await;
    let proxy_cert = enroll(&srv, &pki, up.port).await;
    let px = start_proxy(&pki, srv.port, up.port, &proxy_cert);
    let ctx = srv.ctx();
    eventually("the server holds the proxy's capabilities", || async {
        ctx.store
            .entry(PROXY_ID)
            .is_some_and(|e| !e.capabilities.is_empty())
    })
    .await;
    let caps = ctx.store.entry(PROXY_ID).unwrap().capabilities;
    assert_eq!(
        caps,
        vec![
            lodeline_proxy_api::Capability::PolicyV1,
            lodeline_proxy_api::Capability::EraV1
        ]
    );

    for (era, revision) in [("modern", 1), ("dual", 2)] {
        let mut s = spec(up.port, &[("alice", TOK_A)], 65536);
        s["routes"][0]["era"] = era.into();
        let (st, body) = srv
            .mgmt(
                "PUT",
                &cfg_path(),
                T_CFG,
                Some(serde_json::json!({"expected_revision": revision, "config": s})),
            )
            .await;
        assert_eq!(st, 200, "{era}: {body}");
        let stored = ctx.store.config(PROXY_ID).unwrap();
        assert_eq!(stored.config.revision.get(), revision + 1, "{era}");
        assert_eq!(
            serde_json::to_value(&stored.config).unwrap()["routes"][0]["era"],
            era
        );
    }

    px.shutdown().await;
}

/// The server comes back from a backup that holds revision 1 while the proxy
/// applied revision 2 and restarts. The proxy reads revision 2 from its
/// persisted applied state, refuses the older one with `stale_revision`, serves
/// nothing, and keeps the persisted state it had.
#[tokio::test]
async fn a_rolled_back_revision_is_refused_after_a_proxy_restart() {
    let Some(pki) = pki("e2e") else { return };
    let mut srv = Server::start(&pki).await;
    let up = upstream().await;
    let proxy_cert = enroll(&srv, &pki, up.port).await;

    srv.down().await;
    let backup = tempfile::tempdir().unwrap();
    snapshot(pki.dir.path(), backup.path());
    srv.up(&pki).await;

    let px = start_proxy(&pki, srv.port, up.port, &proxy_cert);
    eventually("revision 1 applied", || async {
        px.call(TOK_A).await == 200
    })
    .await;
    let hash2 = put_config(&srv, 1, up.port, &[("alice", TOK_A), ("bob", TOK_B)]).await;
    eventually("revision 2 applied", || async {
        px.call(TOK_B).await == 200
    })
    .await;
    let sd = px.state_dir.clone();
    assert_eq!(applied_file(&sd), Some((2, hash2.clone())));
    eventually("a status sequence is persisted", || async {
        sequence_bound(&sd).is_some()
    })
    .await;
    px.shutdown().await;
    let bound = sequence_bound(&sd).unwrap();

    srv.down().await;
    restore(pki.dir.path(), backup.path());
    srv.up(&pki).await;

    let hits = up.hits.load(Ordering::SeqCst);
    let px = start_proxy(&pki, srv.port, up.port, &proxy_cert);
    let sd = px.state_dir.clone();
    eventually("the older revision is refused", || async {
        read_status(&sd)
            .is_some_and(|s| s.last_update_error == Some(LastUpdateError::StaleRevision))
    })
    .await;
    let local = read_status(&px.state_dir).unwrap();
    assert_ne!(local.config_state, ConfigState::Valid);
    assert!(!local.forwarding);
    assert_eq!(
        px.call(TOK_A).await,
        401,
        "nothing is served from revision 1"
    );
    assert_eq!(px.call(TOK_B).await, 401);
    assert_eq!(up.hits.load(Ordering::SeqCst), hits);

    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        read_status(&px.state_dir).unwrap().last_update_error,
        Some(LastUpdateError::StaleRevision),
        "the refusal holds across later fetches"
    );
    assert_eq!(applied_file(&px.state_dir), Some((2, hash2)));
    assert!(sequence_bound(&px.state_dir).unwrap() >= bound);

    px.shutdown().await;
    srv.down().await;
}

const TTL_SECONDS: u32 = 60;

fn short_ttl() -> Tweak {
    Arc::new(|p| p.config_ttl_seconds = Some(TTL_SECONDS))
}

/// Moves tokio's clock forward by `by` without waiting. The clock runs in real
/// time again when this returns, so the real sockets between the two sides keep
/// their timers.
async fn skip_clock(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

/// The server goes away after the proxy applied a config. The proxy serves that
/// config until its TTL deadline and answers 401 after it, without reaching the
/// upstream. The clock is moved forward because the TTL is at least 60 s.
#[tokio::test]
async fn proxy_fails_closed_at_the_config_ttl_when_the_server_stays_down() {
    let Some(pki) = pki("e2e") else { return };
    let mut srv = Server::start_with(&pki, short_ttl()).await;
    let up = upstream().await;
    let proxy_cert = enroll(&srv, &pki, up.port).await;
    let px = start_proxy(&pki, srv.port, up.port, &proxy_cert);
    eventually("revision 1 applied and forwarding", || async {
        px.call(TOK_A).await == 200
    })
    .await;

    srv.down().await;
    let sd = px.state_dir.clone();
    eventually("the proxy sees the failed fetches", || async {
        read_status(&sd).is_some_and(|s| s.last_update_error == Some(LastUpdateError::FetchFailed))
    })
    .await;

    skip_clock(Duration::from_secs(u64::from(TTL_SECONDS) - 15)).await;
    assert!(px.table.current().is_some(), "before the deadline");
    assert_eq!(read_status(&sd).unwrap().config_state, ConfigState::Valid);
    assert_eq!(px.call(TOK_A).await, 200, "served before the deadline");

    skip_clock(Duration::from_secs(20)).await;
    let sd = px.state_dir.clone();
    eventually("the proxy publishes the expiry", || async {
        read_status(&sd).is_some_and(|s| s.config_state == ConfigState::Expired)
    })
    .await;
    let local = read_status(&px.state_dir).unwrap();
    assert!(!local.forwarding);
    assert!(px.table.current().is_none());
    let hits = up.hits.load(Ordering::SeqCst);
    assert_eq!(px.call(TOK_A).await, 401, "refused after the deadline");
    assert_eq!(up.hits.load(Ordering::SeqCst), hits, "nothing is forwarded");

    px.shutdown().await;
}

/// The server accepts the proxy's config fetch and never answers it. The fetch
/// is still in flight when the deadline passes, and the proxy fails closed at
/// the deadline anyway instead of waiting for the fetch.
#[tokio::test]
async fn proxy_fails_closed_at_the_config_ttl_while_a_config_fetch_is_in_flight() {
    let Some(pki) = pki("e2e") else { return };
    let mut srv = Server::start_with(&pki, short_ttl()).await;
    let up = upstream().await;
    let proxy_cert = enroll(&srv, &pki, up.port).await;
    let px = start_proxy(&pki, srv.port, up.port, &proxy_cert);
    eventually("revision 1 applied and forwarding", || async {
        px.call(TOK_A).await == 200
    })
    .await;

    srv.down().await;
    let sd = px.state_dir.clone();
    eventually("the proxy sees the failed fetches", || async {
        read_status(&sd).is_some_and(|s| s.last_update_error == Some(LastUpdateError::FetchFailed))
    })
    .await;
    skip_clock(Duration::from_secs(u64::from(TTL_SECONDS) - 8)).await;

    // The fetch timeout is 10 s, so a fetch that starts now outlives a
    // deadline that is under 10 s away.
    srv.hold.on.store(true, Ordering::SeqCst);
    srv.up(&pki).await;
    let hold = srv.hold.clone();
    eventually("a config fetch is held by the server", || async {
        hold.inflight.load(Ordering::SeqCst) == 1
    })
    .await;
    let held = hold.entered.load(Ordering::SeqCst);
    assert!(px.table.current().is_some(), "before the deadline");
    assert_eq!(px.call(TOK_A).await, 200, "served while the fetch is held");

    tokio::time::pause();
    let mut stepped = Duration::ZERO;
    while px.table.current().is_some() {
        assert!(stepped < Duration::from_secs(9), "the deadline never came");
        tokio::time::advance(Duration::from_millis(100)).await;
        stepped += Duration::from_millis(100);
    }
    tokio::time::resume();

    assert_eq!(hold.inflight.load(Ordering::SeqCst), 1);
    assert_eq!(hold.entered.load(Ordering::SeqCst), held);
    let sd = px.state_dir.clone();
    eventually("the proxy publishes the expiry", || async {
        read_status(&sd).is_some_and(|s| s.config_state == ConfigState::Expired)
    })
    .await;
    assert_eq!(
        hold.entered.load(Ordering::SeqCst),
        held,
        "the expiry came before the held fetch ended"
    );
    assert_eq!(hold.inflight.load(Ordering::SeqCst), 1);
    assert!(!read_status(&px.state_dir).unwrap().forwarding);
    let hits = up.hits.load(Ordering::SeqCst);
    assert_eq!(px.call(TOK_A).await, 401, "refused after the deadline");
    assert_eq!(up.hits.load(Ordering::SeqCst), hits, "nothing is forwarded");

    px.shutdown().await;
    srv.down().await;
}
