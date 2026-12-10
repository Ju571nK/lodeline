#![cfg(unix)]
//! Slice S4: the modern request path of a `modern` or `dual` route (contracts
//! README "Modern-era routes (N4b)", control-plane.md 5.3a and 6.1b). Every
//! request goes over HTTP to a real proxy in front of a fixture upstream, with
//! a recording sink for the audit view.

mod common;
use common::*;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lodeline_proxy::dest::SystemResolver;
use lodeline_proxy::limits::Limits;
use lodeline_proxy::mcp::cancel::CancelRegistry;
use lodeline_proxy::mcp::observation::{
    Completed, Observation, ObservationSink, Outcome, RefusalKind, RequestStarted, SinkFuture,
    StartVerdict,
};
use lodeline_proxy::mcp::{Method, ToolField};
use lodeline_proxy::route::TableHandle;
use lodeline_proxy::server::Proxy;
use lodeline_proxy::session::SessionTable;
use lodeline_proxy_api::config::Era;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

// ------------------------------------------------------------------ recorder

#[derive(Clone, Debug)]
enum Ev {
    Started(RequestStarted),
    Obs(Observation),
}

#[derive(Default)]
struct Rec {
    events: Mutex<Vec<Ev>>,
}

impl Rec {
    fn all(&self) -> Vec<Ev> {
        self.events.lock().unwrap().clone()
    }
    fn started(&self) -> Vec<RequestStarted> {
        self.all()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Started(s) => Some(s),
                _ => None,
            })
            .collect()
    }
    fn refused(&self) -> Vec<lodeline_proxy::mcp::observation::RequestRefused> {
        self.all()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Obs(Observation::Refused(r)) => Some(r),
                _ => None,
            })
            .collect()
    }
    /// Completions of the calls under test (the harness's own initialize is not
    /// recorded).
    fn completed(&self) -> Vec<Completed> {
        self.all()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Obs(Observation::Completed(c)) => Some(c),
                _ => None,
            })
            .collect()
    }
    async fn completions(&self, n: usize) -> Vec<Completed> {
        for _ in 0..200 {
            let c = self.completed();
            if c.len() >= n {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("fewer than {n} completions: {:?}", self.all());
    }
}

impl ObservationSink for Rec {
    fn request_started<'a>(&'a self, s: &'a RequestStarted) -> SinkFuture<'a, StartVerdict> {
        Box::pin(async move {
            self.events.lock().unwrap().push(Ev::Started(s.clone()));
            StartVerdict::Proceed
        })
    }
    fn observe(&self, o: Observation) {
        self.events.lock().unwrap().push(Ev::Obs(o));
    }
}

// --------------------------------------------------------------------- proxy

struct Mx {
    addr: SocketAddr,
    handle: TableHandle,
    sessions: Arc<SessionTable>,
    registry: Arc<CancelRegistry>,
    rec: Arc<Rec>,
    stop: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

impl Drop for Mx {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(j) = &self.join {
            j.abort();
        }
    }
}

const TOKEN: &str = "tok-a";

async fn start_with(routes: Vec<R<'_>>, limits: Limits) -> Mx {
    let t = table(&routes, &limits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = TableHandle::new();
    handle.set(Some(t));
    let rec = Arc::new(Rec::default());
    let proxy = Proxy::new(limits, handle.clone(), Arc::new(SystemResolver)).with_sink(
        rec.clone(),
        lodeline_proxy::inventory::CursorHasher::new().unwrap(),
    );
    let sessions = proxy.session_table();
    let registry = proxy.cancel_registry();
    let (stop, rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let _ = proxy
            .serve(listener, None, async {
                let _ = rx.await;
            })
            .await;
    });
    Mx {
        addr,
        handle,
        sessions,
        registry,
        rec,
        stop: Some(stop),
        join: Some(join),
    }
}

async fn start(up: &Up, era: Era) -> Mx {
    start_with(
        vec![R::new("a", up.url("/up"), &[("pa", TOKEN)]).era(era)],
        limits(),
    )
    .await
}

/// Request headers as bytes, so a test can send what a client should not.
#[derive(Clone, Default)]
struct H(Vec<(String, Vec<u8>)>);

impl H {
    fn with(mut self, k: &str, v: impl AsRef<[u8]>) -> H {
        self.0.push((k.to_string(), v.as_ref().to_vec()));
        self
    }
    fn set(mut self, k: &str, v: impl AsRef<[u8]>) -> H {
        self.0.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
        self.with(k, v)
    }
}

const V: &str = "2026-07-28";

/// The headers a modern client sends for `method`.
fn mh(method: &str) -> H {
    H::default()
        .with("MCP-Protocol-Version", V)
        .with("Mcp-Method", method)
}

fn meta(v: &str) -> String {
    format!(r#""_meta":{{"io.modelcontextprotocol/protocolVersion":"{v}"}}"#)
}

/// A modern request body: `extra` params first, then `_meta`.
fn mreq(id: &str, method: &str, extra: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{{extra}{}}}}}"#,
        meta(V)
    )
}

fn mcall(id: &str, name: &str) -> String {
    mreq(
        id,
        "tools/call",
        &format!(r#""name":"{name}","arguments":{{"k":1}},"#),
    )
}

fn mcall_headers(name: &str) -> H {
    mh("tools/call").with("Mcp-Name", name)
}

impl Mx {
    fn raw(&self, method: &str, token: Option<&str>, h: &H, body: &str) -> Vec<u8> {
        let mut r = format!(
            "{method} /mcp/a HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.addr
        )
        .into_bytes();
        if let Some(t) = token {
            r.extend_from_slice(format!("Authorization: Bearer {t}\r\n").as_bytes());
        }
        if method == "POST" {
            r.extend_from_slice(b"Content-Type: application/json\r\n");
        }
        for (k, v) in &h.0 {
            r.extend_from_slice(k.as_bytes());
            r.extend_from_slice(b": ");
            r.extend_from_slice(v);
            r.extend_from_slice(b"\r\n");
        }
        if method == "POST" {
            r.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        r.extend_from_slice(b"\r\n");
        r.extend_from_slice(body.as_bytes());
        r
    }
    async fn send(&self, method: &str, h: &H, body: &str) -> Raw {
        send_raw(self.addr, &self.raw(method, Some(TOKEN), h, body)).await
    }
    async fn post(&self, h: &H, body: &str) -> Raw {
        self.send("POST", h, body).await
    }
    /// The legacy handshake of this harness: a session id for `tok-a`.
    async fn legacy_session(&self) -> String {
        let r = self
            .post(
                &H::default().with("Accept", "application/json, text/event-stream"),
                &initialize_body("0"),
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.header("mcp-session-id").expect("a session").to_string()
    }
    fn legacy_headers(sid: &str) -> H {
        H::default()
            .with("Mcp-Session-Id", sid)
            .with("MCP-Protocol-Version", "2025-11-25")
    }
}

fn rpc(r: &Raw) -> serde_json::Value {
    serde_json::from_slice(&r.body()).unwrap_or_else(|e| panic!("{e}: {}", r.text()))
}

const OK_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;

async fn ok_up() -> Up {
    Up::start(|_| full(200, "application/json", OK_BODY)).await
}

fn assert_json_error(r: &Raw, status: u16, body: &str) {
    assert_eq!(r.status, status, "{}", r.text());
    assert_eq!(r.text(), body);
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
}

const MISMATCH_MODERN: &str =
    "Header mismatch (this endpoint serves MCP protocol version 2026-07-28)";
const MISMATCH_DUAL: &str =
    "Header mismatch (this endpoint serves MCP protocol versions 2026-07-28 and 2025-11-25)";

fn e20(id: &str, msg: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32020,"message":"{msg}"}}}}"#)
}

// ------------------------------------------------------- the request path

#[tokio::test]
async fn a_passing_modern_request_is_forwarded_byte_for_byte_without_a_session() {
    let up = Up::start(|_| Reply::Full {
        status: 200,
        headers: vec![
            ("content-type".into(), "application/json".into()),
            ("mcp-session-id".into(), "UPSTREAM-SID".into()),
        ],
        body: OK_BODY.to_vec(),
    })
    .await;
    let mx = start(&up, Era::Modern).await;
    let body = mcall("1", "echo");
    let h = mcall_headers("echo")
        .with("Mcp-Session-Id", "client-session")
        .with("Last-Event-ID", "42")
        .with("Mcp-Param-Region", "eu");
    let r = mx.post(&h, &body).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body(), OK_BODY);
    assert!(
        !r.has("mcp-session-id"),
        "the upstream session id is dropped"
    );
    let seen = up.last();
    assert_eq!(seen.body, body.as_bytes(), "byte for byte");
    assert_eq!(seen.header("mcp-protocol-version"), Some(V));
    assert_eq!(seen.header("mcp-method"), Some("tools/call"));
    assert_eq!(seen.header("mcp-name"), Some("echo"));
    assert_eq!(seen.header("mcp-param-region"), Some("eu"));
    assert!(!seen.has("mcp-session-id"), "no session id upstream");
    assert!(!seen.has("last-event-id"));
    assert_eq!(up.inits.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(mx.sessions.len(), 0, "no session was created");
    let started = mx.rec.started();
    assert_eq!(started.len(), 1);
    assert!(started[0].call.modern);
    assert_eq!(started[0].call.session, None);
    assert_eq!(started[0].method, Method::ToolsCall);
    assert!(matches!(&started[0].tool, ToolField::Name(_)));
    let done = mx.rec.completions(1).await;
    assert_eq!(done[0].outcome, Outcome::Success);
}

#[tokio::test]
async fn a_modern_route_ignores_a_session_id_even_a_repeated_one() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    let h = mh("ping")
        .with("Mcp-Session-Id", "one")
        .with("Mcp-Session-Id", "two");
    let r = mx.post(&h, &mreq("1", "ping", "")).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(!up.last().has("mcp-session-id"));
    assert_eq!(mx.sessions.len(), 0);
}

#[tokio::test]
async fn a_modern_route_refuses_a_legacy_initialize_with_32020_and_never_contacts_upstream() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    for h in [
        H::default(),
        H::default().with("MCP-Protocol-Version", "2025-11-25"),
    ] {
        let r = mx.post(&h, &initialize_body("5")).await;
        assert_json_error(&r, 400, &e20("5", MISMATCH_MODERN));
    }
    assert_eq!(
        up.count() + up.inits.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(mx.sessions.len(), 0);
    let refused = mx.rec.refused();
    assert_eq!(refused.len(), 2);
    for r in &refused {
        assert_eq!(r.reason, RefusalKind::ModernHeader);
        assert_eq!(r.method, Method::Unknown, "nothing is confirmed");
        assert!(r.call.modern);
        assert_eq!(r.http_status, 400);
    }
    assert!(mx.rec.started().is_empty());
}

/// Contract silent on an `initialize` that carries every modern marker: it is
/// refused like the one without, so no start with the revision is ever stored
/// for it.
#[tokio::test]
async fn a_modern_marked_initialize_is_refused_too() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    let body = mreq("5", "initialize", "");
    let r = mx.post(&mh("initialize"), &body).await;
    assert_json_error(&r, 400, &e20("5", MISMATCH_MODERN));
    assert_eq!(up.count(), 0);
    assert!(mx.rec.started().is_empty());
    assert_eq!(mx.sessions.len(), 0);
}

#[tokio::test]
async fn get_and_delete_on_a_modern_route_are_405_with_allow_post_and_no_event() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    for method in ["GET", "DELETE", "PUT", "PATCH"] {
        for h in [
            H::default(),
            H::default().with("Mcp-Session-Id", "some-session"),
            H::default().with("Last-Event-ID", "9"),
        ] {
            let r = mx.send(method, &h, "").await;
            assert_eq!(r.status, 405, "{method}");
            assert_eq!(r.header("allow"), Some("POST"), "{method}");
        }
    }
    assert_eq!(up.count(), 0);
    assert!(mx.rec.all().is_empty(), "no invocation event");
    assert_eq!(mx.sessions.len(), 0);
}

#[tokio::test]
async fn authentication_and_origin_come_before_the_method_check() {
    let up = ok_up().await;
    let mx = start_with(
        vec![R::new("a", up.url("/up"), &[("pa", TOKEN)])
            .era(Era::Modern)
            .origins(&["https://ok.example"])],
        limits(),
    )
    .await;
    let r = send_raw(mx.addr, &mx.raw("GET", None, &H::default(), "")).await;
    assert_eq!(r.status, 401);
    let r = send_raw(mx.addr, &mx.raw("GET", Some("wrong"), &H::default(), "")).await;
    assert_eq!(r.status, 401);
    let h = H::default().with("Origin", "https://evil.example");
    assert_eq!(mx.send("GET", &h, "").await.status, 403);
    let h = H::default().with("Origin", "https://ok.example");
    assert_eq!(mx.send("GET", &h, "").await.status, 405);
    // A bad origin on a POST with bad headers is the origin answer.
    let h = H::default().with("Origin", "https://evil.example");
    assert_eq!(mx.post(&h, &mreq("1", "ping", "")).await.status, 403);
    // An unauthenticated POST with a bad header block is 401, not -32020.
    let r = send_raw(
        mx.addr,
        &mx.raw("POST", None, &H::default(), &mreq("1", "ping", "")),
    )
    .await;
    assert_eq!(r.status, 401);
    assert!(mx.rec.all().is_empty());
}

#[tokio::test]
async fn the_method_check_comes_before_admission() {
    let up = Up::start(|_| Reply::Hang).await;
    let l = {
        let mut l = limits();
        l.max_calls_per_route = 1;
        l
    };
    let mx = start_with(
        vec![R::new("a", up.url("/up"), &[("pa", TOKEN)]).era(Era::Modern)],
        l,
    )
    .await;
    let first = {
        let (addr, bytes) = (
            mx.addr,
            mx.raw("POST", Some(TOKEN), &mh("ping"), &mreq("1", "ping", "")),
        );
        tokio::spawn(async move { send_raw(addr, &bytes).await })
    };
    for _ in 0..100 {
        if up.count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(up.count(), 1);
    // The route is saturated: a GET still gets its 405, a POST with bad
    // headers its 429 (admission is before the header checks).
    assert_eq!(mx.send("GET", &H::default(), "").await.status, 405);
    let r = mx.post(&H::default(), &mreq("2", "ping", "")).await;
    assert_eq!(r.status, 429);
    first.abort();
}

#[tokio::test]
async fn shape_errors_come_before_the_header_checks() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    let none = H::default();
    let r = mx
        .post(&none, r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#)
        .await;
    assert_json_error(
        &r,
        400,
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#,
    );
    let r = mx.post(&none, "not json").await;
    assert_json_error(
        &r,
        400,
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#,
    );
    let r = mx
        .post(&none, r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#)
        .await;
    assert_eq!(rpc(&r)["error"]["code"], -32600);
    let kinds: Vec<_> = mx.rec.refused().iter().map(|r| r.reason).collect();
    assert_eq!(
        kinds,
        [
            RefusalKind::Batch,
            RefusalKind::Parse,
            RefusalKind::InvalidRequest
        ]
    );
    assert_eq!(up.count(), 0);
}

#[tokio::test]
async fn header_errors_have_the_fixed_bodies_and_echo_only_the_id() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    // id present: number, then string
    let r = mx.post(&H::default(), &mreq("7", "ping", "")).await;
    assert_json_error(&r, 400, &e20("7", MISMATCH_MODERN));
    let r = mx
        .post(&H::default(), &mreq(r#""req-1""#, "ping", ""))
        .await;
    assert_json_error(&r, 400, &e20(r#""req-1""#, MISMATCH_MODERN));
    // id absent: a notification
    let r = mx
        .post(
            &H::default(),
            &format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/initialized","params":{{{}}}}}"#,
                meta(V)
            ),
        )
        .await;
    assert_json_error(&r, 400, &e20("null", MISMATCH_MODERN));
    // Nothing of the request is echoed: not the method, not a header value.
    let h = mh("ping").set("Mcp-Method", "CANARY-METHOD");
    let r = mx.post(&h, &mreq("3", "ping", "")).await;
    assert_json_error(&r, 400, &e20("3", MISMATCH_MODERN));
    assert!(!r.text().contains("CANARY"));
    let refused = mx.rec.refused();
    assert_eq!(refused.len(), 4);
    assert!(refused.iter().all(|r| r.reason == RefusalKind::ModernHeader
        && r.method == Method::Unknown
        && r.call.modern));
    assert_eq!(refused[0].request_id.as_ref().unwrap().raw(), "7");
    assert_eq!(up.count(), 0);
}

#[tokio::test]
async fn a_dual_route_names_both_versions_in_its_header_error() {
    let up = ok_up().await;
    let mx = start(&up, Era::Dual).await;
    // Modern-shaped (`_meta`), wrong headers.
    let h = H::default().with("MCP-Protocol-Version", "2025-11-25");
    let r = mx.post(&h, &mreq("1", "ping", "")).await;
    assert_json_error(
        &r,
        400,
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"Header mismatch (this endpoint serves MCP protocol versions 2026-07-28 and 2025-11-25)"}}"#,
    );
    let r = mx
        .post(
            &H::default().with("MCP-Protocol-Version", V),
            &mreq("2", "ping", ""),
        )
        .await;
    assert_json_error(&r, 400, &e20("2", MISMATCH_DUAL));
    assert_eq!(up.count(), 0);
}

#[tokio::test]
async fn an_unsupported_version_is_32022_only_for_a_date_that_equals_the_body() {
    let up = ok_up().await;
    for (era, supported) in [
        (Era::Modern, r#"["2026-07-28"]"#),
        (Era::Dual, r#"["2026-07-28","2025-11-25"]"#),
    ] {
        let mx = start(&up, era).await;
        let body = |v: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":9,"method":"ping","params":{{{}}}}}"#,
                meta(v)
            )
        };
        let h = |v: &str| {
            H::default()
                .with("MCP-Protocol-Version", v)
                .with("Mcp-Method", "ping")
        };
        for v in ["2025-11-25", "2024-11-05", "1999-12-31"] {
            let r = mx.post(&h(v), &body(v)).await;
            assert_json_error(
                &r,
                400,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":9,"error":{{"code":-32022,"message":"Unsupported protocol version","data":{{"supported":{supported},"requested":"{v}"}}}}}}"#
                ),
            );
        }
        // Free text and a wrong shape never reach the data.
        for v in ["CANARY-text", "2025-11-2x", "2025-11-250"] {
            let r = mx.post(&h(v), &body(v)).await;
            assert_eq!(rpc(&r)["error"]["code"], -32020, "{v}");
            assert!(!r.text().contains("CANARY"), "{v}");
        }
        // The header and `_meta` must agree first.
        let r = mx.post(&h("2025-11-25"), &body(V)).await;
        assert_eq!(rpc(&r)["error"]["code"], -32020);
        let r = mx.post(&h(V), &body("2025-11-25")).await;
        assert_eq!(rpc(&r)["error"]["code"], -32020);
        assert_eq!(up.count(), 0);
        let refused = mx.rec.refused();
        assert_eq!(refused.len(), 8);
        assert_eq!(
            refused
                .iter()
                .filter(|r| r.reason == RefusalKind::ModernVersion)
                .count(),
            3
        );
        assert!(refused.iter().all(|r| r.method == Method::Unknown));
    }
}

#[tokio::test]
async fn each_header_check_runs_only_when_the_one_before_passed() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    let code = |r: &Raw| rpc(r)["error"]["code"].clone();
    // Version wrong (-32022 shaped) beats a wrong method and a wrong name.
    let h = H::default()
        .with("MCP-Protocol-Version", "2025-11-25")
        .with("Mcp-Method", "nope")
        .with("Mcp-Name", "nope");
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"echo",{}}}}}"#,
        meta("2025-11-25")
    );
    assert_eq!(code(&mx.post(&h, &body).await), -32022);
    // Version passes, method fails: -32020 and the refusal says the same for
    // the name that is also wrong.
    let h = mh("nope").with("Mcp-Name", "nope");
    assert_eq!(code(&mx.post(&h, &mcall("1", "echo")).await), -32020);
    // Version and method pass, the name fails.
    let h = mh("tools/call").with("Mcp-Name", "nope");
    assert_eq!(code(&mx.post(&h, &mcall("1", "echo")).await), -32020);
    // Everything passes.
    let r = mx.post(&mcall_headers("echo"), &mcall("1", "echo")).await;
    assert_eq!(r.status, 200);
    assert_eq!(up.count(), 1, "only the last request reached the upstream");
}

#[tokio::test]
async fn header_checks_come_before_the_proxy_side_method_refusals() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    // tasks/get with a wrong method header: the header answer.
    let body = mreq("1", "tasks/get", "");
    let r = mx.post(&mh("something"), &body).await;
    assert_json_error(&r, 400, &e20("1", MISMATCH_MODERN));
    let r = mx
        .post(&H::default(), &mreq("2", "subscriptions/listen", ""))
        .await;
    assert_json_error(&r, 400, &e20("2", MISMATCH_MODERN));
    // With the headers right, step 10 answers.
    let r = mx.post(&mh("tasks/get"), &body).await;
    assert_json_error(
        &r,
        404,
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}"#,
    );
    // An unparseable tool name: the name header first, then -32602 as today.
    let bad_name = mreq("3", "tools/call", r#""name":"","#);
    let r = mx
        .post(&mh("tools/call").with("Mcp-Name", "x"), &bad_name)
        .await;
    assert_eq!(rpc(&r)["error"]["code"], -32020);
    let r = mx
        .post(&mh("tools/call").with("Mcp-Name", ""), &bad_name)
        .await;
    assert_eq!(r.status, 200);
    assert_json_error(
        &r,
        200,
        r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32602,"message":"Invalid params"}}"#,
    );
    assert_eq!(up.count(), 0);
}

#[tokio::test]
async fn header_checks_come_before_the_policy_step() {
    let up = ok_up().await;
    let policy = serde_json::from_value(serde_json::json!({"rules": [
        {"rule_id": "no-echo", "effect": "deny", "enforcement": "would_deny",
         "match": {"tools": ["echo"]}}
    ]}))
    .unwrap();
    let mx = start_with(
        vec![R::new("a", up.url("/up"), &[("pa", TOKEN)])
            .era(Era::Modern)
            .policy(policy)],
        limits(),
    )
    .await;
    // A mismatched name never reaches the policy: no start, so no decision.
    let r = mx.post(&mcall_headers("other"), &mcall("1", "echo")).await;
    assert_eq!(rpc(&r)["error"]["code"], -32020);
    assert!(mx.rec.started().is_empty());
    // A confirmed name is judged on the modern path.
    let r = mx.post(&mcall_headers("echo"), &mcall("2", "echo")).await;
    assert_eq!(r.status, 200);
    let started = mx.rec.started();
    assert_eq!(started.len(), 1);
    assert_eq!(
        started[0].would_deny.as_ref().map(|i| i.as_str()),
        Some("no-echo")
    );
}

#[tokio::test]
async fn the_name_sentinel_is_decoded_and_compared_not_kept() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    // `ツール` arrives encoded.
    let enc = "=?base64?44OE44O844Or?=";
    let r = mx.post(&mcall_headers(enc), &mcall("1", "ツール")).await;
    assert_eq!(r.status, 200, "{}", r.text());
    // The header goes upstream as the client sent it.
    assert_eq!(up.last().header("mcp-name"), Some(enc));
    for bad in [
        "=?base64?!!!?=",
        "=?base64?/w==?=",
        "=?BASE64?44OE44O844Or?=",
        "44OE44O844Or",
        "ツール",
    ] {
        let r = mx.post(&mcall_headers(bad), &mcall("2", "ツール")).await;
        assert_eq!(rpc(&r)["error"]["code"], -32020, "{bad}");
    }
    // A raw non-ASCII header byte is refused too.
    let h = mh("tools/call").with("Mcp-Name", b"\xe3\x83\x84");
    let r = mx.post(&h, &mcall("3", "ツ")).await;
    assert_eq!(rpc(&r)["error"]["code"], -32020);
    assert_eq!(up.count(), 1);
    let started = mx.rec.started();
    assert_eq!(started.len(), 1);
    assert!(
        !format!("{:?}", mx.rec.all()).contains("ツ"),
        "the name is never kept"
    );
}

#[tokio::test]
async fn tasks_and_subscriptions_listen_are_404_before_dispatch_and_audited() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    for (method, kind) in [
        ("tasks/get", RefusalKind::TasksMethod),
        ("tasks/result", RefusalKind::TasksMethod),
        ("tasks/list", RefusalKind::TasksMethod),
        ("tasks/cancel", RefusalKind::TasksMethod),
        ("subscriptions/listen", RefusalKind::SubscriptionsListen),
    ] {
        let r = mx.post(&mh(method), &mreq(r#""q""#, method, "")).await;
        assert_json_error(
            &r,
            404,
            r#"{"jsonrpc":"2.0","id":"q","error":{"code":-32601,"message":"Method not found"}}"#,
        );
        let last = mx.rec.refused().pop().unwrap();
        assert_eq!(last.reason, kind, "{method}");
        assert_eq!(last.method, Method::Unknown);
        assert!(last.call.modern);
        assert_eq!(last.http_status, 404);
    }
    // A notification has no id to answer by.
    let body = format!(
        r#"{{"jsonrpc":"2.0","method":"tasks/get","params":{{{}}}}}"#,
        meta(V)
    );
    let r = mx
        .post(&H::default().with("MCP-Protocol-Version", V), &body)
        .await;
    assert_json_error(
        &r,
        404,
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32601,"message":"Method not found"}}"#,
    );
    assert_eq!(up.count(), 0, "upstream calls 0");
    assert!(mx.rec.started().is_empty());
}

#[tokio::test]
async fn an_unknown_method_is_relayed_and_the_upstream_error_comes_back_untouched() {
    let err = br#"{"jsonrpc":"2.0","id":4,"error":{"code":-32601,"message":"UPSTREAM-OWN"}}"#;
    let up = Up::start(|_| full(404, "application/json", err)).await;
    let mx = start(&up, Era::Modern).await;
    let r = mx
        .post(&mh("prompts/list"), &mreq("4", "prompts/list", ""))
        .await;
    assert_eq!(r.status, 404);
    assert_eq!(r.body(), err);
    assert_eq!(up.count(), 1);
}

#[tokio::test]
async fn server_discover_is_relayed_byte_for_byte() {
    let reply = br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{},"cacheScope":"public","ttlMs":60000}}"#;
    let up = Up::start(|_| Reply::Full {
        status: 200,
        headers: vec![
            ("content-type".into(), "application/json".into()),
            ("cache-control".into(), "public, max-age=60".into()),
            ("vary".into(), "Accept".into()),
        ],
        body: reply.to_vec(),
    })
    .await;
    let mx = start(&up, Era::Modern).await;
    let body = mreq("1", "server/discover", "");
    // A stray Mcp-Name is not read.
    let r = mx
        .post(&mh("server/discover").with("Mcp-Name", "junk"), &body)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body(), reply);
    assert_eq!(r.header("cache-control"), Some("public, max-age=60"));
    assert_eq!(r.header("vary"), Some("Accept"));
    assert_eq!(up.last().body, body.as_bytes());
    let started = mx.rec.started();
    assert_eq!(started[0].method, Method::Unknown);
    assert!(started[0].call.modern);
    // Without its method header it is refused like any request.
    let r = mx
        .post(&H::default().with("MCP-Protocol-Version", V), &body)
        .await;
    assert_eq!(rpc(&r)["error"]["code"], -32020);
    assert_eq!(up.count(), 1);
}

#[tokio::test]
async fn modern_notifications_need_the_version_header_and_are_relayed_without_events() {
    let up = Up::start(|_| full(202, "application/json", b"")).await;
    let mx = start(&up, Era::Modern).await;
    let n = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let r = mx
        .post(&H::default().with("MCP-Protocol-Version", V), n)
        .await;
    assert_eq!(r.status, 202);
    assert_eq!(up.last().body, n.as_bytes());
    let r = mx.post(&H::default(), n).await;
    assert_json_error(&r, 400, &e20("null", MISMATCH_MODERN));
    // Mcp-Method is read on a notification only when it is there.
    let h = H::default()
        .with("MCP-Protocol-Version", V)
        .with("Mcp-Method", "other");
    assert_eq!(rpc(&mx.post(&h, n).await)["error"]["code"], -32020);
    assert_eq!(up.count(), 1);
    assert!(mx.rec.started().is_empty());
}

#[tokio::test]
async fn a_cancel_notification_on_the_modern_path_is_relayed_untouched() {
    let up = Up::start(|_| full(202, "application/json", b"")).await;
    let mx = start(&up, Era::Modern).await;
    let body = format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":5,{}}}}}"#,
        meta(V)
    );
    let r = mx.post(&mh("notifications/cancelled"), &body).await;
    assert_eq!(r.status, 202);
    assert_eq!(
        up.last().body,
        body.as_bytes(),
        "the legacy path would not forward it"
    );
    assert!(mx.rec.all().is_empty(), "no cancel event, no start");
    assert_eq!(mx.registry.unmatched_total(), 0, "no cancel counter");
}

// ------------------------------------------------------------ dual routes

#[tokio::test]
async fn a_dual_route_serves_a_legacy_client_and_a_modern_client_side_by_side() {
    let up = ok_up().await;
    let mx = start(&up, Era::Dual).await;
    let sid = mx.legacy_session().await;
    assert_eq!(mx.sessions.len(), 1);
    let legacy = Mx::legacy_headers(&sid);
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    // legacy
    let r = mx.post(&legacy, ping).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(up.last().body, ping.as_bytes());
    // modern, in between
    let r = mx.post(&mh("ping"), &mreq("2", "ping", "")).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(!r.has("mcp-session-id"));
    assert_eq!(mx.sessions.len(), 1, "a modern request creates no session");
    // legacy again, then a legacy DELETE ends only the legacy session
    assert_eq!(mx.post(&legacy, ping).await.status, 200);
    let d = mx.send("DELETE", &legacy, "").await;
    assert!(d.status == 200 || d.status == 204, "{}", d.status);
    assert_eq!(mx.sessions.len(), 0);
    let r = mx.post(&mh("ping"), &mreq("3", "ping", "")).await;
    assert_eq!(r.status, 200);
    let started = mx.rec.started();
    let flags: Vec<bool> = started
        .iter()
        .filter(|s| s.method == Method::Ping)
        .map(|s| s.call.modern)
        .collect();
    assert_eq!(flags, [false, true, false, true]);
}

#[tokio::test]
async fn a_legacy_shaped_request_on_a_dual_route_gets_only_legacy_answers() {
    let up = ok_up().await;
    let mx = start(&up, Era::Dual).await;
    let sid = mx.legacy_session().await;
    let legacy = Mx::legacy_headers(&sid);
    // tasks/*: -32601 with HTTP 200 as on a legacy route
    let r = mx
        .post(
            &legacy,
            r#"{"jsonrpc":"2.0","id":"t","method":"tasks/get"}"#,
        )
        .await;
    assert_json_error(
        &r,
        200,
        r#"{"jsonrpc":"2.0","id":"t","error":{"code":-32601,"message":"Method not found"}}"#,
    );
    // no session id: the empty 400, never a modern error
    let r = mx
        .post(
            &H::default().with("MCP-Protocol-Version", "2025-11-25"),
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await;
    assert_eq!((r.status, r.wire_body.len()), (400, 0));
    // a legacy session with a missing version header: m5, empty 400
    let r = mx
        .post(
            &H::default().with("Mcp-Session-Id", &sid),
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await;
    assert_eq!((r.status, r.wire_body.len()), (400, 0));
    // a repeated session id on a legacy-shaped request is still the empty 400
    let r = mx
        .post(
            &legacy.clone().with("Mcp-Session-Id", &sid),
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await;
    assert_eq!((r.status, r.wire_body.len()), (400, 0));
    // while the same repeated header on a modern-shaped request is ignored
    let h = mh("ping")
        .with("Mcp-Session-Id", "a")
        .with("Mcp-Session-Id", "b");
    assert_eq!(mx.post(&h, &mreq("2", "ping", "")).await.status, 200);
    // an initialize starts a legacy session, never a modern one
    let r = mx.post(&H::default(), &initialize_body("0")).await;
    assert_eq!(r.status, 200);
    assert!(r.has("mcp-session-id"));
}

#[tokio::test]
async fn a_dual_route_picks_the_era_from_each_of_the_three_markers() {
    let up = ok_up().await;
    let mx = start(&up, Era::Dual).await;
    let sid = mx.legacy_session().await;
    let before = mx.sessions.len();
    // header marker (a value that is no known legacy revision), `_meta` marker,
    // `server/discover`: each is modern-shaped and gets modern answers.
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let r = mx
        .post(
            &H::default().with("MCP-Protocol-Version", "2099-01-01"),
            ping,
        )
        .await;
    assert_eq!(rpc(&r)["error"]["code"], -32020, "no `_meta`: a mismatch");
    assert_eq!(r.status, 400);
    let r = mx
        .post(
            &Mx::legacy_headers(&sid),
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{{}}}}}"#,
                meta(V)
            ),
        )
        .await;
    assert_eq!(
        rpc(&r)["error"]["code"],
        -32020,
        "a legacy header with a modern _meta"
    );
    let r = mx
        .post(
            &H::default(),
            r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#,
        )
        .await;
    assert_eq!(rpc(&r)["error"]["code"], -32020);
    assert_eq!(mx.sessions.len(), before);
    assert_eq!(up.count(), 0);
}

#[tokio::test]
async fn delete_and_get_on_a_dual_route() {
    let up = ok_up().await;
    let mx = start(&up, Era::Dual).await;
    // GET carries no body: without a modern marker the legacy answer stays.
    let r = mx.send("GET", &H::default(), "").await;
    assert_eq!((r.status, r.header("allow")), (405, Some("POST, DELETE")));
    let r = mx
        .send("GET", &H::default().with("MCP-Protocol-Version", V), "")
        .await;
    assert_eq!((r.status, r.header("allow")), (405, Some("POST")));
    // DELETE follows the legacy rules: no header 400, unknown session 404.
    assert_eq!(mx.send("DELETE", &H::default(), "").await.status, 400);
    assert_eq!(
        mx.send("DELETE", &H::default().with("Mcp-Session-Id", "nope"), "")
            .await
            .status,
        404
    );
    assert!(mx.rec.all().is_empty());
}

// ------------------------------------------------------------ legacy routes

#[tokio::test]
async fn a_legacy_route_never_sends_a_modern_answer() {
    let up = ok_up().await;
    let mx = start(&up, Era::Legacy).await;
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    // each modern marker: the empty 400 of B1
    for (h, body) in [
        (
            H::default().with("MCP-Protocol-Version", V),
            ping.to_string(),
        ),
        (H::default(), mreq("1", "ping", "")),
        (
            H::default(),
            r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#.into(),
        ),
        (mh("ping"), mreq("1", "ping", "")),
    ] {
        let r = mx.post(&h, &body).await;
        assert_eq!((r.status, r.wire_body.len()), (400, 0), "{body}");
    }
    // tasks/*: -32601 with HTTP 200
    let sid = mx.legacy_session().await;
    let r = mx
        .post(
            &Mx::legacy_headers(&sid),
            r#"{"jsonrpc":"2.0","id":1,"method":"tasks/get"}"#,
        )
        .await;
    assert_eq!(r.status, 200);
    // GET: the legacy Allow
    let r = mx.send("GET", &H::default(), "").await;
    assert_eq!((r.status, r.header("allow")), (405, Some("POST, DELETE")));
    assert!(mx.rec.refused().iter().all(|r| !r.call.modern
        && !matches!(
            r.reason,
            RefusalKind::ModernHeader
                | RefusalKind::ModernVersion
                | RefusalKind::SubscriptionsListen
        )));
}

#[tokio::test]
async fn rolling_a_route_back_to_legacy_answers_b1_again() {
    let up = ok_up().await;
    let mx = start(&up, Era::Modern).await;
    let r = mx.post(&mh("ping"), &mreq("1", "ping", "")).await;
    assert_eq!(r.status, 200);
    let legacy = table(
        &[R::new("a", up.url("/up"), &[("pa", TOKEN)]).era(Era::Legacy)],
        &limits(),
    );
    mx.handle.set(Some(legacy));
    let r = mx.post(&mh("ping"), &mreq("2", "ping", "")).await;
    assert_eq!((r.status, r.wire_body.len()), (400, 0));
    assert_eq!(
        mx.rec.refused().last().unwrap().reason,
        RefusalKind::ModernRequest
    );
    // and the other way: an opt-in is picked up at the next apply
    let dual = table(
        &[R::new("a", up.url("/up"), &[("pa", TOKEN)]).era(Era::Dual)],
        &limits(),
    );
    mx.handle.set(Some(dual));
    assert_eq!(
        mx.post(&mh("ping"), &mreq("3", "ping", "")).await.status,
        200
    );
}

// ------------------------------------------------- legacy parses as on main

/// What one legacy body gets from a proxy: status, answer, and the bytes the
/// upstream saw (`None`: nothing reached it).
async fn legacy_outcome(era: Option<Era>, body: &str) -> (u16, String, Option<Vec<u8>>) {
    let up = ok_up().await;
    let mut r = R::new("a", up.url("/up"), &[("pa", TOKEN)]);
    if let Some(e) = era {
        r = r.era(e);
    }
    let mx = start_with(vec![r], limits()).await;
    let sid = mx.legacy_session().await;
    let before = up.count();
    let resp = mx.post(&Mx::legacy_headers(&sid), body).await;
    let seen = (up.count() > before).then(|| up.last().body);
    (resp.status, resp.text(), seen)
}

#[tokio::test]
async fn a_legacy_route_parses_params_as_before_the_modern_path_existed() {
    let big = "x".repeat(100_000);
    let meta_version = |v: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{v}"}}}}}}"#
        )
    };
    // (body, expected status on main, whether the upstream gets it)
    let cases: Vec<(String, u16, bool)> = vec![
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.into(), 200, true),
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"c"}}"#.into(), 200, true),
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#.into(), 200, true),
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","_meta":{"progressToken":7}}}"#.into(), 200, true),
        (r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///a"}}"#.into(), 200, true),
        (r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"a","uri":"b"}}"#.into(), 200, true),
        (r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":{"a":1},"uri":7}}"#.into(), 200, true),
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}"#.into(), 400, false),
        (r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{},"_meta":{}}}"#.into(), 400, false),
        (meta_version(&big), 400, false),
        (meta_version("2025-11-25"), 400, false),
    ];
    for (body, status, reaches) in cases {
        let none = legacy_outcome(None, &body).await;
        let legacy = legacy_outcome(Some(Era::Legacy), &body).await;
        assert_eq!(none, legacy, "no era and era legacy differ: {:.120}", body);
        assert_eq!(none.0, status, "{:.120}", body);
        assert_eq!(none.2.is_some(), reaches, "{:.120}", body);
        if reaches {
            assert_eq!(none.2.as_deref(), Some(body.as_bytes()), "byte for byte");
        }
    }
}

// ------------------------------------------------ S5: policy over confirmed names

/// What every `tracing` event of this test binary wrote, as text. The
/// subscriber is global: a scoped one misses a callsite another test thread
/// registered first with no subscriber.
#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl LogBuffer {
    fn global() -> LogBuffer {
        static LOG: std::sync::OnceLock<LogBuffer> = std::sync::OnceLock::new();
        LOG.get_or_init(|| {
            let log = LogBuffer::default();
            let buf = log.clone();
            let sub = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::TRACE)
                .with_writer(move || buf.clone())
                .finish();
            tracing::subscriber::set_global_default(sub).expect("no other global subscriber");
            log
        })
        .clone()
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn deny_policy(tool: &str) -> lodeline_proxy_api::policy::RoutePolicy {
    serde_json::from_value(serde_json::json!({"rules": [
        {"rule_id": "deny-it", "effect": "deny", "enforcement": "would_deny",
         "match": {"tools": [tool]}}
    ]}))
    .unwrap()
}

async fn policy_route(up: &Up, era: Era, tool: &str) -> Mx {
    start_with(
        vec![R::new("a", up.url("/up"), &[("pa", TOKEN)])
            .era(era)
            .policy(deny_policy(tool))],
        limits(),
    )
    .await
}

#[tokio::test]
async fn a_name_header_that_does_not_equal_the_body_never_yields_a_would_deny() {
    for era in [Era::Modern, Era::Dual] {
        let up = ok_up().await;
        let mx = policy_route(&up, era, "echo").await;
        let bad: Vec<(&str, H)> = vec![
            ("another name", mcall_headers("other")),
            ("case differs", mcall_headers("ECHO")),
            ("trailing text", mcall_headers("echo2")),
            ("no name header", mh("tools/call")),
            (
                "two name headers",
                mcall_headers("echo").with("Mcp-Name", "echo"),
            ),
            ("bad base64", mcall_headers("=?base64?!!!?=")),
            (
                "base64 of another name",
                mcall_headers("=?base64?b3RoZXI=?="),
            ),
            ("upper case sentinel", mcall_headers("=?BASE64?ZWNobw==?=")),
            ("not utf-8", mcall_headers("=?base64?/w==?=")),
            (
                "raw non-ASCII byte",
                mh("tools/call").with("Mcp-Name", b"ech\xc3\xb6"),
            ),
        ];
        for (i, (why, h)) in bad.into_iter().enumerate() {
            let r = mx.post(&h, &mcall(&format!("{}", i + 1), "echo")).await;
            assert_eq!(r.status, 400, "{era:?} {why}: {}", r.text());
            assert_eq!(rpc(&r)["error"]["code"], -32020, "{era:?} {why}");
        }
        assert!(
            mx.rec.started().is_empty(),
            "{era:?}: a refused request has no start, so no decision"
        );
        assert_eq!(up.count(), 0);
        assert!(
            mx.rec
                .refused()
                .iter()
                .all(|r| !format!("{r:?}").contains("deny-it")),
            "{era:?}: no refusal names a rule"
        );
    }
}

#[tokio::test]
async fn an_unusable_body_name_is_not_judged_either() {
    let up = ok_up().await;
    let mx = policy_route(&up, Era::Modern, "echo").await;
    for (i, body) in [
        mreq("1", "tools/call", r#""name":7,"#),
        mreq("2", "tools/call", r#""name":null,"#),
        mreq("3", "tools/call", r#""name":"echo","name":"other","#),
    ]
    .iter()
    .enumerate()
    {
        let r = mx.post(&mcall_headers("echo"), body).await;
        assert!(r.status == 400, "{i}: {}", r.text());
    }
    assert!(mx.rec.started().is_empty());
    assert_eq!(up.count(), 0);
}

#[tokio::test]
async fn a_matched_base64_name_gets_the_rule_of_the_plain_name() {
    for era in [Era::Modern, Era::Dual] {
        let up = ok_up().await;
        let mx = policy_route(&up, era, "echo").await;
        let plain = mx.post(&mcall_headers("echo"), &mcall("1", "echo")).await;
        assert_eq!(plain.status, 200, "{}", plain.text());
        let enc = mx
            .post(&mcall_headers("=?base64?ZWNobw==?="), &mcall("2", "echo"))
            .await;
        assert_eq!(enc.status, 200, "{}", enc.text());
        let started = mx.rec.started();
        assert_eq!(started.len(), 2, "{era:?}");
        let rules: Vec<_> = started
            .iter()
            .map(|s| s.would_deny.as_ref().map(|i| i.as_str().to_string()))
            .collect();
        assert_eq!(
            rules,
            [Some("deny-it".to_string()), Some("deny-it".to_string())],
            "{era:?}"
        );
        // the judged name is the validated body name, not the header text
        for s in &started {
            assert!(matches!(&s.tool, ToolField::Name(n) if n.as_str() == "echo"));
        }
    }
}

#[tokio::test]
async fn a_confirmed_name_the_rules_do_not_name_is_not_denied() {
    let up = ok_up().await;
    let mx = policy_route(&up, Era::Modern, "echo").await;
    let r = mx
        .post(&mcall_headers("=?base64?b3RoZXI=?="), &mcall("1", "other"))
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(mx.rec.started()[0].would_deny.is_none());
}

#[tokio::test]
async fn a_non_call_request_is_never_judged_whatever_its_name_header_says() {
    let up = ok_up().await;
    let mx = policy_route(&up, Era::Modern, "echo").await;
    let r = mx
        .post(&mh("ping").with("Mcp-Name", "echo"), &mreq("1", "ping", ""))
        .await;
    assert_eq!(r.status, 200);
    let started = mx.rec.started();
    assert_eq!(started.len(), 1);
    assert!(started[0].would_deny.is_none());
}

#[tokio::test]
async fn no_name_header_value_reaches_the_events_or_the_logs() {
    let log = LogBuffer::global();
    for era in [Era::Modern, Era::Dual] {
        let up = ok_up().await;
        let mx = policy_route(&up, era, "echo").await;
        // refused: a canary header value that is not the body name
        let r = mx
            .post(&mcall_headers("hdr-canary-4f9c1e"), &mcall("1", "echo"))
            .await;
        assert_eq!(rpc(&r)["error"]["code"], -32020);
        // refused: an undecodable sentinel carrying a canary
        let bad = "=?base64?hdr-canary-4f9c1e!?=";
        let r = mx.post(&mcall_headers(bad), &mcall("2", "echo")).await;
        assert_eq!(rpc(&r)["error"]["code"], -32020);
        // accepted: a Base64 name whose decoded text is a canary tool name
        let enc = "=?base64?dG9vbC1jYW5hcnktOGIyZDdh?=";
        let r = mx
            .post(&mcall_headers(enc), &mcall("3", "tool-canary-8b2d7a"))
            .await;
        assert_eq!(r.status, 200, "{}", r.text());
        // accepted: a `resources/read` URI and a `prompts/get` name
        let h = mh("resources/read").with("Mcp-Name", "uri-canary-6e1f");
        let body = mreq("4", "resources/read", r#""uri":"uri-canary-6e1f","#);
        assert_eq!(mx.post(&h, &body).await.status, 200);
        let h = mh("prompts/get").with("Mcp-Name", "prompt-canary-3a5b");
        let body = mreq("5", "prompts/get", r#""name":"prompt-canary-3a5b","#);
        assert_eq!(mx.post(&h, &body).await.status, 200);
        let seen = format!("{:?}", mx.rec.all());
        for c in ["hdr-canary", "uri-canary", "prompt-canary", "dG9vbC1j"] {
            assert!(!seen.contains(c), "{era:?}: {c} reached the events");
        }
    }
    let text = log.text();
    for c in ["hdr-canary", "uri-canary", "prompt-canary", "dG9vbC1j"] {
        assert!(!text.contains(c), "{c} reached the logs: {text}");
    }
}
