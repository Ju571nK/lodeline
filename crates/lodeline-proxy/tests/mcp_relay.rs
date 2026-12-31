#![cfg(unix)]
//! T-12b1: MCP classification at the relay. Refusals (batch, `tasks/*`, version
//! gating, malformed), response outcome classes for JSON and SSE, cancel
//! ordering (M3), the observation seam, and "bytes are unchanged".
//!
//! PX-003/004/006/015, AC-01/03/07, support-matrix §5 oracle.

mod common;
use bytes::Bytes;
use common::*;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lodeline_proxy::dest::SystemResolver;
use lodeline_proxy::limits::Limits;
use lodeline_proxy::mcp::cancel::CancelRegistry;
use lodeline_proxy::mcp::observation::{
    CancelDisposition, Cause, Completed, Delivery, Observation, ObservationSink, Outcome,
    RefusalKind, RequestStarted, SinkFuture, StartVerdict, ToolListCapture,
};
use lodeline_proxy::mcp::{Method, ToolField};
use lodeline_proxy::route::TableHandle;
use lodeline_proxy::server::Proxy;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

// ------------------------------------------------------------------ recorder

#[derive(Clone, Debug)]
enum Ev {
    Started(RequestStarted),
    Obs(Observation),
}

struct Rec {
    events: Mutex<Vec<Ev>>,
    start_delay: Duration,
    verdict: StartVerdict,
}

impl Rec {
    fn new() -> Arc<Rec> {
        Arc::new(Rec {
            events: Mutex::new(vec![]),
            start_delay: Duration::ZERO,
            verdict: StartVerdict::Proceed,
        })
    }
    fn delayed(d: Duration) -> Arc<Rec> {
        Arc::new(Rec {
            events: Mutex::new(vec![]),
            start_delay: d,
            verdict: StartVerdict::Proceed,
        })
    }
    fn refusing() -> Arc<Rec> {
        Arc::new(Rec {
            events: Mutex::new(vec![]),
            start_delay: Duration::ZERO,
            verdict: StartVerdict::Refuse,
        })
    }
    fn all(&self) -> Vec<Ev> {
        self.events.lock().unwrap().clone()
    }
    fn completed(&self) -> Vec<Completed> {
        self.all()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Obs(Observation::Completed(c)) => Some(c),
                _ => None,
            })
            .collect()
    }
    /// The single completion, waiting for it (aborted streams complete a moment
    /// after the client sees the failure).
    async fn the_completion(&self) -> Completed {
        for _ in 0..200 {
            let c = self.completed();
            if c.len() == 1 {
                return c.into_iter().next().unwrap();
            }
            assert!(c.len() <= 1, "more than one completion: {c:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no completion: {:?}", self.all());
    }
    fn debug(&self) -> String {
        format!("{:?}", self.all())
    }
}

/// The harness's own `initialize` (session setup, id 0) is not what these
/// tests observe; it is left out of the record.
fn is_setup(m: Method, id: &lodeline_proxy::mcp::RequestId) -> bool {
    m == Method::Initialize && id.raw() == "0"
}

impl ObservationSink for Rec {
    fn request_started<'a>(&'a self, s: &'a RequestStarted) -> SinkFuture<'a, StartVerdict> {
        Box::pin(async move {
            if is_setup(s.method, &s.request_id) {
                return StartVerdict::Proceed;
            }
            self.events.lock().unwrap().push(Ev::Started(s.clone()));
            if !self.start_delay.is_zero() {
                tokio::time::sleep(self.start_delay).await;
            }
            self.verdict
        })
    }
    fn observe(&self, o: Observation) {
        if matches!(&o, Observation::Completed(c) if is_setup(c.method, &c.request_id)) {
            return;
        }
        self.events.lock().unwrap().push(Ev::Obs(o));
    }
}

// --------------------------------------------------------------------- proxy

struct Sx {
    addr: SocketAddr,
    registry: Arc<CancelRegistry>,
    handle: TableHandle,
    /// The proxy session of `tok-a` on `/mcp/a` (T-12b2), when the upstream
    /// accepted the harness's initialize.
    sid: Option<String>,
    stop: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

impl Drop for Sx {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(j) = &self.join {
            j.abort();
        }
    }
}

async fn start(up: &Up, limits: Limits, sink: Option<Arc<dyn ObservationSink>>) -> Sx {
    let t = table(&[R::new("a", up.url("/up"), &[("pa", "tok-a")])], &limits);
    start_table(t, limits, sink).await
}

async fn start_table(
    t: lodeline_proxy::route::RouteTable,
    limits: Limits,
    sink: Option<Arc<dyn ObservationSink>>,
) -> Sx {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = TableHandle::new();
    handle.set(Some(t));
    let swap = handle.clone();
    let mut proxy = Proxy::new(limits, handle, Arc::new(SystemResolver));
    if let Some(s) = sink {
        proxy = proxy.with_sink(s, lodeline_proxy::inventory::CursorHasher::new().unwrap());
    }
    let registry = proxy.cancel_registry();
    let (stop, rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let _ = proxy
            .serve(listener, None, async {
                let _ = rx.await;
            })
            .await;
    });
    let init = send_raw(
        addr,
        &request_bytes(addr, Some("tok-a"), &[], initialize_body("0").as_bytes()),
    )
    .await;
    Sx {
        addr,
        registry,
        handle: swap,
        sid: init.header("mcp-session-id").map(str::to_string),
        stop: Some(stop),
        join: Some(join),
    }
}

fn request_bytes(
    addr: SocketAddr,
    token: Option<&str>,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut r = format!("POST /mcp/a HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        r += &format!("Authorization: Bearer {t}\r\n");
    }
    r += "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n";
    for (k, v) in extra {
        r += &format!("{k}: {v}\r\n");
    }
    r += &format!("Content-Length: {}\r\n\r\n", body.len());
    let mut out = r.into_bytes();
    out.extend_from_slice(body);
    out
}

impl Sx {
    /// `extra` plus this harness's session, unless `extra` names its own or
    /// `body` is an initialize (which never carries one).
    fn with_session<'a>(
        &'a self,
        extra: &[(&'a str, &'a str)],
        body: &str,
    ) -> Vec<(&'a str, &'a str)> {
        let mut v = extra.to_vec();
        if let Some(sid) = &self.sid {
            if initialize_id(body.as_bytes()).is_none()
                && !extra
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id"))
            {
                v.push(("Mcp-Session-Id", sid));
            }
        }
        v
    }

    async fn post_with(&self, extra: &[(&str, &str)], body: &str) -> Raw {
        send_raw(
            self.addr,
            &request_bytes(
                self.addr,
                Some("tok-a"),
                &self.with_session(extra, body),
                body.as_bytes(),
            ),
        )
        .await
    }
    async fn post(&self, body: &str) -> Raw {
        self.post_with(&[("MCP-Protocol-Version", "2025-11-25")], body)
            .await
    }
    /// Start a POST without waiting for the response.
    fn spawn_post(&self, body: &str) -> JoinHandle<Raw> {
        let (addr, bytes) = (
            self.addr,
            request_bytes(
                self.addr,
                Some("tok-a"),
                &self.with_session(&[("MCP-Protocol-Version", "2025-11-25")], body),
                body.as_bytes(),
            ),
        );
        tokio::spawn(async move { send_raw(addr, &bytes).await })
    }
}

fn call(id: &str, name: &str, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#
    )
}

fn ping(id: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping"}}"#)
}

fn cancel(target: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{target},"reason":"CANARY-REASON"}}}}"#
    )
}

fn is_cancel(s: &Seen) -> bool {
    String::from_utf8_lossy(&s.body).contains("notifications/cancelled")
}

fn rpc(b: &[u8]) -> serde_json::Value {
    serde_json::from_slice(b).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(b)))
}

// ------------------------------------------------------------ refusals (§5)

/// Support-matrix §5 oracle rows that the relay answers itself. Upstream is
/// never contacted, and the observation says why.
#[tokio::test]
async fn refusals_do_not_reach_upstream() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;

    // JSON-RPC batch (removed in 2025-11-25)
    let r = px
        .post(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#)
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.header("content-type"), Some("application/json"));
    let v = rpc(&r.body());
    assert_eq!(v["error"]["code"], -32600);
    assert!(v["id"].is_null());
    assert!(v["error"].get("data").is_none());

    // not JSON / not JSON-RPC
    let r = px.post("not json").await;
    assert_eq!(
        (r.status, rpc(&r.body())["error"]["code"].clone()),
        (400, (-32700).into())
    );
    let r = px.post("{}").await;
    assert_eq!(
        (r.status, rpc(&r.body())["error"]["code"].clone()),
        (400, (-32600).into())
    );

    // tasks/*
    for m in ["tasks/get", "tasks/result", "tasks/list", "tasks/cancel"] {
        let r = px
            .post(&format!(r#"{{"jsonrpc":"2.0","id":"t1","method":"{m}"}}"#))
            .await;
        assert_eq!(r.status, 200, "{m}");
        let v = rpc(&r.body());
        assert_eq!(v["error"]["code"], -32601);
        assert_eq!(v["error"]["message"], "Method not found");
        assert_eq!(v["id"], "t1");
        assert_eq!(v.as_object().unwrap().len(), 3);
    }

    // resources/subscribe, unsubscribe
    let r = px
        .post(r#"{"jsonrpc":"2.0","id":4,"method":"resources/subscribe","params":{"uri":"x"}}"#)
        .await;
    assert_eq!(
        (r.status, rpc(&r.body())["error"]["code"].clone()),
        (200, (-32601).into())
    );

    // tools/call with no usable name
    let r = px
        .post(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"arguments":{}}}"#)
        .await;
    let v = rpc(&r.body());
    assert_eq!(
        (r.status, v["error"]["code"].clone(), v["id"].clone()),
        (200, (-32602).into(), 5.into())
    );
    assert_eq!(v["error"]["message"], "Invalid params");

    // modern-era requests: 400 with an EMPTY body
    for (extra, body) in [
        (vec![], r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#.to_string()),
        (
            vec![],
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#.to_string(),
        ),
        (vec![("MCP-Protocol-Version", "2026-07-28")], ping("1")),
        (vec![("MCP-Protocol-Version", "bogus")], "garbage that is not even JSON".to_string()),
        // known legacy value after initialize
        (vec![("MCP-Protocol-Version", "2025-06-18")], ping("1")),
        (vec![("MCP-Protocol-Version", "2025-03-26")], call("2", "x", "{}")),
    ] {
        let r = px.post_with(&extra, &body).await;
        assert_eq!(r.status, 400, "{extra:?} {body}");
        assert!(r.body().is_empty(), "{extra:?} {body}");
    }

    assert_eq!(up.count(), 0, "nothing reached upstream");

    // the observations: one Refused per refusal, never a Started or Completed
    let all = rec.all();
    assert!(
        all.iter()
            .all(|e| matches!(e, Ev::Obs(Observation::Refused(_)))),
        "{all:?}"
    );
    let kinds: Vec<RefusalKind> = all
        .iter()
        .filter_map(|e| match e {
            Ev::Obs(Observation::Refused(r)) => Some(r.reason),
            _ => None,
        })
        .collect();
    use RefusalKind::*;
    assert_eq!(
        kinds,
        vec![
            Batch,
            Parse,
            InvalidRequest,
            TasksMethod,
            TasksMethod,
            TasksMethod,
            TasksMethod,
            ResourcesSubscription,
            ToolNameMalformed,
            ModernRequest,
            ModernRequest,
            ModernRequest,
            ModernRequest,
            VersionHeader,
            VersionHeader
        ]
    );
    // method/tool facets: the audit vocabulary only
    let by_kind = |k: RefusalKind| {
        all.iter()
            .find_map(|e| match e {
                Ev::Obs(Observation::Refused(r)) if r.reason == k => Some(r.clone()),
                _ => None,
            })
            .unwrap()
    };
    let t = by_kind(ToolNameMalformed);
    assert_eq!(
        (t.method, t.tool),
        (Method::ToolsCall, ToolField::Malformed)
    );
    assert_eq!(t.request_id.unwrap().raw(), "5");
    assert_eq!(t.http_status, 200);
    assert_eq!(by_kind(TasksMethod).method, Method::Unknown);
    assert_eq!(by_kind(ModernRequest).method, Method::Unknown);
    assert_eq!(by_kind(Batch).http_status, 400);
}

/// Owner decision Q10 (2026-11-28): the batch refusal is the contract. HTTP 400,
/// a JSON-RPC `-32600` "Invalid Request" with a null id (the id inside the batch
/// is not echoed) and no `data`, and the upstream is never called.
#[tokio::test]
async fn batch_refusal_is_a_fixed_invalid_request() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    for body in [
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#,
    ] {
        let r = px.post(body).await;
        assert_eq!(r.status, 400, "{body}");
        assert_eq!(r.header("content-type"), Some("application/json"));
        assert_eq!(
            rpc(&r.body()),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32600, "message": "Invalid Request"}
            }),
            "{body}"
        );
    }
    assert_eq!(up.count(), 0, "nothing reached upstream");
    let kinds: Vec<RefusalKind> = rec
        .all()
        .iter()
        .map(|e| match e {
            Ev::Obs(Observation::Refused(r)) => r.reason,
            other => panic!("not a refusal: {other:?}"),
        })
        .collect();
    assert_eq!(kinds, vec![RefusalKind::Batch, RefusalKind::Batch]);
}

/// Owner decision Q10 (2026-11-28): after `initialize`, a missing or legacy
/// `MCP-Protocol-Version` is HTTP 400 with an empty body, and the upstream is
/// never called. The observation is one `VersionHeader` refusal, which the sink
/// stores as `protocol_error`/`not_sent` without a reason (see
/// `invocation_sink::tests::a_version_header_refusal_is_stored_as_protocol_error_not_sent_without_a_reason`).
#[tokio::test]
async fn missing_or_legacy_version_header_after_initialize_is_an_empty_400() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    assert!(px.sid.is_some(), "the harness session is established");
    let sent_by_setup = up.count();
    let cases: [(Vec<(&str, &str)>, String); 5] = [
        // header missing
        (vec![], ping("1")),
        (vec![], call("2", "x", "{}")),
        // known legacy values
        (vec![("MCP-Protocol-Version", "2025-06-18")], ping("3")),
        (
            vec![("MCP-Protocol-Version", "2025-03-26")],
            call("4", "x", "{}"),
        ),
        (vec![("MCP-Protocol-Version", "2025-06-18")], cancel("9")),
    ];
    for (extra, body) in &cases {
        let r = px.post_with(extra, body).await;
        assert_eq!(r.status, 400, "{extra:?} {body}");
        assert!(r.body().is_empty(), "{extra:?} {body}");
    }
    assert_eq!(up.count(), sent_by_setup, "nothing reached upstream");
    let all = rec.all();
    assert!(
        all.iter()
            .all(|e| matches!(e, Ev::Obs(Observation::Refused(r)) if r.reason == RefusalKind::VersionHeader && r.http_status == 400)),
        "{all:?}"
    );
    assert_eq!(all.len(), cases.len(), "{all:?}");
}

/// A client JSON-RPC notification that must be refused has nobody to answer by
/// id: HTTP 400 with a null-id error.
#[tokio::test]
async fn refused_notifications_get_a_null_id_error() {
    let up = ok_upstream().await;
    let px = start(&up, limits(), None).await;
    let r = px.post(r#"{"jsonrpc":"2.0","method":"tasks/get"}"#).await;
    assert_eq!(r.status, 400);
    assert!(rpc(&r.body())["id"].is_null());
    assert_eq!(up.count(), 0);
}

/// Slices S2 and S3 add the value 2026-07-28 and the route field `era` but no
/// modern path: a route that never set `era` answers every modern marker with
/// the empty 400 and records the start with method and protocol_version unknown.
#[tokio::test]
async fn a_route_without_era_still_answers_a_modern_request_with_the_empty_400() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let before = up.count();
    let r = px
        .post_with(
            &[("MCP-Protocol-Version", "2026-07-28")],
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
        )
        .await;
    assert_eq!(r.status, 400);
    assert!(r.body().is_empty());
    assert_eq!(up.count(), before, "nothing reached upstream");
    let all = rec.all();
    assert!(
        all.iter().any(|e| matches!(
            e,
            Ev::Obs(Observation::Refused(r)) if r.reason == RefusalKind::ModernRequest
                && r.method == Method::Unknown
        )),
        "{all:?}"
    );
}

/// Authentication comes first: an unauthenticated modern request is a plain 401.
#[tokio::test]
async fn unauthenticated_modern_request_is_401() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let r = send_raw(
        px.addr,
        &request_bytes(
            px.addr,
            None,
            &[("MCP-Protocol-Version", "2026-07-28")],
            br#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#,
        ),
    )
    .await;
    assert_eq!(r.status, 401);
    assert!(
        rec.all().is_empty(),
        "no event for an unauthenticated request"
    );
    assert_eq!(up.count(), 0);
}

/// Support-matrix §1: a client initialize that PROPOSES 2025-06-18 is forwarded
/// as is (the version is judged on the upstream's answer), with or without a
/// version header; a legacy header on initialize is tolerated.
#[tokio::test]
async fn initialize_proposing_a_legacy_version_is_forwarded() {
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}"#;
    // The handler sees every initialize (the harness's own, id 0, first).
    let up = Up::start_raw(|s: &Seen| {
        full(
            200,
            "application/json",
            &init_result(&initialize_id(&s.body).expect("an initialize")),
        )
    })
    .await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    for extra in [vec![], vec![("MCP-Protocol-Version", "2025-06-18")]] {
        let r = px.post_with(&extra, init).await;
        assert_eq!(r.status, 200, "{extra:?}");
        assert_eq!(up.last().body, init.as_bytes());
        assert!(
            r.has("mcp-session-id"),
            "a supported answer opens a session"
        );
    }
    assert_eq!(up.count(), 3);
    let c = rec.completed();
    assert_eq!(c.len(), 2);
    assert!(c
        .iter()
        .all(|c| c.method == Method::Initialize && c.outcome == Outcome::Success));
}

/// Things the relay forwards untouched and does not observe as calls.
#[tokio::test]
async fn notifications_and_client_responses_are_relayed_without_events() {
    let up = Up::start(|_| full(202, "application/json", b"")).await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    for body in [
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":2}}"#,
        // client answers to sampling / elicitation / roots
        r#"{"jsonrpc":"2.0","id":"srv-1","result":{"role":"assistant","content":{"type":"text","text":"hi"}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"error":{"code":-1,"message":"declined"}}"#,
    ] {
        let r = px.post(body).await;
        assert_eq!(r.status, 202, "{body}");
        assert_eq!(up.last().body, body.as_bytes());
    }
    assert_eq!(up.count(), 4);
    assert!(rec.all().is_empty(), "{:?}", rec.all());
}

// ------------------------------------------------------- bytes are unchanged

fn awkward_call() -> Vec<u8> {
    br#"{ "jsonrpc" : "2.0","id":"x-1" ,"method":"tools/call","params":{"name":"echo","arguments":{"k":"v","k":2,"nested":[[[1]]]},"_meta":{"progressToken":"t"},"future":{"a":null}},"zzz_unknown":[1,2,3]}"#.to_vec()
}

/// Forwarded request bytes and relayed response bytes are identical whether no
/// sink is installed or a recording sink observes the call (D-01 relay-first).
#[tokio::test]
async fn bytes_are_unchanged_with_and_without_a_sink() {
    let resp = br#"{"jsonrpc":"2.0","id":"x-1","result":{"content":[{"type":"text","text":"h"}],"isError":false,"future_field":{"a":null}}}  "#.to_vec();
    let req = awkward_call();
    for with_sink in [false, true] {
        let r2 = resp.clone();
        let up = Up::start(move |_| full(200, "application/json", &r2)).await;
        let rec = Rec::new();
        let px = start(
            &up,
            limits(),
            with_sink.then(|| rec.clone() as Arc<dyn ObservationSink>),
        )
        .await;
        let r = px
            .post_with(
                &[("MCP-Protocol-Version", "2025-11-25")],
                std::str::from_utf8(&req).unwrap(),
            )
            .await;
        assert_eq!(r.status, 200);
        assert_eq!(up.last().body, req, "request bytes, sink={with_sink}");
        assert_eq!(r.body(), resp, "response bytes, sink={with_sink}");
        if with_sink {
            let c = rec.the_completion().await;
            assert_eq!(c.outcome, Outcome::Success);
            assert_eq!(c.response_bytes, resp.len() as u64);
        }
    }
}

/// SSE: chunk boundaries and bytes survive while the tracker watches, and the
/// first event is flushed before the stream ends.
#[tokio::test]
async fn sse_bytes_and_boundaries_survive_observation() {
    let (tx, reply) = sse_stream();
    let slot = Mutex::new(Some(reply));
    let up = Up::start(move |_| slot.lock().unwrap().take().expect("one call")).await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;

    let mut s = TcpStream::connect(px.addr).await.unwrap();
    use tokio::io::AsyncWriteExt;
    let body = call("9", "slow", "{}");
    s.write_all(&request_bytes(
        px.addr,
        Some("tok-a"),
        &px.with_session(&[("MCP-Protocol-Version", "2025-11-25")], &body),
        body.as_bytes(),
    ))
    .await
    .unwrap();
    let chunks: Vec<&[u8]> = vec![
        b"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\r\n\r\n",
        b"data: {\"jsonrpc\":\"2.0\",\"id\":9,\"res",
        b"ult\":{\"content\":[],\"isError\":false}}\n\n",
    ];
    let mut buf = Vec::new();
    tx.send(Bytes::from_static(chunks[0])).await.unwrap();
    assert!(
        read_until(
            &mut s,
            &mut buf,
            b"\"progress\":1}}\r\n\r\n",
            Duration::from_secs(5)
        )
        .await
    );
    assert!(
        rec.completed().is_empty(),
        "not complete while the stream is open"
    );
    for c in &chunks[1..] {
        tx.send(Bytes::from_static(c)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    drop(tx);
    assert!(read_until(&mut s, &mut buf, b"0\r\n\r\n", Duration::from_secs(5)).await);
    let r = parse_response(buf);
    let (got, complete) = r.chunks();
    assert!(complete);
    assert_eq!(got, chunks.iter().map(|c| c.to_vec()).collect::<Vec<_>>());
    let c = rec.the_completion().await;
    assert_eq!((c.outcome, c.delivery), (Outcome::Success, Delivery::Sent));
}

// ------------------------------------------------------------ outcome classes

async fn outcome_for(
    up_reply: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    body: String,
) -> (Raw, Completed) {
    let up = Up::start(up_reply).await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let r = px.post(&body).await;
    let c = rec.the_completion().await;
    (r, c)
}

#[tokio::test]
async fn json_outcomes() {
    // success
    let (r, c) = outcome_for(
        |_| {
            full(
                200,
                "application/json",
                br#"{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":false}}"#,
            )
        },
        call("1", "t", "{}"),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        (c.outcome, c.delivery, c.cause, c.http_status),
        (Outcome::Success, Delivery::Sent, Cause::None, Some(200))
    );
    assert_eq!(c.method, Method::ToolsCall);
    assert_eq!(c.call.route_id, "a");
    assert_eq!(c.call.principal_id, "pa");
    assert!(!c.cancel_requested);

    // tool error
    let (_, c) = outcome_for(
        |_| full(200, "application/json", br#"{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"CANARY-RESULT"}]}}"#),
        call("1", "t", "{}"),
    )
    .await;
    assert_eq!(c.outcome, Outcome::ToolError);

    // JSON-RPC error
    let (_, c) = outcome_for(
        |_| {
            full(
                200,
                "application/json",
                br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"CANARY-ERR"}}"#,
            )
        },
        call("1", "t", "{}"),
    )
    .await;
    assert_eq!(
        (c.outcome, c.delivery),
        (Outcome::JsonRpcError, Delivery::Sent)
    );

    // HTTP failure without a JSON-RPC body
    let (r, c) = outcome_for(|_| full(500, "text/plain", b"boom"), call("1", "t", "{}")).await;
    assert_eq!(r.status, 500, "status still passes through");
    assert_eq!(
        (c.outcome, c.cause),
        (Outcome::TransportFailure, Cause::UpstreamStatus(500))
    );

    // accepted, nothing came back (202, empty): unknown, never success
    let (_, c) = outcome_for(|_| full(202, "application/json", b""), call("1", "t", "{}")).await;
    assert_eq!(
        (c.outcome, c.delivery, c.cause),
        (
            Outcome::Unknown,
            Delivery::Sent,
            Cause::StreamClosedWithoutResponse
        )
    );

    // upstream 401: mapped to the fixed error, audited unknown/sent
    let (r, c) = outcome_for(|_| full(401, "text/plain", b"no"), call("1", "t", "{}")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        (c.outcome, c.delivery, c.cause),
        (
            Outcome::Unknown,
            Delivery::Sent,
            Cause::UpstreamAuthRejected
        )
    );

    // redirect
    let (r, c) = outcome_for(
        |_| Reply::Full {
            status: 302,
            headers: vec![("location".into(), "http://elsewhere/".into())],
            body: vec![],
        },
        call("1", "t", "{}"),
    )
    .await;
    assert_eq!(r.status, 502);
    assert_eq!(c.cause, Cause::UpstreamRedirect);

    // content-encoded: relayed, never decoded, unobservable
    let gz = b"\x1f\x8b\x08\x00 not really gzip {\"id\":1,\"result\":{}}".to_vec();
    let g2 = gz.clone();
    let (r, c) = outcome_for(
        move |_| Reply::Full {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("content-encoding".into(), "gzip".into()),
            ],
            body: g2.clone(),
        },
        call("1", "t", "{}"),
    )
    .await;
    assert_eq!(r.body(), gz);
    assert_eq!(
        (c.outcome, c.cause),
        (Outcome::Unknown, Cause::Unobservable)
    );
}

/// PX-015: the connection is lost after the request went out. Unknown, sent or
/// unknown delivery, never retried.
#[tokio::test]
async fn lost_response_is_unknown_and_not_retried() {
    let up = Up::start(|_| Reply::Drop).await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let r = px.post(&call("1", "t", "{}")).await;
    assert_eq!(r.status, 502);
    let c = rec.the_completion().await;
    assert_eq!(
        (c.outcome, c.delivery, c.cause),
        (Outcome::Unknown, Delivery::Unknown, Cause::SendFailed)
    );
    // sent once, on the pooled initialize connection or a new one, never again
    assert_eq!(up.count(), 1);
}

/// Upstream unreachable: nothing was sent.
#[tokio::test]
async fn unreachable_upstream_is_not_sent() {
    let up = ok_upstream().await;
    let l = limits();
    let t = table(&[R::new("a", up.url("/up"), &[("pa", "tok-a")])], &l);
    drop(up); // the port now refuses connections
    tokio::time::sleep(Duration::from_millis(100)).await;
    let rec = Rec::new();
    let px = start_table(t, l, Some(rec.clone())).await;
    // No session can exist; an initialize reaches the connect step on its own.
    let r = px.post(&initialize_body("1")).await;
    assert_eq!(r.status, 502);
    let c = rec.the_completion().await;
    assert_eq!(
        (c.method, c.outcome, c.delivery, c.cause),
        (
            Method::Initialize,
            Outcome::TransportFailure,
            Delivery::NotSent,
            Cause::ConnectFailed
        )
    );
}

#[tokio::test]
async fn sse_outcomes() {
    let events = |last: &'static str| {
        move |_: &Seen| {
            let body = format!(
                "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{}}}}\n\ndata: {{\"jsonrpc\":\"2.0\",\"id\":\"sampling-1\",\"method\":\"sampling/createMessage\",\"params\":{{}}}}\n\n{last}"
            );
            Reply::Full {
                status: 200,
                headers: vec![("content-type".into(), "text/event-stream".into())],
                body: body.into_bytes(),
            }
        }
    };
    for (last, outcome, cause) in [
        (
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n",
            Outcome::Success,
            Cause::None,
        ),
        (
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"isError\":true}}\n\n",
            Outcome::ToolError,
            Cause::None,
        ),
        (
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"error\":{\"code\":-1,\"message\":\"m\"}}\n\n",
            Outcome::JsonRpcError,
            Cause::None,
        ),
        // upstream closes without the response event
        ("", Outcome::Unknown, Cause::StreamClosedWithoutResponse),
        // a response for some other id does not count
        (
            "data: {\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{}}\n\n",
            Outcome::Unknown,
            Cause::ResponseIdMismatch,
        ),
        // response event cut off before its blank line
        (
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n",
            Outcome::Unknown,
            Cause::StreamClosedWithoutResponse,
        ),
    ] {
        let (r, c) = outcome_for(events(last), call("7", "t", "{}")).await;
        assert_eq!(r.status, 200);
        assert!(
            r.text().contains("notifications/progress"),
            "stream relayed"
        );
        assert_eq!(
            (c.outcome, c.cause, c.delivery),
            (outcome, cause, Delivery::Sent),
            "{last:?}"
        );
    }
}

/// An upstream stream that dies mid-event: the client sees a truncated
/// response; the call is unknown, not failed and not successful.
#[tokio::test]
async fn aborted_sse_is_unknown() {
    let (tx, reply) = sse_stream();
    let slot = Mutex::new(Some(reply));
    let up = Up::start(move |_| slot.lock().unwrap().take().unwrap()).await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let h = px.spawn_post(&call("3", "t", "{}"));
    tx.send(Bytes::from_static(
        b"data: {\"jsonrpc\":\"2.0\",\"id\":3,\"res",
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(tx); // upstream ends the stream with a partial event
    let _ = h.await;
    let c = rec.the_completion().await;
    assert_eq!((c.outcome, c.delivery), (Outcome::Unknown, Delivery::Sent));
}

#[tokio::test]
async fn oversized_request_is_refused_with_an_observation() {
    let up = ok_upstream().await;
    let mut l = limits();
    l.max_request_body_bytes = 256;
    let rec = Rec::new();
    let px = start(&up, l, Some(rec.clone())).await;
    let r = px
        .post(&call("1", "t", &format!("\"{}\"", "x".repeat(400))))
        .await;
    assert_eq!(r.status, 413);
    assert_eq!(up.count(), 0);
    match rec.all().as_slice() {
        [Ev::Obs(Observation::Refused(x))] => {
            assert_eq!(
                (x.reason, x.http_status),
                (RefusalKind::RequestTooLarge, 413)
            );
        }
        o => panic!("{o:?}"),
    }
}

// --------------------------------------------------- the observation contents

/// Nothing from arguments, results, errors, headers, tokens, cursors or cancel
/// reasons is in any observation; `Debug` prints no tool name or definition.
#[tokio::test]
async fn observations_carry_no_content() {
    let up = Up::start(|s: &Seen| {
        let b = String::from_utf8_lossy(&s.body);
        if b.contains("tools/list") {
            full(
                200,
                "application/json",
                br#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo","description":"CANARY-DESC","inputSchema":{"type":"object"}}],"nextCursor":"CANARY-NEXT"}}"#,
            )
        } else if b.contains("fails") {
            full(200, "application/json", br#"{"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"CANARY-ERRMSG","data":"CANARY-ERRDATA"}}"#)
        } else {
            full(200, "application/json", br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"CANARY-RESULT"}],"isError":false}}"#)
        }
    })
    .await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let extra = [
        ("MCP-Protocol-Version", "2025-11-25"),
        ("Cookie", "sid=CANARY-COOKIE"),
        ("X-Custom", "CANARY-HEADER"),
        ("Origin-Secret", "CANARY-ORIGIN"),
    ];
    let r = px
        .post_with(
            &extra,
            &call("1", "echo", r#"{"secret":"CANARY-ARG","n":[1,2]}"#),
        )
        .await;
    assert_eq!(r.status, 200);
    let r = px
        .post_with(
            &extra,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"CANARY-CURSOR","_meta":{"k":"CANARY-META"}}}"#,
        )
        .await;
    assert_eq!(r.status, 200);
    let r = px
        .post_with(&extra, &call("3", "fails", r#"{"x":"CANARY-ARG2"}"#))
        .await;
    assert_eq!(r.status, 200);
    // a cancel for an unknown request (reason must not appear anywhere)
    let r = px.post_with(&extra, &cancel("99")).await;
    assert_eq!(r.status, 202);
    // a refusal carrying content
    px.post_with(
        &extra,
        r#"{"jsonrpc":"2.0","id":4,"method":"tasks/get","params":{"taskId":"CANARY-TASK"}}"#,
    )
    .await;
    // a malformed tool name carrying content
    px.post_with(&extra, r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":7,"arguments":{"a":"CANARY-ARG3"}}}"#).await;
    // a body with canaries that is not JSON at all
    px.post_with(&extra, "CANARY-GARBAGE").await;
    // an unknown method must not be echoed
    px.post_with(
        &extra,
        r#"{"jsonrpc":"2.0","id":6,"method":"vendor/CANARY-METHOD"}"#,
    )
    .await;

    // wait for all completions (4 forwarded requests: echo, list, fails, vendor)
    for _ in 0..100 {
        if rec.completed().len() == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rec.completed().len(), 4);

    let dump = rec.debug();
    assert!(dump.len() > 500, "the dump is non-trivial: {dump}");
    for canary in [
        "CANARY",
        "tok-a",
        "Bearer",
        "sid=",
        "UPSTREAM-SECRET",
        "echo",
        "fails",
        "description",
        "inputSchema",
    ] {
        assert!(
            !dump.contains(canary),
            "{canary} leaked into observations:\n{dump}"
        );
    }

    // The explicit data path the producer uses is intact:
    let started: Vec<_> = rec
        .all()
        .into_iter()
        .filter_map(|e| match e {
            Ev::Started(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(started.len(), 4);
    match &started[0].tool {
        ToolField::Name(n) => assert_eq!(n.as_str(), "echo"),
        o => panic!("{o:?}"),
    }
    assert!(started[1].list_cursor.is_some() && started[1].method == Method::ToolsList);
    assert_eq!(started[3].method, Method::Unknown);
    let list = rec
        .completed()
        .into_iter()
        .find(|c| c.method == Method::ToolsList)
        .unwrap();
    match list.tool_list.unwrap() {
        ToolListCapture::Page(p) => {
            assert_eq!(p.tools[0].name.as_str(), "echo");
            assert!(
                p.tools[0].definition.contains("CANARY-DESC"),
                "T-13 gets the definition"
            );
            assert_eq!(p.next_cursor.unwrap().as_str(), "CANARY-NEXT");
        }
        o => panic!("{o:?}"),
    }
    // the cancel matched nothing: a counter, not an event
    assert!(!rec
        .all()
        .iter()
        .any(|e| matches!(e, Ev::Obs(Observation::Cancel(_)))));
}

/// The ordering contract of the seam: start, (cancel), completion.
#[tokio::test]
async fn started_precedes_completion() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    px.post(&ping("1")).await;
    rec.the_completion().await;
    let all = rec.all();
    assert!(matches!(all[0], Ev::Started(_)));
    assert!(matches!(all[1], Ev::Obs(Observation::Completed(_))));
    assert_eq!(all.len(), 2);
}

/// `StartVerdict::Refuse` (spool full): fixed 503, upstream untouched, no
/// completion for the call.
#[tokio::test]
async fn start_refusal_blocks_dispatch() {
    let up = ok_upstream().await;
    let rec = Rec::refusing();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let r = px.post(&call("1", "t", "{}")).await;
    assert_eq!(r.status, 503);
    assert_eq!(r.text(), "{\"error\":\"audit_unavailable\"}");
    assert_eq!(up.count(), 0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(rec.completed().is_empty());
}

// -------------------------------------------------------- tools/list capture

#[tokio::test]
async fn tools_list_pages_are_exposed_to_the_seam() {
    let up = Up::start(|s: &Seen| {
        let b = String::from_utf8_lossy(&s.body);
        if b.contains("p2") {
            full(200, "application/json", br#"{"jsonrpc":"2.0","id":"p2","result":{"tools":[{"name":"c"}]}}"#)
        } else {
            full(200, "application/json", br#"{"jsonrpc":"2.0","id":"p1","result":{"tools":[{"name":"a","inputSchema":{}},{"name":"b"}],"nextCursor":"2"}}"#)
        }
    })
    .await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    px.post(r#"{"jsonrpc":"2.0","id":"p1","method":"tools/list"}"#)
        .await;
    px.post(r#"{"jsonrpc":"2.0","id":"p2","method":"tools/list","params":{"cursor":"2"}}"#)
        .await;
    let c = rec.completed();
    assert_eq!(c.len(), 2);
    let pages: Vec<_> = c
        .iter()
        .map(|c| match c.tool_list.clone().unwrap() {
            ToolListCapture::Page(p) => p,
            o => panic!("{o:?}"),
        })
        .collect();
    assert_eq!(pages[0].tools.len(), 2);
    assert!(pages[0].next_cursor.is_some());
    assert_eq!(pages[1].tools.len(), 1);
    assert!(pages[1].next_cursor.is_none(), "last page");
    let started: Vec<_> = rec
        .all()
        .into_iter()
        .filter_map(|e| match e {
            Ev::Started(s) => Some(s.list_cursor.is_some()),
            _ => None,
        })
        .collect();
    assert_eq!(started, vec![false, true]);
}

// ------------------------------------------------------- cancel ordering (M3)

/// An upstream for one long call: the first non-cancel request gets a stream the
/// test controls; cancel notifications get an immediate 202.
async fn holding() -> (Up, tokio::sync::mpsc::Sender<Bytes>) {
    let (tx, reply) = sse_stream();
    let slot = Mutex::new(Some(reply));
    let up = Up::start(move |s: &Seen| {
        if is_cancel(s) {
            full(202, "application/json", b"")
        } else {
            slot.lock().unwrap().take().expect("one held call")
        }
    })
    .await;
    (up, tx)
}

/// After dispatch the cancel is forwarded; a response that still arrives decides
/// the outcome; `cancel_requested` is set.
#[tokio::test]
async fn cancel_after_dispatch_is_forwarded() {
    let (up, tx) = holding().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let call_h = px.spawn_post(&call("5", "slow", "{}"));
    for _ in 0..100 {
        if up.count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(up.count(), 1, "dispatched");

    let r = px.post(&cancel("5")).await;
    assert_eq!(r.status, 202);
    assert_eq!(up.count(), 2, "the cancel reached upstream");
    assert!(is_cancel(&up.last()));
    assert!(
        String::from_utf8_lossy(&up.last().body).contains("\"requestId\":5"),
        "forwarded unchanged"
    );

    // upstream answers the cancelled request with an error: that outcome stands
    tx.send(Bytes::from_static(b"data: {\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":-32800,\"message\":\"cancelled\"}}\n\n")).await.unwrap();
    drop(tx);
    let r = call_h.await.unwrap();
    assert_eq!(r.status, 200);
    let c = rec.the_completion().await;
    assert_eq!(
        (c.outcome, c.cancel_requested),
        (Outcome::JsonRpcError, true)
    );

    let cancels: Vec<_> = rec
        .all()
        .into_iter()
        .filter_map(|e| match e {
            Ev::Obs(Observation::Cancel(c)) => Some(c),
            _ => None,
        })
        .collect();
    assert_eq!(cancels.len(), 1);
    assert_eq!(cancels[0].disposition, CancelDisposition::AfterDispatch);
    assert_eq!(cancels[0].target_id.raw(), "5");
    assert_eq!(cancels[0].target, c.call, "names the target call");
    // order: started, cancel, completed
    let kinds: Vec<&str> = rec
        .all()
        .iter()
        .map(|e| match e {
            Ev::Started(_) => "started",
            Ev::Obs(Observation::Cancel(_)) => "cancel",
            Ev::Obs(Observation::Completed(_)) => "completed",
            Ev::Obs(Observation::Refused(_)) => "refused",
        })
        .collect();
    assert_eq!(kinds, vec!["started", "cancel", "completed"]);
}

/// A forwarded cancel that gets no answer ends as unknown/cancel_no_response
/// after the grace, never as a timeout, and the call is not retried.
#[tokio::test]
async fn cancel_without_a_response_ends_as_cancel_no_response() {
    let (up, _tx) = holding().await; // _tx kept open: upstream never answers
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let call_h = px.spawn_post(&call("5", "slow", "{}"));
    for _ in 0..100 {
        if up.count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    px.post(&cancel("5")).await;
    let t0 = std::time::Instant::now();
    let c = rec.the_completion().await;
    assert_eq!(
        (c.outcome, c.delivery, c.cause, c.cancel_requested),
        (
            Outcome::Unknown,
            Delivery::Sent,
            Cause::CancelNoResponse,
            true
        )
    );
    assert!(t0.elapsed() < Duration::from_secs(10));
    let _ = call_h.await;
    assert_eq!(up.count(), 2, "no retry: one call, one cancel");
}

/// A cancel that arrives before the request: held for a short window, not
/// forwarded; the request, when it comes, is never dispatched.
#[tokio::test]
async fn cancel_before_the_request_arrives_prevents_dispatch() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;

    let r = px.post(&cancel("5")).await;
    assert_eq!(r.status, 202);
    assert_eq!(up.count(), 0, "a held cancel is not forwarded");

    let r = px.post(&call("5", "t", "{}")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("text/event-stream"));
    assert!(
        r.body().is_empty(),
        "an event-less stream, no JSON-RPC response"
    );
    assert_eq!(up.count(), 0, "never dispatched");

    let c = rec.the_completion().await;
    assert_eq!(
        (c.outcome, c.delivery, c.cause),
        (
            Outcome::Unknown,
            Delivery::NotSent,
            Cause::CancelledBeforeDispatch
        )
    );
    let kinds: Vec<&str> = rec
        .all()
        .iter()
        .map(|e| match e {
            Ev::Started(_) => "started",
            Ev::Obs(Observation::Cancel(c)) => {
                assert_eq!(c.disposition, CancelDisposition::BeforeDispatch);
                "cancel"
            }
            Ev::Obs(Observation::Completed(_)) => "completed",
            Ev::Obs(Observation::Refused(_)) => "refused",
        })
        .collect();
    assert_eq!(kinds, vec!["started", "cancel", "completed"]);
}

/// The race: the cancel lands while the start observation is still pending (the
/// request is registered but not dispatched). One winner: no dispatch.
#[tokio::test]
async fn cancel_during_start_observation_wins() {
    let up = ok_upstream().await;
    let rec = Rec::delayed(Duration::from_millis(600));
    let px = start(&up, limits(), Some(rec.clone())).await;
    let h = px.spawn_post(&call("8", "t", "{}"));
    tokio::time::sleep(Duration::from_millis(200)).await; // inside the delay
    let r = px.post(&cancel("8")).await;
    assert_eq!(r.status, 202);
    let r = h.await.unwrap();
    assert_eq!(r.header("content-type"), Some("text/event-stream"));
    assert_eq!(up.count(), 0, "not dispatched, cancel not forwarded");
    let c = rec.the_completion().await;
    assert_eq!(c.cause, Cause::CancelledBeforeDispatch);
}

/// Exact JSON equality, principal/route scoping: a cancel for another id (type
/// or value) leaves the request alone.
#[tokio::test]
async fn cancel_matches_exact_ids_only() {
    let up = Up::start(|_| {
        full(
            200,
            "application/json",
            br#"{"jsonrpc":"2.0","id":5,"result":{}}"#,
        )
    })
    .await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    // "5" (string) and 5.0 and 6 are not 5
    for t in ["\"5\"", "5.0", "6"] {
        assert_eq!(px.post(&cancel(t)).await.status, 202);
    }
    let r = px.post(&call("5", "t", "{}")).await;
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(up.count(), 1, "dispatched");
    let c = rec.the_completion().await;
    assert_eq!(c.outcome, Outcome::Success);
}

/// A cancel older than the window does not affect a later request with the same
/// id; it is only counted.
#[tokio::test]
async fn expired_held_cancels_are_counted_not_applied() {
    let up = ok_upstream().await;
    let px = start(&up, limits(), None).await;
    px.post(&cancel("5")).await;
    // pretend the window passed
    let later = tokio::time::Instant::now() + Duration::from_secs(60);
    assert_eq!(px.registry.unmatched_total_at(later), 1);
    let r = px.post(&call("5", "t", "{}")).await;
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(up.count(), 1);
}

/// A malformed cancel is a client error, not a hold.
#[tokio::test]
async fn malformed_cancel_is_refused() {
    let up = ok_upstream().await;
    let px = start(&up, limits(), None).await;
    let r = px
        .post(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#)
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(up.count(), 0);
}

/// M1 over HTTP: an id-less `tools/call` is refused, not relayed unobserved.
#[tokio::test]
async fn id_less_tools_call_is_refused_over_http() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let r = px
        .post(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}"#)
        .await;
    assert_eq!(r.status, 400);
    let v = rpc(&r.body());
    assert_eq!(v["error"]["code"], -32600);
    assert!(v["id"].is_null());
    assert_eq!(up.count(), 0);
    assert!(matches!(
        rec.all().as_slice(),
        [Ev::Obs(Observation::Refused(r))] if r.reason == RefusalKind::InvalidRequest
    ));
}

/// M2 over HTTP: a duplicate `_meta` hiding the modern marker is refused.
#[tokio::test]
async fn duplicate_meta_cannot_hide_a_modern_request() {
    let up = ok_upstream().await;
    let px = start(&up, limits(), None).await;
    let r = px
        .post(r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"x"},"_meta":{}}}"#)
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(up.count(), 0);
}

/// A key that differs from a known key only by case is refused like a repeated
/// key: the upstream might act on the other one.
#[tokio::test]
async fn key_case_variants_never_reach_the_upstream() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let before = up.count();
    let cases = [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","Name":"other"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"ping","Method":"tools/call"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"ping","params":{"_Meta":{}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo"},"param\u017f":{"name":"other"}}"#,
    ];
    for body in cases {
        let r = px.post(body).await;
        assert_eq!(r.status, 400, "{body}");
        assert_eq!(rpc(&r.body())["error"]["code"], -32600, "{body}");
    }
    assert_eq!(up.count(), before, "nothing reached upstream");
    let all = rec.all();
    assert_eq!(all.len(), cases.len(), "{all:?}");
    assert!(
        all.iter().all(|e| matches!(
            e,
            Ev::Obs(Observation::Refused(r)) if r.reason == RefusalKind::InvalidRequest
                && r.http_status == 400
        )),
        "{all:?}"
    );
    // an unrelated key in any case still passes
    let r = px
        .post(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","Arguments":{}}}"#)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(up.count(), before + 1);
}

/// L2: a second request with an id that is still in flight (same principal and
/// route) is refused; the first call is untouched.
#[tokio::test]
async fn duplicate_in_flight_id_is_refused() {
    let (up, tx) = holding().await;
    let rec = Rec::new();
    let px = start(&up, limits(), Some(rec.clone())).await;
    let first = px.spawn_post(&call("5", "slow", "{}"));
    for _ in 0..100 {
        if up.count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let r = px.post(&call("5", "other", "{}")).await;
    assert_eq!(r.status, 400);
    let v = rpc(&r.body());
    assert_eq!(v["error"]["code"], -32600);
    assert_eq!(v["id"], 5);
    assert_eq!(up.count(), 1, "the duplicate never reached upstream");
    tx.send(Bytes::from_static(
        b"data: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{}}\n\n",
    ))
    .await
    .unwrap();
    drop(tx);
    assert_eq!(first.await.unwrap().status, 200);
    let c = rec.the_completion().await;
    assert_eq!(c.outcome, Outcome::Success);
    let refused = rec
        .all()
        .into_iter()
        .filter(|e| matches!(e, Ev::Obs(Observation::Refused(r)) if r.reason == RefusalKind::InvalidRequest))
        .count();
    assert_eq!(refused, 1);
}

/// L4: with the default no-op sink nothing is scanned or captured, bytes are
/// identical, and cancel ordering (behaviour, not observation) still applies.
#[tokio::test]
async fn noop_sink_keeps_bytes_and_cancel_ordering() {
    let body =
        br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}],"nextCursor":"n"}}"#.to_vec();
    let b2 = body.clone();
    let up = Up::start(move |_| full(200, "application/json", &b2)).await;
    let px = start(&up, limits(), None).await;
    let r = px
        .post(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .await;
    assert_eq!(r.body(), body);

    assert_eq!(px.post(&cancel("9")).await.status, 202);
    let r = px.post(&call("9", "t", "{}")).await;
    assert_eq!(r.header("content-type"), Some("text/event-stream"));
    assert_eq!(up.count(), 1, "the cancelled call was never dispatched");
}

/// AC-15: resources, prompts, and task-augmented tool calls are relayed and audited.
#[tokio::test]
async fn support_matrix_methods_are_relayed_and_audited() {
    for (method, params, result, expected_method) in [
        (
            "resources/list",
            "{}",
            r#"{"resources":[]}"#,
            Method::Unknown,
        ),
        (
            "resources/read",
            r#"{"uri":"test://notes/intro"}"#,
            r#"{"contents":[{"uri":"test://notes/intro","text":"Hello"}]}"#,
            Method::Unknown,
        ),
        (
            "resources/templates/list",
            "{}",
            r#"{"resourceTemplates":[]}"#,
            Method::Unknown,
        ),
        ("prompts/list", "{}", r#"{"prompts":[]}"#, Method::Unknown),
        (
            "prompts/get",
            r#"{"name":"greeting"}"#,
            r#"{"messages":[{"role":"user","content":{"type":"text","text":"Hello"}}]}"#,
            Method::Unknown,
        ),
        (
            "tools/call",
            r#"{"name":"echo","arguments":{},"task":{ "ttl" : 1000 }}"#,
            r#"{"content":[{"type":"text","text":"ok"}],"isError":false}"#,
            Method::ToolsCall,
        ),
    ] {
        let request = format!(
            r#"{{ "jsonrpc": "2.0", "id": 1, "method": "{method}", "params": {params} }} "#
        );
        let response = format!(r#"{{ "jsonrpc": "2.0", "id": 1, "result": {result} }} "#);
        let upstream_response = response.clone();
        let up =
            Up::start(move |_| full(200, "application/json", upstream_response.as_bytes())).await;
        let rec = Rec::new();
        let (_secret, table) = audited_table(&up, None);
        let px = start_table(table, limits(), Some(rec.clone())).await;

        let reply = px.post(&request).await;
        assert_eq!(up.count(), 1, "{method}: upstream requests");
        assert_eq!(
            up.last().body,
            request.as_bytes(),
            "{method}: request bytes"
        );
        assert_eq!(reply.status, 200, "{method}: response status");
        assert_eq!(
            reply.body(),
            response.as_bytes(),
            "{method}: response bytes"
        );

        let completed = rec.the_completion().await;
        assert!(completed.call.audit.is_some(), "{method}: audit context");
        assert_eq!(completed.method, expected_method, "{method}: audit method");
        assert_eq!(completed.outcome, Outcome::Success, "{method}: outcome");
    }
}

// ------------------------------------------------------ caller claims (AC-04)

/// A table whose route carries a revision and a scope, so every call is
/// audited, with one principal `pa` (token `tok-a`) of the given declared kind.
/// The returned folder holds the upstream secret and must outlive the table.
fn audited_table(
    up: &Up,
    kind: Option<lodeline_proxy_api::config::ActorKind>,
) -> (tempfile::TempDir, lodeline_proxy::route::RouteTable) {
    audited_table_with(up, kind, None, 3)
}

fn audited_table_with(
    up: &Up,
    kind: Option<lodeline_proxy_api::config::ActorKind>,
    policy: Option<lodeline_proxy_api::policy::RoutePolicy>,
    revision: i64,
) -> (tempfile::TempDir, lodeline_proxy::route::RouteTable) {
    use lodeline_proxy::bootstrap::{normalize_origin, Credential};
    use lodeline_proxy::route::{PrincipalSpec, RouteScope, RouteSpec, RouteTable};
    use lodeline_proxy_api::Id;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret");
    std::fs::write(&secret, format!("{UPSTREAM_SECRET}\n")).unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let origin = normalize_origin(&format!("http://127.0.0.1:{}", up.addr.port())).unwrap();
    let creds = std::collections::BTreeMap::from([(
        "up".to_string(),
        Credential {
            secret_file: secret,
            upstream_origins: vec![origin],
        },
    )]);
    let mut principal = PrincipalSpec::new(
        Id::new("pa").unwrap(),
        vec![lodeline_proxy_api::verifier_for("tok-a").into()],
    );
    principal.actor_kind = kind;
    let spec = RouteSpec {
        route_id: Id::new("a").unwrap(),
        upstream_url: up.url("/up"),
        credential_ref: "up".into(),
        principals: vec![principal],
        allowed_origins: vec![],
        allow_private_destination: false,
        policy,
        era: lodeline_proxy_api::config::Era::Legacy,
        limits: Default::default(),
        scope: Some(RouteScope {
            upstream_id: "up-1".into(),
            credential_scope_id: "cs-1".into(),
        }),
    };
    let t = RouteTable::build(&[spec], &creds, &limits())
        .unwrap()
        .with_revision(lodeline_proxy_api::PositiveI64::new(revision).unwrap());
    (dir, t)
}

/// Every string value in a JSON tree.
fn json_strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| json_strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| json_strings(x, out)),
        _ => {}
    }
}

/// Send one `tools/call` that claims to be human in every place a caller
/// controls, then check that the call was relayed once and that the recorded
/// actor is exactly what the principal mapping says.
async fn claim_of_human_is_ignored(
    declared: Option<lodeline_proxy_api::config::ActorKind>,
    recorded_kind: &str,
) {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let (_secret, t) = audited_table(&up, declared);
    let px = start_table(t, limits(), Some(rec.clone())).await;

    let body = r#"{"jsonrpc":"2.0","id":1,"human":true,"method":"tools/call","params":{"name":"echo","arguments":{},"_meta":{"human":true,"actor":{"actor_kind":"human"}}}}"#;
    let r = px
        .post_with(
            &[
                ("MCP-Protocol-Version", "2025-11-25"),
                ("X-Actor-Kind", "human"),
                ("X-Human", "true"),
            ],
            body,
        )
        .await;
    assert_eq!(r.status, 200, "the call is relayed as normal");
    let c = rec.the_completion().await;
    assert_eq!(up.count(), 1, "the upstream saw exactly one request");

    let started: Vec<_> = rec
        .all()
        .into_iter()
        .filter_map(|e| match e {
            Ev::Started(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(started.len(), 1);
    let from_start = started[0].call.audit.clone().expect("the call is audited");
    let from_end = c.call.audit.clone().expect("the completion is audited");
    assert_eq!(from_start, from_end);

    let actor = serde_json::to_value(&from_start.actor).unwrap();
    assert_eq!(actor["actor_kind"], recorded_kind);
    assert_eq!(actor["authentication_method"], "bearer");
    assert_eq!(actor["evidence_source"], "proxy_credential_mapping");
    assert_eq!(actor["actor_id"], "pa");

    // No field of the record holds the claimed value as an actor kind.
    let mut strings = Vec::new();
    json_strings(&actor, &mut strings);
    strings.push(from_start.upstream_id.as_str().to_string());
    assert!(
        strings.iter().all(|s| s != "human"),
        "a claimed kind leaked into the record: {strings:?}"
    );
    let dump = rec.debug().replace("NonHuman", "");
    assert!(
        !dump.contains("Human") && !dump.contains("human"),
        "a claim reached the record: {dump}"
    );
}

/// AC-04: the actor comes only from the configured principal mapping. A
/// caller that claims to be human in headers, in `_meta` and in the body is
/// relayed as normal and recorded as the configured non-human principal.
#[tokio::test]
async fn a_caller_claim_of_human_does_not_change_the_recorded_actor() {
    claim_of_human_is_ignored(
        Some(lodeline_proxy_api::config::ActorKind::NonHuman),
        "non_human",
    )
    .await;
}

/// The same claims against a principal with no declared kind stay `unknown`.
#[tokio::test]
async fn a_caller_claim_of_human_leaves_an_undeclared_kind_unknown() {
    claim_of_human_is_ignored(None, "unknown").await;
}

// ------------------------------------------- would-deny rules (P2 slice 1)

fn rule(id: &str, m: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"rule_id": id, "effect": "deny", "enforcement": "would_deny", "match": m})
}

fn route_policy(rules: serde_json::Value) -> lodeline_proxy_api::policy::RoutePolicy {
    serde_json::from_value(serde_json::json!({ "rules": rules })).unwrap()
}

/// The would-deny rule id of every observed start, in order.
fn decisions(rec: &Rec) -> Vec<Option<String>> {
    rec.all()
        .into_iter()
        .filter_map(|e| match e {
            Ev::Started(s) => Some(s.would_deny.map(|id| id.as_str().to_string())),
            _ => None,
        })
        .collect()
}

/// What the upstream and the client saw of one call.
#[derive(Debug, PartialEq)]
struct Wire {
    upstream_method: String,
    upstream_target: String,
    upstream_headers: Vec<(String, String)>,
    upstream_body: Vec<u8>,
    status: u16,
    response_headers: Vec<(String, String)>,
    response_body: Vec<u8>,
}

/// One `tools/call` through a proxy whose route has `policy`, with a recording
/// sink. The upstream answers `reply`.
async fn wire_of(
    policy: Option<lodeline_proxy_api::policy::RoutePolicy>,
    body: &str,
    reply: &[u8],
) -> (Wire, Vec<Option<String>>) {
    let reply = reply.to_vec();
    let up = Up::start(move |_| full(200, "application/json", &reply)).await;
    let rec = Rec::new();
    let (_secret, t) = audited_table_with(&up, None, policy, 3);
    let px = start_table(t, limits(), Some(rec.clone())).await;
    let r = px
        .post_with(&[("MCP-Protocol-Version", "2025-11-25")], body)
        .await;
    rec.the_completion().await;
    let seen = up.last();
    let keep = |h: &[(String, String)]| {
        let mut v: Vec<_> = h
            .iter()
            .filter(|(k, _)| {
                !matches!(
                    k.to_ascii_lowercase().as_str(),
                    "host" | "date" | "mcp-session-id"
                )
            })
            .cloned()
            .collect();
        v.sort();
        v
    };
    let wire = Wire {
        upstream_method: seen.method.clone(),
        upstream_target: seen.target.clone(),
        upstream_headers: keep(&seen.headers),
        upstream_body: seen.body.clone(),
        status: r.status,
        response_headers: keep(&r.headers),
        response_body: r.body(),
    };
    (wire, decisions(&rec))
}

const OK_REPLY: &[u8] = br#"{"jsonrpc":"2.0","id":"x-1","result":{"content":[{"type":"text","text":"h"}],"isError":false,"future_field":{"a":null}}}  "#;

/// A rule that matches the call is recorded and nothing else changes: the
/// upstream gets the same bytes and headers and the client the same answer as
/// with no policy, or with a policy that does not match.
#[tokio::test]
async fn a_matching_would_deny_rule_changes_no_byte() {
    let body = String::from_utf8(awkward_call()).unwrap();
    let (base, base_dec) = wire_of(None, &body, OK_REPLY).await;
    assert_eq!(base_dec, [None]);
    assert_eq!(base.status, 200);
    let hit = route_policy(serde_json::json!([rule(
        "deny-echo",
        serde_json::json!({"tools": ["echo"]})
    )]));
    let (matched, dec) = wire_of(Some(hit), &body, OK_REPLY).await;
    assert_eq!(dec, [Some("deny-echo".to_string())]);
    assert_eq!(matched, base);
    let miss = route_policy(serde_json::json!([rule(
        "deny-x",
        serde_json::json!({"tools": ["x"]})
    )]));
    let (unmatched, dec) = wire_of(Some(miss), &body, OK_REPLY).await;
    assert_eq!(dec, [None]);
    assert_eq!(unmatched, base);
}

/// `principals` is judged on the server-issued id of the credential the call
/// authenticated with: `pa` here, whatever the caller claims.
#[tokio::test]
async fn a_rule_narrowed_to_a_principal_judges_the_authenticated_principal() {
    let body = call("1", "echo", "{}");
    let claim = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","principal":"pb","params":{"name":"echo","arguments":{},"_meta":{"principal_id":"pb"}}}"#;
    for (principals, expect) in [(["pa"], Some("r")), (["pb"], None)] {
        let rules = serde_json::json!([rule(
            "r",
            serde_json::json!({"tools": ["echo"], "principals": principals})
        )]);
        for b in [&body, &claim.to_string()] {
            let (_, dec) = wire_of(Some(route_policy(rules.clone())), b, OK_REPLY).await;
            assert_eq!(dec, [expect.map(String::from)], "{principals:?}");
        }
    }
}

/// The same over random rule sets: whatever the rules, the bytes equal the run
/// without policy, and the recorded rule is the first matching one.
#[tokio::test]
async fn random_would_deny_rule_sets_never_change_the_bytes() {
    let body = call("1", "echo", r#"{"k":"v"}"#);
    let (base, _) = wire_of(None, &body, OK_REPLY).await;
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    let names = ["echo", "other", "Echo", "zzz"];
    let mut matched = 0;
    for round in 0..24 {
        let mut rules = Vec::new();
        let mut expect: Option<String> = None;
        for i in 0..=next(4) {
            let mut list: Vec<&str> = Vec::new();
            for _ in 0..=next(2) {
                let name = names[next(4) as usize];
                if !list.contains(&name) {
                    list.push(name);
                }
            }
            let (key, hits) = if next(2) == 0 {
                ("tools", list.contains(&"echo"))
            } else {
                ("tools_except", !list.contains(&"echo"))
            };
            let principals = next(3) == 0;
            let id = format!("r{i}");
            let mut m = serde_json::json!({ key: list });
            if principals {
                m["principals"] = serde_json::json!(["pa"]);
            }
            if hits && expect.is_none() {
                expect = Some(id.clone());
            }
            rules.push(rule(&id, m));
        }
        let (w, dec) = wire_of(Some(route_policy(rules.into())), &body, OK_REPLY).await;
        assert_eq!(dec, [expect.clone()], "round {round}");
        assert_eq!(w, base, "round {round}");
        matched += usize::from(expect.is_some());
    }
    assert!(
        matched > 0 && matched < 24,
        "the sets exercise both outcomes: {matched}"
    );
}

/// Only `tools/call` is judged: a rule that matches every tool name never puts
/// a decision on `ping`, `tools/list` or any other method.
#[tokio::test]
async fn only_tools_call_gets_a_decision() {
    let up = ok_upstream().await;
    let rec = Rec::new();
    let policy = route_policy(serde_json::json!([rule(
        "all",
        serde_json::json!({"tools_except": ["zzz"]})
    )]));
    let (_secret, t) = audited_table_with(&up, None, Some(policy), 3);
    let px = start_table(t, limits(), Some(rec.clone())).await;
    for body in [
        ping("1"),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#.to_string(),
        call("4", "echo", "{}"),
    ] {
        px.post(&body).await;
    }
    let starts: Vec<(Method, Option<String>)> = rec
        .all()
        .into_iter()
        .filter_map(|e| match e {
            Ev::Started(s) => Some((s.method, s.would_deny.map(|i| i.as_str().to_string()))),
            _ => None,
        })
        .collect();
    assert_eq!(starts.len(), 4, "{starts:?}");
    for (m, d) in &starts {
        assert_eq!(d.is_some(), *m == Method::ToolsCall, "{m:?}");
    }
}

/// The name a rule is judged on is the name the upstream receives. For every
/// body the proxy accepts, an independent JSON decode of the bytes the upstream
/// saw gives the judged name; bodies whose name is ambiguous are refused before
/// the upstream and never get a decision.
#[tokio::test]
async fn the_judged_name_is_the_name_the_upstream_receives() {
    let accepted: [(&str, String); 7] = [
        ("unicode escape", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#.into()),
        ("slash escape", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a\/b","arguments":{}}}"#.into()),
        ("surrogate pair", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"😀","arguments":{}}}"#.into()),
        ("trailing space", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo ","arguments":{}}}"#.into()),
        ("case variant", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ECHO","arguments":{}}}"#.into()),
        ("name inside arguments first", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"name":"decoy"},"name":"real"}}"#.into()),
        ("long name at the limit", call("1", &"n".repeat(256), "{}")),
    ];
    for (label, body) in &accepted {
        let upstream_name = |b: &[u8]| {
            let v: serde_json::Value = serde_json::from_slice(b).unwrap();
            v["params"]["name"].as_str().unwrap().to_string()
        };
        let expected = upstream_name(body.as_bytes());
        let both = route_policy(serde_json::json!([
            rule("not-it", serde_json::json!({"tools_except": [expected]})),
            rule("exact", serde_json::json!({"tools": [expected]})),
        ]));
        let (w, dec) = wire_of(Some(both), body, OK_REPLY).await;
        assert_eq!(upstream_name(&w.upstream_body), expected, "{label}");
        assert_eq!(dec, [Some("exact".to_string())], "{label}");
        let mut near_names: Vec<String> = Vec::new();
        for name in [
            expected.to_ascii_lowercase(),
            expected.to_ascii_uppercase(),
            expected.trim().to_string(),
            format!("{expected} "),
            format!("{expected}x"),
        ] {
            let holdable = lodeline_proxy_api::is_valid_tool_name(&name);
            if name != expected && holdable && !near_names.contains(&name) {
                near_names.push(name);
            }
        }
        let near = route_policy(serde_json::json!([rule(
            "near",
            serde_json::json!({ "tools": near_names })
        )]));
        let (_, dec) = wire_of(Some(near), body, OK_REPLY).await;
        assert_eq!(dec, [None], "{label}: near names are other names");
    }

    let refused: [(&str, String); 6] = [
        ("duplicate name", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","name":"echo","arguments":{}}}"#.into()),
        ("key case variant", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"echo","arguments":{}}}"#.into()),
        ("name too long", call("1", &"n".repeat(257), "{}")),
        ("control character", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ec\u0000ho","arguments":{}}}"#.into()),
        ("non-string name", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["echo"],"arguments":{}}}"#.into()),
        ("empty name", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"","arguments":{}}}"#.into()),
    ];
    for (label, body) in &refused {
        let up = ok_upstream().await;
        let rec = Rec::new();
        let policy = route_policy(serde_json::json!([rule(
            "all",
            serde_json::json!({"tools_except": ["zzz"]})
        )]));
        let (_secret, t) = audited_table_with(&up, None, Some(policy), 3);
        let px = start_table(t, limits(), Some(rec.clone())).await;
        let before = up.count();
        let r = px
            .post_with(&[("MCP-Protocol-Version", "2025-11-25")], body)
            .await;
        assert_eq!(up.count(), before, "{label}: refused before the upstream");
        assert!(
            r.status >= 400 || rpc(&r.body()).get("error").is_some(),
            "{label}"
        );
        assert!(
            decisions(&rec).iter().all(Option::is_none),
            "{label}: a refused call has no decision"
        );
    }
}

/// A config swap while a call waits for its start commit leaves that call's
/// revision and decision as they were; the next call sees the new table.
#[tokio::test]
async fn a_config_swap_mid_flight_keeps_the_calls_revision_and_decision() {
    let up = ok_upstream().await;
    let rec = Rec::delayed(Duration::from_millis(600));
    let old = route_policy(serde_json::json!([rule(
        "old",
        serde_json::json!({"tools": ["echo"]})
    )]));
    let new = route_policy(serde_json::json!([rule(
        "new",
        serde_json::json!({"tools": ["echo"]})
    )]));
    let (_s1, t_old) = audited_table_with(&up, None, Some(old), 3);
    let (_s2, t_new) = audited_table_with(&up, None, Some(new), 4);
    let px = start_table(t_old, limits(), Some(rec.clone())).await;

    let first = px.spawn_post(&call("1", "echo", "{}"));
    for _ in 0..100 {
        if !decisions(&rec).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(decisions(&rec), [Some("old".to_string())]);
    px.handle.set(Some(t_new));
    assert_eq!(first.await.unwrap().status, 200);
    let second = px.post(&call("2", "echo", "{}")).await;
    assert_eq!(second.status, 200);

    let starts: Vec<RequestStarted> = rec
        .all()
        .into_iter()
        .filter_map(|e| match e {
            Ev::Started(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(starts.len(), 2);
    let rev = |s: &RequestStarted| s.call.audit.as_ref().unwrap().route_revision.get();
    assert_eq!(
        (
            rev(&starts[0]),
            starts[0].would_deny.as_ref().map(|i| i.as_str())
        ),
        (3, Some("old"))
    );
    assert_eq!(
        (
            rev(&starts[1]),
            starts[1].would_deny.as_ref().map(|i| i.as_str())
        ),
        (4, Some("new"))
    );
    let done = rec.completed();
    let first_done = done.iter().find(|c| c.request_id.raw() == "1").unwrap();
    assert_eq!(
        first_done.call.audit.as_ref().unwrap().route_revision.get(),
        3
    );
}
