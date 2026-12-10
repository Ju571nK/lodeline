#![cfg(unix)]
//! Slice S7: streams on the modern path (contracts README "Modern-era routes
//! (N4b)" items 6 and 8, control-plane.md 5.3a `X-Accel-Buffering`). Every case
//! goes over HTTP to a real proxy in front of a fixture upstream, with a
//! recording sink for the audit view.

mod common;
use common::*;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use lodeline_proxy::dest::SystemResolver;
use lodeline_proxy::limits::Limits;
use lodeline_proxy::mcp::observation::{
    Cause, Completed, Delivery, Observation, ObservationSink, Outcome, RequestStarted, SinkFuture,
    StartVerdict,
};
use lodeline_proxy::mcp::Method;
use lodeline_proxy::route::TableHandle;
use lodeline_proxy::server::Proxy;
use lodeline_proxy_api::config::Era;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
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
    fn cancels(&self) -> usize {
        self.all()
            .iter()
            .filter(|e| matches!(e, Ev::Obs(Observation::Cancel(_))))
            .count()
    }
    /// Completions of `tools/call` requests (an `initialize` is left out).
    fn completed(&self) -> Vec<Completed> {
        self.all()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Obs(Observation::Completed(c)) if c.method == Method::ToolsCall => Some(c),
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
const V: &str = "2026-07-28";
const ACCEPT: &str = "application/json, text/event-stream";

async fn start(up: &Up, era: Era) -> Mx {
    let limits: Limits = limits();
    let t = table(
        &[R::new("a", up.url("/up"), &[("pa", TOKEN)]).era(era)],
        &limits,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = TableHandle::new();
    handle.set(Some(t));
    let rec = Arc::new(Rec::default());
    let proxy = Proxy::new(limits, handle, Arc::new(SystemResolver)).with_sink(
        rec.clone(),
        lodeline_proxy::inventory::CursorHasher::new().unwrap(),
    );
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
        rec,
        stop: Some(stop),
        join: Some(join),
    }
}

fn meta() -> String {
    format!(r#""_meta":{{"io.modelcontextprotocol/protocolVersion":"{V}"}}"#)
}

/// A modern `tools/call` body with `extra` params first.
fn mcall(id: &str, extra: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"echo","arguments":{{"k":1}},{extra}{}}}}}"#,
        meta()
    )
}

const MODERN_HEADERS: &str =
    "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: echo\r\n";

impl Mx {
    /// A POST that keeps the connection open, so the test can drop it.
    fn request(&self, headers: &str, body: &str) -> Vec<u8> {
        format!(
            "POST /mcp/a HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nAccept: {ACCEPT}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            self.addr,
            body.len()
        )
        .into_bytes()
    }
    async fn modern(&self, body: &str) -> Raw {
        let mut req = self.request(MODERN_HEADERS, body);
        // One response, then the connection ends.
        let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 2;
        req.splice(at..at, b"Connection: close\r\n".iter().copied());
        send_raw(self.addr, &req).await
    }
    async fn legacy_initialize(&self) -> String {
        let h = "Connection: close\r\n".to_string();
        let req = self.request(&h, &initialize_body("0"));
        let r = send_raw(self.addr, &req).await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.header("mcp-session-id").expect("a session").to_string()
    }
    async fn legacy_call(&self, sid: &str, body: &str) -> Raw {
        let h = format!(
            "Mcp-Session-Id: {sid}\r\nMCP-Protocol-Version: 2025-11-25\r\nConnection: close\r\n"
        );
        send_raw(self.addr, &self.request(&h, body)).await
    }
}

fn legacy_call_body(id: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"echo","arguments":{{}}}}}}"#
    )
}

/// The id of a request body the fixture upstream received.
fn id_of(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap();
    v["id"].to_string()
}

fn json_reply(id: &str, result: &str) -> Reply {
    full(
        200,
        "application/json",
        format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#).as_bytes(),
    )
}

/// An upstream that answers every `tools/call` with a stream the test feeds.
async fn streaming_up() -> (Up, Arc<Mutex<Vec<mpsc::Sender<Bytes>>>>) {
    let senders = Arc::new(Mutex::new(Vec::new()));
    let s2 = senders.clone();
    let up = Up::start(move |_| {
        let (tx, reply) = sse_stream();
        s2.lock().unwrap().push(tx);
        reply
    })
    .await;
    (up, senders)
}

async fn first_sender(senders: &Arc<Mutex<Vec<mpsc::Sender<Bytes>>>>) -> mpsc::Sender<Bytes> {
    for _ in 0..200 {
        if let Some(tx) = senders.lock().unwrap().first().cloned() {
            return tx;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the upstream never got the call");
}

// ------------------------------------------------- item 6: client disconnect

#[tokio::test]
async fn a_client_that_drops_a_streamed_modern_call_closes_the_upstream_request() {
    let (up, senders) = streaming_up().await;
    let mx = start(&up, Era::Modern).await;
    let mut s = TcpStream::connect(mx.addr).await.unwrap();
    s.write_all(&mx.request(MODERN_HEADERS, &mcall("7", "")))
        .await
        .unwrap();
    let tx = first_sender(&senders).await;
    tx.send(Bytes::from_static(
        b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n",
    ))
    .await
    .unwrap();
    let mut buf = Vec::new();
    assert!(
        read_until(
            &mut s,
            &mut buf,
            b"notifications/progress",
            Duration::from_secs(5)
        )
        .await
    );
    drop(s);
    tokio::time::timeout(Duration::from_secs(5), tx.closed())
        .await
        .expect("the upstream request stayed open after the client left");
    let done = mx.rec.completions(1).await;
    assert_eq!(done.len(), 1);
    let c = &done[0];
    assert!(c.call.modern);
    assert_eq!(
        (c.outcome, c.delivery, c.cause),
        (Outcome::Unknown, Delivery::Sent, Cause::ClientGone)
    );
    assert_eq!(c.http_status, Some(200));
    assert!(!c.cancel_requested, "no cancel was received");
    assert_eq!(
        mx.rec.cancels(),
        0,
        "a dropped stream is not a cancel event"
    );
    // The next call opens its own upstream connection: the dropped one was closed.
    let conns = up.conns();
    let mut s2 = TcpStream::connect(mx.addr).await.unwrap();
    s2.write_all(&mx.request(MODERN_HEADERS, &mcall("8", "")))
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while up.conns() == conns {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(
        up.conns(),
        conns + 1,
        "the dropped call's connection was reused"
    );
}

#[tokio::test]
async fn a_disconnect_after_the_call_completed_writes_nothing_more() {
    let up = Up::start(|s| json_reply(&id_of(&s.body), r#"{"content":[]}"#)).await;
    let mx = start(&up, Era::Modern).await;
    let mut s = TcpStream::connect(mx.addr).await.unwrap();
    s.write_all(&mx.request(MODERN_HEADERS, &mcall("7", "")))
        .await
        .unwrap();
    let mut buf = Vec::new();
    assert!(read_until(&mut s, &mut buf, b"\"content\":[]", Duration::from_secs(5)).await);
    let done = mx.rec.completions(1).await;
    assert_eq!(
        (done[0].outcome, done[0].delivery, done[0].cause),
        (Outcome::Success, Delivery::Sent, Cause::None)
    );
    drop(s);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(mx.rec.completed().len(), 1, "one completion, not two");
    assert_eq!(mx.rec.cancels(), 0);
    assert_eq!(mx.rec.started().len(), 1);
}

#[tokio::test]
async fn a_legacy_call_dropped_mid_stream_is_still_recorded_the_same_way() {
    let (up, senders) = streaming_up().await;
    let mx = start(&up, Era::Legacy).await;
    let sid = mx.legacy_initialize().await;
    let h = format!("Mcp-Session-Id: {sid}\r\nMCP-Protocol-Version: 2025-11-25\r\n");
    let mut s = TcpStream::connect(mx.addr).await.unwrap();
    s.write_all(&mx.request(&h, &legacy_call_body("7")))
        .await
        .unwrap();
    let tx = first_sender(&senders).await;
    tx.send(Bytes::from_static(
        b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n",
    ))
    .await
    .unwrap();
    let mut buf = Vec::new();
    assert!(
        read_until(
            &mut s,
            &mut buf,
            b"notifications/progress",
            Duration::from_secs(5)
        )
        .await
    );
    drop(s);
    tokio::time::timeout(Duration::from_secs(5), tx.closed())
        .await
        .expect("the upstream request stayed open after the client left");
    let c = &mx.rec.completions(1).await[0];
    assert!(!c.call.modern);
    assert_eq!(
        (c.outcome, c.delivery, c.cause),
        (Outcome::Unknown, Delivery::Sent, Cause::ClientGone)
    );
}

// ---------------------------------------------- item 8: multi round-trip calls

const INPUT_REQUIRED: &str = r#"{"resultType":"input_required","inputRequests":{"q":{"method":"elicitation/create","params":{"message":"Which region?"}}},"requestState":"opaque-state-ZZ"}"#;

fn done_of(c: &Completed) -> (Outcome, Delivery, Cause) {
    (c.outcome, c.delivery, c.cause)
}

#[tokio::test]
async fn an_input_required_result_is_relayed_untouched_and_recorded_unknown_sent() {
    let up = Up::start(|s| {
        if String::from_utf8_lossy(&s.body).contains("inputResponses") {
            json_reply(&id_of(&s.body), r#"{"content":[]}"#)
        } else {
            json_reply(&id_of(&s.body), INPUT_REQUIRED)
        }
    })
    .await;
    let mx = start(&up, Era::Modern).await;
    let r = mx.modern(&mcall("7", "")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.body(),
        format!(r#"{{"jsonrpc":"2.0","id":7,"result":{INPUT_REQUIRED}}}"#).as_bytes(),
        "byte for byte"
    );
    let first = mx.rec.completions(1).await;
    assert_eq!(
        done_of(&first[0]),
        (Outcome::Unknown, Delivery::Sent, Cause::None)
    );
    assert_eq!(first[0].http_status, Some(200));

    let retry = mcall(
        "8",
        r#""inputResponses":{"q":{"action":"accept"}},"requestState":"opaque-state-ZZ","#,
    );
    let r = mx.modern(&retry).await;
    assert_eq!(r.status, 200);
    let all = mx.rec.completions(2).await;
    assert_eq!(
        done_of(&all[1]),
        (Outcome::Success, Delivery::Sent, Cause::None)
    );

    let started = mx.rec.started();
    assert_eq!(started.len(), 2, "each round trip is its own invocation");
    assert_ne!(started[0].request_id, started[1].request_id);
    assert_ne!(started[0].call.seq, started[1].call.seq);
    let dump = format!("{:?}", mx.rec.all());
    for secret in [
        "opaque-state-ZZ",
        "Which region?",
        "inputRequests",
        "accept",
    ] {
        assert!(!dump.contains(secret), "{secret} was kept");
    }
}

#[tokio::test]
async fn an_input_required_result_in_an_event_stream_is_unknown_sent_too() {
    let up = Up::start(|s| {
        let ev = format!(
            "data: {{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{INPUT_REQUIRED}}}\n\n",
            id_of(&s.body)
        );
        full(200, "text/event-stream", ev.as_bytes())
    })
    .await;
    let mx = start(&up, Era::Modern).await;
    let r = mx.modern(&mcall("7", "")).await;
    assert!(r.text().contains("\"resultType\":\"input_required\""));
    let c = mx.rec.completions(1).await;
    assert_eq!(
        done_of(&c[0]),
        (Outcome::Unknown, Delivery::Sent, Cause::None)
    );
}

#[tokio::test]
async fn only_a_result_type_of_the_result_itself_counts() {
    let cases: [(&str, Outcome); 8] = [
        (
            r#"{"resultType":"complete","content":[]}"#,
            Outcome::Success,
        ),
        (r#"{"content":[]}"#, Outcome::Success),
        (r#"{"resultType":"input_required"}"#, Outcome::Unknown),
        (
            r#"{"content":[],"resultType":"input_required"}"#,
            Outcome::Unknown,
        ),
        (r#"{"resultType":"input_required"}"#, Outcome::Unknown),
        (
            r#"{"content":[{"resultType":"input_required"}]}"#,
            Outcome::Success,
        ),
        (
            r#"{"meta":{"resultType":"input_required"}}"#,
            Outcome::Success,
        ),
        (r#"{"resultType":"input_required_x"}"#, Outcome::Success),
    ];
    for (result, want) in cases {
        let up = Up::start({
            let result = result.to_string();
            move |s| json_reply(&id_of(&s.body), &result)
        })
        .await;
        let mx = start(&up, Era::Modern).await;
        let _ = mx.modern(&mcall("7", "")).await;
        let c = mx.rec.completions(1).await;
        assert_eq!(c[0].outcome, want, "{result}");
        assert_eq!(c[0].delivery, Delivery::Sent, "{result}");
    }
}

#[tokio::test]
async fn a_result_type_outside_the_result_object_is_not_read() {
    let up = Up::start(|s| {
        full(
            200,
            "application/json",
            format!(
                r#"{{"jsonrpc":"2.0","resultType":"input_required","id":{},"result":{{"content":[]}}}}"#,
                id_of(&s.body)
            )
            .as_bytes(),
        )
    })
    .await;
    let mx = start(&up, Era::Modern).await;
    let _ = mx.modern(&mcall("7", "")).await;
    let c = mx.rec.completions(1).await;
    assert_eq!(c[0].outcome, Outcome::Success);
}

#[tokio::test]
async fn a_legacy_route_classifies_a_result_type_as_before() {
    let up = Up::start(|s| json_reply(&id_of(&s.body), INPUT_REQUIRED)).await;
    let mx = start(&up, Era::Legacy).await;
    let sid = mx.legacy_initialize().await;
    let r = mx.legacy_call(&sid, &legacy_call_body("7")).await;
    assert_eq!(r.status, 200);
    let c = mx.rec.completions(1).await;
    assert_eq!(
        done_of(&c[0]),
        (Outcome::Success, Delivery::Sent, Cause::None)
    );
}

// ------------------------------------------------- 5.3a: X-Accel-Buffering

fn sse_ok(id: &str, extra: Vec<(String, String)>) -> Reply {
    let mut headers = vec![("content-type".to_string(), "text/event-stream".to_string())];
    headers.extend(extra);
    Reply::Full {
        status: 200,
        headers,
        body: format!(
            "data: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[]}}}}\n\n"
        )
        .into_bytes(),
    }
}

fn json_ok(id: &str, extra: Vec<(String, String)>) -> Reply {
    let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
    headers.extend(extra);
    Reply::Full {
        status: 200,
        headers,
        body: format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[]}}}}"#).into_bytes(),
    }
}

fn accel(v: &str) -> Vec<(String, String)> {
    vec![("x-accel-buffering".to_string(), v.to_string())]
}

#[tokio::test]
async fn a_modern_event_stream_gets_x_accel_buffering_no_when_upstream_sent_none() {
    let up = Up::start(|s| sse_ok(&id_of(&s.body), vec![])).await;
    let mx = start(&up, Era::Modern).await;
    let r = mx.modern(&mcall("7", "")).await;
    assert_eq!(r.header("content-type"), Some("text/event-stream"));
    assert_eq!(r.header("x-accel-buffering"), Some("no"));
}

#[tokio::test]
async fn a_modern_response_forwards_the_upstream_x_accel_buffering_value() {
    for v in ["no", "yes"] {
        let up = Up::start(move |s| sse_ok(&id_of(&s.body), accel(v))).await;
        let mx = start(&up, Era::Modern).await;
        let r = mx.modern(&mcall("7", "")).await;
        assert_eq!(r.header("x-accel-buffering"), Some(v), "event stream");
        let up = Up::start(move |s| json_ok(&id_of(&s.body), accel(v))).await;
        let mx = start(&up, Era::Modern).await;
        let r = mx.modern(&mcall("7", "")).await;
        assert_eq!(r.header("x-accel-buffering"), Some(v), "json");
    }
}

#[tokio::test]
async fn a_modern_json_response_gets_no_x_accel_buffering_of_its_own() {
    let up = Up::start(|s| json_ok(&id_of(&s.body), vec![])).await;
    let mx = start(&up, Era::Modern).await;
    let r = mx.modern(&mcall("7", "")).await;
    assert_eq!(r.status, 200);
    assert!(!r.has("x-accel-buffering"));
}

#[tokio::test]
async fn a_legacy_route_neither_adds_nor_forwards_x_accel_buffering() {
    for extra in [vec![], accel("yes")] {
        let up = Up::start({
            let extra = extra.clone();
            move |s| sse_ok(&id_of(&s.body), extra.clone())
        })
        .await;
        let mx = start(&up, Era::Legacy).await;
        let sid = mx.legacy_initialize().await;
        let r = mx.legacy_call(&sid, &legacy_call_body("7")).await;
        assert_eq!(r.header("content-type"), Some("text/event-stream"));
        assert!(!r.has("x-accel-buffering"), "{extra:?}");
    }
}

#[tokio::test]
async fn a_dual_route_sets_the_header_per_request_by_era() {
    let up = Up::start(|s| sse_ok(&id_of(&s.body), vec![])).await;
    let mx = start(&up, Era::Dual).await;
    let r = mx.modern(&mcall("7", "")).await;
    assert_eq!(r.header("x-accel-buffering"), Some("no"));
    let sid = mx.legacy_initialize().await;
    let r = mx.legacy_call(&sid, &legacy_call_body("8")).await;
    assert_eq!(r.header("content-type"), Some("text/event-stream"));
    assert!(!r.has("x-accel-buffering"));
}
