#![cfg(unix)]
//! Slice S6: route health from a relayed `server/discover` answer on the modern
//! path (contracts README "Modern-era routes (N4b)", item 9). The answer is
//! relayed byte for byte whatever the verdict; the verdict only marks the route
//! the way an `initialize` answer does on a legacy route.

mod common;
use common::*;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lodeline_proxy::bootstrap::Credential;
use lodeline_proxy::dest::SystemResolver;
use lodeline_proxy::limits::Limits;
use lodeline_proxy::mcp::observation::{
    Cause, Completed, Observation, ObservationSink, RequestStarted, SinkFuture, StartVerdict,
};
use lodeline_proxy::route::{PrincipalSpec, RouteScope, RouteSpec, RouteTable, TableHandle};
use lodeline_proxy::route_health::RouteHealth;
use lodeline_proxy::server::Proxy;
use lodeline_proxy_api::config::Era;
use lodeline_proxy_api::status::{RouteReason, RouteState};
use lodeline_proxy_api::Id;
use serde_json::{json, Value};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(20);
const V: &str = "2026-07-28";
const TOKEN: &str = "t";

#[derive(Default)]
struct Rec(Mutex<Vec<Completed>>);

impl ObservationSink for Rec {
    fn request_started<'a>(&'a self, _: &'a RequestStarted) -> SinkFuture<'a, StartVerdict> {
        Box::pin(async { StartVerdict::Proceed })
    }
    fn observe(&self, o: Observation) {
        if let Observation::Completed(c) = o {
            self.0.lock().unwrap().push(c);
        }
    }
}

fn scoped(dir: &std::path::Path, up: &Up, era: Era, lim: &Limits) -> RouteTable {
    let secret = dir.join("secret");
    std::fs::write(&secret, "UPSTREAM-SECRET-VALUE\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let creds = BTreeMap::from([(
        "up".to_string(),
        Credential {
            secret_file: secret,
            upstream_origins: vec![format!("http://127.0.0.1:{}", up.addr.port())],
        },
    )]);
    RouteTable::build(
        &[RouteSpec {
            route_id: Id::new("a").unwrap(),
            upstream_url: up.url("/mcp"),
            credential_ref: "up".into(),
            principals: vec![PrincipalSpec::new(
                Id::new("p").unwrap(),
                vec![lodeline_proxy_api::verifier_for(TOKEN).into()],
            )],
            allowed_origins: vec![],
            allow_private_destination: false,
            policy: None,
            era,
            limits: Default::default(),
            scope: Some(RouteScope {
                upstream_id: "up-1".into(),
                credential_scope_id: "cs-1".into(),
            }),
        }],
        &creds,
        lim,
    )
    .unwrap()
}

struct Run {
    addr: std::net::SocketAddr,
    health: RouteHealth,
    rec: Arc<Rec>,
    stop: Option<oneshot::Sender<()>>,
    _dir: tempfile::TempDir,
}

async fn run(up: &Up, era: Era, lim: Limits) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let handle = TableHandle::new();
    handle.set(Some(scoped(dir.path(), up, era, &lim)));
    let rec = Arc::new(Rec::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = Proxy::new(lim, handle, Arc::new(SystemResolver)).with_sink(
        rec.clone() as Arc<dyn ObservationSink>,
        lodeline_proxy::inventory::CursorHasher::new().unwrap(),
    );
    let health = proxy.route_health();
    let (stop, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = proxy
            .serve(listener, None, async {
                let _ = rx.await;
            })
            .await;
    });
    Run {
        addr,
        health,
        rec,
        stop: Some(stop),
        _dir: dir,
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

fn discover_body(id: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"server/discover","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{V}"}}}}}}"#
    )
}

impl Run {
    async fn raw_post(&self, headers: &str, body: &[u8]) -> Raw {
        let mut req = format!(
            "POST /mcp/a HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\
             Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n{headers}\
             Content-Length: {}\r\n\r\n",
            self.addr,
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        timeout(WAIT, send_raw(self.addr, &req))
            .await
            .expect("answered")
    }
    async fn discover(&self, id: &str) -> Raw {
        self.raw_post(
            &format!("MCP-Protocol-Version: {V}\r\nMcp-Method: server/discover\r\n"),
            discover_body(id).as_bytes(),
        )
        .await
    }
    async fn initialize(&self, id: &str) -> Raw {
        self.raw_post("", initialize_body(id).as_bytes()).await
    }
    fn mark(&self) -> Option<(RouteState, RouteReason)> {
        self.health
            .current()
            .get("up-1")
            .map(|m| (m.state, m.reason))
    }
    fn completed(&self) -> Vec<Completed> {
        self.rec.0.lock().unwrap().clone()
    }
    /// Completions are reported when the body ends, which can trail the client's
    /// read by a moment.
    async fn marked(&self) -> Option<(RouteState, RouteReason)> {
        for _ in 0..80 {
            if let Some(m) = self.mark() {
                return Some(m);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        None
    }
    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// An upstream that answers every discover with `result` (id echoed).
async fn discovering(result: Value) -> Up {
    Up::start_raw(move |s| {
        let id = serde_json::from_slice::<Value>(&s.body)
            .ok()
            .and_then(|v| v.get("id").cloned())
            .unwrap_or(Value::Null);
        full(
            200,
            "application/json",
            json!({"jsonrpc":"2.0","id":id,"result":result.clone()})
                .to_string()
                .as_bytes(),
        )
    })
    .await
}

fn healthy() -> Value {
    json!({"supportedVersions":["2025-11-25", V],"capabilities":{"tools":{}},
           "serverInfo":{"name":"f","version":"1"},"ttlMs":1000,"cacheScope":"public"})
}

const VERSION: (RouteState, RouteReason) = (
    RouteState::Unsupported,
    RouteReason::UpstreamVersionUnsupported,
);
const CAPABILITY: (RouteState, RouteReason) = (
    RouteState::Unsupported,
    RouteReason::UpstreamCapabilityUnsupported,
);
const UNREADABLE: (RouteState, RouteReason) = (
    RouteState::Unsupported,
    RouteReason::UpstreamInitializeUnreadable,
);

#[tokio::test]
async fn a_discover_answer_that_serves_the_modern_version_leaves_the_route_healthy() {
    for era in [Era::Modern, Era::Dual] {
        let up = discovering(healthy()).await;
        let px = run(&up, era, limits()).await;
        let r = px.discover("1").await;
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(r.body(), up_answer("1"), "{era:?}: relayed untouched");
        px.settle().await;
        assert_eq!(px.mark(), None, "{era:?}");
        assert_eq!(px.completed().len(), 1);
    }
}

fn up_answer(id: &str) -> Vec<u8> {
    json!({"jsonrpc":"2.0","id":id.parse::<i64>().unwrap(),"result":healthy()})
        .to_string()
        .into_bytes()
}

#[tokio::test]
async fn an_answer_without_the_modern_version_marks_the_route_and_is_still_relayed() {
    for (era, versions) in [
        (Era::Modern, json!(["2025-11-25"])),
        (Era::Dual, json!([])),
        (Era::Modern, json!(["2026-07-27", "2026-07-29"])),
    ] {
        let result = json!({"supportedVersions": versions, "capabilities": {}});
        let up = discovering(result.clone()).await;
        let px = run(&up, era, limits()).await;
        let r = px.discover("1").await;
        assert_eq!(r.status, 200);
        let want = json!({"jsonrpc":"2.0","id":1,"result":result}).to_string();
        assert_eq!(r.text(), want, "{era:?} {versions}: relayed untouched");
        assert_eq!(px.marked().await, Some(VERSION), "{era:?} {versions}");
        // A marked route still relays its next discover.
        let r = px.discover("2").await;
        assert_eq!(r.status, 200);
        assert_eq!(up.count(), 2);
    }
}

#[tokio::test]
async fn an_advertised_tasks_extension_marks_the_route_capability_unsupported() {
    for tasks in [json!({}), json!({"cancel": true}), json!(null)] {
        let mut result = healthy();
        result["capabilities"] = json!({"extensions": {"io.modelcontextprotocol/tasks": tasks}});
        let up = discovering(result).await;
        let px = run(&up, Era::Modern, limits()).await;
        assert_eq!(px.discover("1").await.status, 200);
        assert_eq!(px.marked().await, Some(CAPABILITY), "{tasks}");
    }
    // Another extension is not the tasks extension.
    let mut result = healthy();
    result["capabilities"] = json!({"extensions": {"io.modelcontextprotocol/other": {}}});
    let up = discovering(result).await;
    let px = run(&up, Era::Modern, limits()).await;
    assert_eq!(px.discover("1").await.status, 200);
    px.settle().await;
    assert_eq!(px.mark(), None);
}

#[tokio::test]
async fn a_version_mismatch_outranks_the_tasks_extension_as_it_does_for_initialize() {
    let result = json!({"supportedVersions":["2025-11-25"],
        "capabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}});
    let up = discovering(result).await;
    let px = run(&up, Era::Modern, limits()).await;
    assert_eq!(px.discover("1").await.status, 200);
    assert_eq!(px.marked().await, Some(VERSION));
}

#[tokio::test]
async fn an_unreadable_answer_marks_the_route_and_is_still_relayed() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not json", b"<html>nope</html>".to_vec()),
        ("empty body", Vec::new()),
        (
            "no result",
            br#"{"jsonrpc":"2.0","id":1}"#.to_vec(),
        ),
        (
            "result is not an object",
            br#"{"jsonrpc":"2.0","id":1,"result":[]}"#.to_vec(),
        ),
        (
            "no supportedVersions",
            br#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{}}}"#.to_vec(),
        ),
        (
            "supportedVersions is not an array",
            br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":"2026-07-28"}}"#.to_vec(),
        ),
        (
            "a version that is not a string",
            br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":[1]}}"#.to_vec(),
        ),
        (
            "capabilities is not an object",
            br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":3}}"#.to_vec(),
        ),
        (
            "extensions is not an object",
            br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"extensions":[]}}}"#.to_vec(),
        ),
        (
            "duplicate supportedVersions",
            br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2025-11-25"],"supportedVersions":["2026-07-28"]}}"#.to_vec(),
        ),
        (
            "result and error together",
            br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"]},"error":{"code":1,"message":"x"}}"#.to_vec(),
        ),
        (
            "an answer for another id",
            br#"{"jsonrpc":"2.0","id":9,"result":{"supportedVersions":["2025-11-25"]}}"#.to_vec(),
        ),
    ];
    for (why, body) in cases {
        let b = body.clone();
        let up = Up::start_raw(move |_| full(200, "application/json", &b)).await;
        let px = run(&up, Era::Modern, limits()).await;
        let r = px.discover("1").await;
        assert_eq!(r.status, 200, "{why}");
        assert_eq!(r.body(), body, "{why}: relayed untouched");
        assert_eq!(px.marked().await, Some(UNREADABLE), "{why}");
    }
}

#[tokio::test]
async fn an_answer_over_the_bound_is_unreadable() {
    let mut lim = limits();
    lim.max_json_response_bytes = 512;
    let mut result = healthy();
    result["instructions"] = json!("x".repeat(2000));
    let up = discovering(result).await;
    let px = run(&up, Era::Modern, lim).await;
    let _ = px.discover("1").await;
    assert_eq!(px.marked().await, Some(UNREADABLE));
}

#[tokio::test]
async fn a_stream_that_goes_quiet_before_the_answer_is_unreadable() {
    let mut lim = limits();
    lim.response_idle_timeout_secs = 1;
    lim.call_timeout_secs = 3;
    let (tx, reply) = sse_stream();
    let reply = Mutex::new(Some(reply));
    let up = Up::start_raw(move |_| reply.lock().unwrap().take().unwrap_or(Reply::Hang)).await;
    let px = run(&up, Era::Modern, lim).await;
    let _keep = tx;
    let _ = px.discover("1").await;
    assert_eq!(px.marked().await, Some(UNREADABLE));
}

#[tokio::test]
async fn an_sse_answer_is_judged_like_a_json_answer() {
    for (result, want) in [
        (json!({"supportedVersions":["2025-11-25"]}), Some(VERSION)),
        (healthy(), None),
    ] {
        let body = format!(
            "event: message\ndata: {}\n\n",
            json!({"jsonrpc":"2.0","id":1,"result":result})
        );
        let b = body.clone();
        let up = Up::start_raw(move |_| full(200, "text/event-stream", b.as_bytes())).await;
        let px = run(&up, Era::Modern, limits()).await;
        let r = px.discover("1").await;
        assert_eq!(r.text(), body, "relayed untouched");
        if want.is_some() {
            assert_eq!(px.marked().await, want);
        } else {
            px.settle().await;
            assert_eq!(px.mark(), None);
        }
    }
}

#[tokio::test]
async fn an_upstream_error_or_a_refused_request_does_not_mark_the_route() {
    // a JSON-RPC error answer (the upstream does not know the method)
    let up = Up::start_raw(|_| {
        full(
            200,
            "application/json",
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}"#,
        )
    })
    .await;
    let px = run(&up, Era::Modern, limits()).await;
    assert_eq!(px.discover("1").await.status, 200);
    px.settle().await;
    assert_eq!(px.mark(), None);
    // an HTTP error status
    let up = Up::start_raw(|_| full(500, "application/json", b"{}")).await;
    let px = run(&up, Era::Modern, limits()).await;
    let _ = px.discover("1").await;
    px.settle().await;
    assert_eq!(px.mark(), None);
    // a request the header checks refuse never reaches the upstream or a verdict
    let up = discovering(json!({"supportedVersions":["2025-11-25"]})).await;
    let px = run(&up, Era::Modern, limits()).await;
    let r = px
        .raw_post(
            &format!("MCP-Protocol-Version: {V}\r\n"),
            discover_body("1").as_bytes(),
        )
        .await;
    assert_eq!(r.status, 400);
    px.settle().await;
    assert_eq!((px.mark(), up.count()), (None, 0));
}

#[tokio::test]
async fn a_client_that_leaves_before_the_answer_does_not_mark_the_route() {
    let (tx, reply) = sse_stream();
    let reply = Mutex::new(Some(reply));
    let up = Up::start_raw(move |_| reply.lock().unwrap().take().unwrap_or(Reply::Hang)).await;
    let px = run(&up, Era::Modern, limits()).await;
    let req = {
        let body = discover_body("1");
        format!(
            "POST /mcp/a HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {TOKEN}\r\n\
             Content-Type: application/json\r\nMCP-Protocol-Version: {V}\r\n\
             Mcp-Method: server/discover\r\nContent-Length: {}\r\n\r\n{body}",
            px.addr,
            body.len()
        )
    };
    let mut s = tokio::net::TcpStream::connect(px.addr).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut s, req.as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(s);
    px.settle().await;
    drop(tx);
    px.settle().await;
    assert_eq!(px.mark(), None);
}

#[tokio::test]
async fn a_dual_route_keeps_the_initialize_check_and_adds_the_discover_check() {
    // an upstream that is fine for initialize and bad for discover
    let up = Up::start_raw(|s| {
        let v: Value = serde_json::from_slice(&s.body).unwrap();
        let result = if v["method"] == "initialize" {
            json!({"protocolVersion":"2025-11-25","capabilities":{}})
        } else {
            json!({"supportedVersions":["2025-11-25"]})
        };
        full(
            200,
            "application/json",
            json!({"jsonrpc":"2.0","id":v["id"],"result":result})
                .to_string()
                .as_bytes(),
        )
    })
    .await;
    let px = run(&up, Era::Dual, limits()).await;
    let r = px.initialize("1").await;
    assert_eq!(r.status, 200);
    assert!(r.has("mcp-session-id"), "the initialize check passed");
    assert_eq!(px.mark(), None);
    assert_eq!(px.discover("2").await.status, 200);
    assert_eq!(px.marked().await, Some(VERSION), "the discover check ran");

    // an upstream that is bad for initialize alone: the legacy check is as before
    let up = Up::start_raw(|s| {
        let v: Value = serde_json::from_slice(&s.body).unwrap();
        let result = if v["method"] == "initialize" {
            json!({"protocolVersion":"2025-06-18","capabilities":{}})
        } else {
            healthy()
        };
        full(
            200,
            "application/json",
            json!({"jsonrpc":"2.0","id":v["id"],"result":result})
                .to_string()
                .as_bytes(),
        )
    })
    .await;
    let px = run(&up, Era::Dual, limits()).await;
    assert_eq!(px.discover("1").await.status, 200);
    px.settle().await;
    assert_eq!(px.mark(), None, "a healthy discover");
    let r = px.initialize("2").await;
    assert!(!r.has("mcp-session-id"));
    assert_eq!(px.marked().await, Some(VERSION), "the initialize check ran");
}

#[tokio::test]
async fn a_modern_route_is_judged_by_discover_alone() {
    let up = Up::start_raw(|s| {
        let v: Value = serde_json::from_slice(&s.body).unwrap();
        full(
            200,
            "application/json",
            json!({"jsonrpc":"2.0","id":v["id"],"result":
                {"protocolVersion":"2025-06-18","capabilities":{"tasks":{}}}})
            .to_string()
            .as_bytes(),
        )
    })
    .await;
    let px = run(&up, Era::Modern, limits()).await;
    // an initialize is refused on a modern route and never judged
    let r = px.initialize("1").await;
    assert_eq!(r.status, 400);
    px.settle().await;
    assert_eq!((px.mark(), up.count()), (None, 0));
}

#[tokio::test]
async fn a_legacy_route_sends_no_discover_and_judges_none() {
    let up = Up::start(|s| {
        let id = serde_json::from_slice::<Value>(&s.body).unwrap()["id"].clone();
        full(
            200,
            "application/json",
            json!({"jsonrpc":"2.0","id":id,"result":{"supportedVersions":["2025-11-25"]}})
                .to_string()
                .as_bytes(),
        )
    })
    .await;
    let px = run(&up, Era::Legacy, limits()).await;
    // a client's discover is the empty 400 of B1, upstream untouched
    let r = px.discover("1").await;
    assert_eq!((r.status, r.wire_body.len()), (400, 0));
    // an initialize starts a session and the proxy sends nothing of its own
    let r = px.initialize("2").await;
    assert_eq!(r.status, 200);
    assert!(r.has("mcp-session-id"));
    px.settle().await;
    assert_eq!(px.mark(), None);
    assert!(
        up.seen
            .lock()
            .unwrap()
            .iter()
            .all(|s| !String::from_utf8_lossy(&s.body).contains("server/discover")),
        "no discover reached the upstream of a legacy route"
    );
}

#[tokio::test]
async fn other_modern_calls_are_not_judged_as_discover_answers() {
    // a ping answered with a result that has no `supportedVersions`
    let up = Up::start_raw(|s| {
        let v: Value = serde_json::from_slice(&s.body).unwrap();
        full(
            200,
            "application/json",
            json!({"jsonrpc":"2.0","id":v["id"],"result":{}})
                .to_string()
                .as_bytes(),
        )
    })
    .await;
    let px = run(&up, Era::Modern, limits()).await;
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{V}"}}}}}}"#
    );
    let r = px
        .raw_post(
            &format!("MCP-Protocol-Version: {V}\r\nMcp-Method: ping\r\n"),
            body.as_bytes(),
        )
        .await;
    assert_eq!(r.status, 200);
    px.settle().await;
    assert_eq!(px.mark(), None);
}

#[tokio::test]
async fn a_task_handle_on_the_modern_path_still_degrades_the_route() {
    let up = Up::start_raw(|s| {
        let v: Value = serde_json::from_slice(&s.body).unwrap();
        full(
            200,
            "application/json",
            json!({"jsonrpc":"2.0","id":v["id"],"result":{"task":{"taskId":"t-1","status":"working"}}})
                .to_string()
                .as_bytes(),
        )
    })
    .await;
    let px = run(&up, Era::Modern, limits()).await;
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"x","_meta":{{"io.modelcontextprotocol/protocolVersion":"{V}"}}}}}}"#
    );
    let r = px
        .raw_post(
            &format!("MCP-Protocol-Version: {V}\r\nMcp-Method: tools/call\r\nMcp-Name: x\r\n"),
            body.as_bytes(),
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        px.marked().await,
        Some((
            RouteState::Degraded,
            RouteReason::TaskAugmentationUnsupported
        ))
    );
    assert!(px.completed().iter().any(|c| c.cause == Cause::TaskHandle));
}
