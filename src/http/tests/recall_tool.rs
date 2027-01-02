//! Recall R5 through the router: the `recall` tool's rate limit, its offer,
//! and what it leaves in logs and metrics (D77).

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::{capture, post, state_with};
use crate::attest::Attestation;
use crate::http::AppState;
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};
use crate::pb::yadgar::recall::v1::recall_service_server::{RecallService, RecallServiceServer};
use crate::pb::yadgar::recall::v1::{Hit, RecallRequest, RecallResponse};
use crate::tools::handle::{Handles, Pending, Store};

const PROJECT: &str = "acme/demo";

struct Stub(Arc<Mutex<u32>>);

#[tonic::async_trait]
impl RecallService for Stub {
    async fn recall(
        &self,
        _request: tonic::Request<RecallRequest>,
    ) -> Result<tonic::Response<RecallResponse>, tonic::Status> {
        *self.0.lock().unwrap() += 1;
        Ok(tonic::Response::new(RecallResponse {
            hits: vec![Hit {
                urn: "yadgar:memory:one".into(),
                snippet: "the borrow checker".into(),
                score: 0.5,
                provider: "memory".into(),
                tags: vec![],
                anchor: String::new(),
                heading_path: vec![],
            }],
            reranked: true,
            ..RecallResponse::default()
        }))
    }
}

async fn upstream(calls: Arc<Mutex<u32>>) -> crate::upstream::RecallUpstream {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(RecallServiceServer::new(Stub(calls)))
            .serve_with_incoming(incoming)
            .await
    });
    crate::upstream::RecallUpstream::new(
        tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .expect("a URI")
            .connect_lazy(),
        Duration::from_secs(16),
    )
}

/// A store that keeps entries, and refuses to be read while `reads_allowed`
/// is false: a read then is a test failure.
#[derive(Default)]
struct Kept {
    entries: Mutex<HashMap<String, Vec<u8>>>,
    reads: Mutex<u32>,
    reads_forbidden: Mutex<bool>,
}

struct Shared(Arc<Kept>);

impl Store for Shared {
    fn put(&self, key: String, value: Vec<u8>, _ttl: Duration) -> Pending<'_, ()> {
        Box::pin(async move {
            self.0.entries.lock().unwrap().insert(key, value);
            Ok(())
        })
    }

    fn get(&self, key: String) -> Pending<'_, Option<Vec<u8>>> {
        Box::pin(async move {
            assert!(
                !*self.0.reads_forbidden.lock().unwrap(),
                "the handle cache was read"
            );
            *self.0.reads.lock().unwrap() += 1;
            Ok(self.0.entries.lock().unwrap().get(&key).cloned())
        })
    }
}

/// A trusted-headers gateway with a recall, the per-module `limits`
/// (fallback 600:600) on one replica, so a 1:1 bucket refuses the second call.
async fn gateway(limits: &str) -> (Arc<AppState>, Arc<Mutex<u32>>, Arc<Kept>) {
    let calls = Arc::new(Mutex::new(0));
    let kept = Arc::new(Kept::default());
    let recall = crate::tools::Recall {
        upstream: upstream(Arc::clone(&calls)).await,
        handles: Handles::new(
            Arc::new(Shared(Arc::clone(&kept))),
            Duration::from_secs(3600),
            131_072,
        ),
    };
    let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
    {
        let s = Arc::get_mut(&mut state).expect("the state is not shared yet");
        s.recall = Some(recall);
        s.limiter = crate::limit::Limiter::new(
            "127.0.0.1:1",
            None,
            crate::limit::Limits::parse(limits, "600:600").expect("the limits parse"),
            Duration::from_millis(200),
            1,
            None,
        )
        .expect("the limiter opens");
    }
    (state, calls, kept)
}

fn envelope(method: &str, params: Value) -> String {
    let mut params = params;
    params["_meta"] = json!({
        meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
        meta_keys::CLIENT_CAPABILITIES: {},
    });
    json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string()
}

async fn recall(state: Arc<AppState>, user: &str, args: Value) -> (StatusCode, Value) {
    let req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, "recall")
        .header("x-yadgar-project", PROJECT)
        .header("x-yadgar-user", user)
        .header("x-yadgar-instance", "i1")
        .body(Body::from(envelope(
            "tools/call",
            json!({ "name": "recall", "arguments": args }),
        )))
        .expect("request");
    answer(state, req).await
}

async fn answer(state: Arc<AppState>, req: axum::http::Request<Body>) -> (StatusCode, Value) {
    let resp = crate::http::router(state)
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    (
        status,
        serde_json::from_slice(&bytes).expect("the body is JSON"),
    )
}

fn handle_of(body: &Value) -> String {
    body["result"]["structuredContent"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("a handle in {body}"))
        .to_string()
}

/// Run `body` on a current-thread runtime under a local metrics recorder,
/// and return its output with every metric key, label and value it recorded,
/// rendered as text.
fn measured<F: Future>(body: impl FnOnce() -> F) -> (F::Output, String) {
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let out = metrics::with_local_recorder(&recorder, || rt.block_on(body()));
    let emitted = snapshotter.snapshot().into_vec();
    let text = emitted
        .iter()
        .map(|(key, unit, description, value)| {
            format!("{key:?} {unit:?} {description:?} {value:?}")
        })
        .collect::<Vec<_>>()
        .join("\n");
    (out, text)
}

// ── D74: expansion is rate limited ─────────────────────────────────────────

/// An expansion spends a `recall.read` token, as a query does, and a caller
/// with none left gets the rate-limit answer before any handle-cache read.
#[test]
fn a_throttled_expansion_is_refused_before_any_cache_read() {
    let ((), _) = measured(|| async {
        let (state, calls, kept) = gateway("recall.read=1:1").await;
        let (status, body) = recall(Arc::clone(&state), "max", json!({ "query": "borrow" })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let h = handle_of(&body);

        *kept.reads_forbidden.lock().unwrap() = true;
        let (status, body) = recall(state, "max", json!({ "handle": h })).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(*kept.reads.lock().unwrap(), 0, "no handle-cache read");
        assert_eq!(*calls.lock().unwrap(), 1);
    });
}

/// The other order: an expansion spends the token a later query then lacks.
#[test]
fn an_expansion_spends_the_token_a_query_would() {
    let ((), _) = measured(|| async {
        let (state, calls, kept) = gateway("recall.read=2:2").await;
        let (_, body) = recall(Arc::clone(&state), "max", json!({ "query": "borrow" })).await;
        let h = handle_of(&body);
        let (status, body) = recall(Arc::clone(&state), "max", json!({ "handle": h })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(*kept.reads.lock().unwrap(), 1);
        let (status, body) = recall(state, "max", json!({ "query": "borrow" })).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(
            *calls.lock().unwrap(),
            1,
            "the third call reached no recall"
        );
    });
}

// ── D77: handles never enter logs or metrics ───────────────────────────────

#[test]
fn no_log_line_and_no_metric_carries_the_handle() {
    let (captured, _guard) = capture();
    let (h, metrics) = measured(|| async {
        let (state, _, _) = gateway("recall.read=600:600").await;
        let (_, body) = recall(Arc::clone(&state), "max", json!({ "query": "borrow" })).await;
        let h = handle_of(&body);
        let (status, body) = recall(state, "max", json!({ "handle": h.clone() })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body["result"]["structuredContent"]["results"].is_array(),
            "{body}"
        );
        h
    });
    let logs = String::from_utf8(captured.0.lock().expect("log buffer").clone()).expect("utf8");
    assert!(
        !metrics.is_empty(),
        "the recorder saw no metric at all, which is what a second metrics facade looks like"
    );
    assert!(
        metrics.contains("recall"),
        "the calls were measured: {metrics}"
    );
    assert!(
        !metrics.contains(&h),
        "a metric carries the handle: {metrics}"
    );
    assert!(!logs.contains(&h), "a log line carries the handle: {logs}");
}

// ── the offer ───────────────────────────────────────────────────────────────

async fn listed(state: Arc<AppState>) -> Vec<String> {
    let req = post()
        .header(headers::METHOD, "tools/list")
        .body(Body::from(envelope("tools/list", json!({}))))
        .expect("request");
    let (_, body) = answer(state, req).await;
    body["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn tools_list_names_recall_only_where_a_recall_is_configured() {
    let without = state_with(Attestation::TrustedHeaders, Vec::new());
    assert!(!listed(Arc::clone(&without))
        .await
        .contains(&"recall".to_string()));
    let (with, _, _) = gateway("recall.read=600:600").await;
    assert!(listed(with).await.contains(&"recall".to_string()));

    // With none, a call is the unknown-tool error, refused before attestation:
    // no identity header is needed to be told so.
    let req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, "recall")
        .body(Body::from(envelope(
            "tools/call",
            json!({ "name": "recall", "arguments": { "query": "borrow" } }),
        )))
        .expect("request");
    let (_, body) = answer(without, req).await;
    let text = body.to_string();
    assert!(text.contains("unknown tool"), "{text}");
}
