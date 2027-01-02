//! Recall R5: the D77 handle cache against a REAL Valkey (ADR-1667).
//!
//! `src/tools/tests/recall.rs` pins the tool against an in-memory store. This
//! file pins the one thing that store cannot: that `tools::handle::Valkey`,
//! dialled through the rate limiter's own `redis::Client`, writes the whole
//! `RecallResponse` under `(user_id, handle)` with the configured TTL, reads
//! it back, and answers `no_handle: "cache_unavailable"` when the cache is not
//! there.
//!
//! **THE SUITE'S VALKEY, AS `tests/rate_limit.rs` USES IT**: `YADGAR_TEST_VALKEY`,
//! the service container the shared CI workflow runs beside every Rust
//! repository. Unset locally, every case prints a loud skip; unset in CI, it
//! fails (`tests/common`). Run locally with:
//!
//! ```text
//! podman run -d --rm --name valkey-test -p 16379:6379 \
//!     docker.io/valkey/valkey:9.1.1 --save "" --appendonly no
//! YADGAR_TEST_VALKEY=127.0.0.1:16379 cargo test --test recall_handle_valkey
//! ```

use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use serde_json::{json, Value};

mod common;
use common::addr;

use yadgar_gateway::limit::{Limiter, Limits};
use yadgar_gateway::pb::yadgar::common::v1::Scope;
use yadgar_gateway::pb::yadgar::recall::v1::recall_service_server::{
    RecallService, RecallServiceServer,
};
use yadgar_gateway::pb::yadgar::recall::v1::{Hit, RecallRequest, RecallResponse};
use yadgar_gateway::tools::handle::{self, Handles, Valkey};
use yadgar_gateway::tools::{call, Hops, MemoryHop, Output, Recall, ToolError};
use yadgar_gateway::upstream::Upstream;

const TTL: Duration = Duration::from_secs(120);

fn answer() -> RecallResponse {
    RecallResponse {
        hits: vec![Hit {
            urn: "yadgar:memory:one".into(),
            snippet: "the borrow checker".into(),
            score: 0.75,
            provider: "memory".into(),
            tags: vec![],
            anchor: String::new(),
            heading_path: vec![],
        }],
        degraded_providers: vec!["wiki".into()],
        reranked: true,
        ..RecallResponse::default()
    }
}

struct Stub;

#[tonic::async_trait]
impl RecallService for Stub {
    async fn recall(
        &self,
        _request: tonic::Request<RecallRequest>,
    ) -> Result<tonic::Response<RecallResponse>, tonic::Status> {
        Ok(tonic::Response::new(answer()))
    }
}

async fn recall_upstream() -> Upstream {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(RecallServiceServer::new(Stub))
            .serve_with_incoming(incoming)
            .await
    });
    Upstream::new(
        tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .expect("a URI")
            .connect_lazy(),
        Duration::from_secs(2),
    )
}

fn closed() -> Upstream {
    Upstream::new(
        tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(16),
    )
}

/// The recall hop, its handle cache dialled through a limiter's client at
/// `cache`, as `main` builds it.
async fn hop(cache: &str) -> Recall {
    let limiter = Limiter::new(
        cache,
        None,
        Limits::parse("recall.read=600:600", "600:600").expect("the limits parse"),
        Duration::from_millis(500),
        1,
        None,
    )
    .expect("the limiter opens");
    Recall {
        upstream: recall_upstream().await,
        handles: Handles::new(Arc::new(Valkey::new(limiter.client())), TTL, 131_072),
    }
}

async fn run(recall: &Recall, user: &str, args: Value) -> Result<Output, ToolError> {
    let (task, memory, block, agent_prompt) = (closed(), closed(), closed(), closed());
    call(
        Hops {
            task: &task,
            memory: MemoryHop {
                upstream: &memory,
                queued: false,
            },
            wiki: None,
            block: &block,
            agent_prompt: &agent_prompt,
            adr: None,
            recall: Some(recall),
        },
        Scope {
            user_id: user.into(),
            request_id: "req-r5-valkey".into(),
            ..Scope::default()
        },
        "recall",
        &args,
        &[],
    )
    .await
}

fn content(outcome: Result<Output, ToolError>) -> Value {
    match outcome {
        Ok(out) => out.content,
        Err(e) => panic!("expected an answer, got {e:?}"),
    }
}

async fn raw(cache: &str) -> redis::aio::MultiplexedConnection {
    redis::Client::open(format!("redis://{cache}"))
        .expect("a client")
        .get_multiplexed_async_connection()
        .await
        .expect("the test reaches the suite's valkey")
}

/// The whole `RecallResponse` is under `(user_id, handle)` with the TTL, and
/// the same user's expansion answers the full form from it.
#[tokio::test]
async fn the_full_response_is_kept_under_the_user_and_handle_with_the_ttl() {
    let Some(cache) = addr() else { return };
    let recall = hop(&cache).await;
    let compact = content(run(&recall, "user-r5", json!({ "query": "borrow" })).await);
    let h = compact["handle"].as_str().expect("a handle").to_string();

    let key = handle::key("user-r5", &h);
    let mut conn = raw(&cache).await;
    let stored: Vec<u8> = redis::cmd("GET")
        .arg(&key)
        .query_async(&mut conn)
        .await
        .expect("GET");
    assert_eq!(
        RecallResponse::decode(stored.as_slice()).expect("a RecallResponse"),
        answer()
    );
    let ttl: i64 = redis::cmd("TTL")
        .arg(&key)
        .query_async(&mut conn)
        .await
        .expect("TTL");
    assert!(
        (110..=120).contains(&ttl),
        "the entry lives recall.handleTtlSeconds: {ttl}"
    );

    let full = content(run(&recall, "user-r5", json!({ "handle": h.clone() })).await);
    assert_eq!(full["results"][0]["urn"], "yadgar:memory:one");
    assert_eq!(full["results"][0]["score"], 0.75);
    assert_eq!(full["degraded"], json!(["wiki"]));

    match run(&recall, "someone-else", json!({ "handle": h })).await {
        Err(e) => assert!(
            e.to_string()
                .contains("expired or evicted; run the query again"),
            "{e}"
        ),
        Ok(out) => panic!("another user expanded the handle: {}", out.content),
    }
}

/// A cache that is not there: the answer is the full form inline with
/// `no_handle: "cache_unavailable"`, and the call does not fail (D77).
#[tokio::test]
async fn an_absent_cache_answers_the_full_form_inline() {
    // Not the suite's Valkey: an address nothing serves. This case needs no
    // container, so it runs everywhere.
    let recall = hop("127.0.0.1:1").await;
    let body = content(run(&recall, "user-r5", json!({ "query": "borrow" })).await);
    assert_eq!(body["no_handle"], "cache_unavailable");
    assert!(body.get("handle").is_none(), "{body}");
    assert_eq!(body["results"][0]["urn"], "yadgar:memory:one");
}
