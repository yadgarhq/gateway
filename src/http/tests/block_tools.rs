//! Block B6: the five block tools (ADR-1692), against a `block` stub that
//! records what reached it.
//!
//! Every name, field and sentence asserted here is WRITTEN OUT, never read from
//! the code under test, for the reason `tools::tests::EXPECTED` gives.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::pb::yadgar::block::v1::{Ambiguous, Block, BlockSummary};
use crate::pb::yadgar::blockapi::v1::block_service_server::{BlockService, BlockServiceServer};
use crate::pb::yadgar::blockapi::v1::*;
use crate::pb::yadgar::common::v1::{Level, Meta, Origin, Scope};
use crate::tools::{self, Output, ToolError};
use crate::upstream::{hang, BlockUpstream, MemoryUpstream, TaskUpstream};

const BLOCK_TOOLS: [&str; 5] = [
    "create_block",
    "read_blocks",
    "find_blocks",
    "edit_block",
    "remove_block",
];
const PROJECT: &str = "yadgar:project:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
/// The caller's name for [`PROJECT`] (ADR-1781): what every answer must carry.
const NAME: &str = "acme/web";

/// The read set the gateway hands `tools::call`: the resolved project first.
fn reach() -> Vec<(String, String)> {
    vec![(PROJECT.to_string(), NAME.to_string())]
}
const BLOCK_ID: &str = "yadgar:block:0192f3c1-8a4e-7c2d-9b11-000000000001";
const BUDGET: &str = "BLOCK_BUDGET: 10 blocks, 4096 of 16384 bytes";
const SEEDED: &str = "SEEDED_READ_ONLY: governed";

/// Every request that reached the stub, by RPC, in order.
#[derive(Default)]
struct Seen {
    rpcs: Mutex<Vec<&'static str>>,
    creates: Mutex<Vec<CreateBlockRequest>>,
    reads: Mutex<Vec<ReadBlocksRequest>>,
    finds: Mutex<Vec<FindBlocksRequest>>,
    edits: Mutex<Vec<EditBlockRequest>>,
    removes: Mutex<Vec<RemoveBlockRequest>>,
}

/// `block`, answering every RPC with `refusal` when one is set, and the next
/// page token `next` on `FindBlocks`.
struct Stub {
    seen: Arc<Seen>,
    refusal: Option<tonic::Status>,
    next: String,
}

fn meta(id: &str) -> Meta {
    Meta {
        id: id.into(),
        version: 3,
        project_id: PROJECT.into(),
        ..Meta::default()
    }
}

impl Stub {
    fn answer<T>(&self, rpc: &'static str, ok: T) -> Result<tonic::Response<T>, tonic::Status> {
        self.seen.rpcs.lock().unwrap().push(rpc);
        match &self.refusal {
            Some(status) => Err(status.clone()),
            None => Ok(tonic::Response::new(ok)),
        }
    }
}

#[tonic::async_trait]
impl BlockService for Stub {
    async fn create_block(
        &self,
        request: tonic::Request<CreateBlockRequest>,
    ) -> Result<tonic::Response<CreateBlockResponse>, tonic::Status> {
        self.seen.creates.lock().unwrap().push(request.into_inner());
        self.answer(
            "CreateBlock",
            CreateBlockResponse {
                meta: Some(meta(BLOCK_ID)),
            },
        )
    }

    async fn read_blocks(
        &self,
        request: tonic::Request<ReadBlocksRequest>,
    ) -> Result<tonic::Response<ReadBlocksResponse>, tonic::Status> {
        self.seen.reads.lock().unwrap().push(request.into_inner());
        self.answer(
            "ReadBlocks",
            ReadBlocksResponse {
                blocks: vec![
                    Block {
                        meta: Some(meta("yadgar:block:s")),
                        level: Level::System as i32,
                        name: "style".into(),
                        byte_cap: 2048,
                        content: "line one\nline two".into(),
                        ..Block::default()
                    },
                    Block {
                        meta: Some(meta(BLOCK_ID)),
                        level: Level::User as i32,
                        name: "gotchas".into(),
                        byte_cap: 2048,
                        content: "g".into(),
                        ..Block::default()
                    },
                ],
                ambiguous: vec![Ambiguous {
                    name: "review".into(),
                    team_ids: vec!["yadgar:team:a".into(), "yadgar:team:b".into()],
                }],
            },
        )
    }

    async fn find_blocks(
        &self,
        request: tonic::Request<FindBlocksRequest>,
    ) -> Result<tonic::Response<FindBlocksResponse>, tonic::Status> {
        self.seen.finds.lock().unwrap().push(request.into_inner());
        self.answer(
            "FindBlocks",
            FindBlocksResponse {
                blocks: vec![BlockSummary {
                    id: BLOCK_ID.into(),
                    version: 3,
                    level: Level::Team as i32,
                    name: "gotchas".into(),
                    byte_cap: 4096,
                    content_bytes: 17,
                    updated_at: None,
                    project: "acme/web".into(),
                    shadowed: true,
                    shadowed_by: Level::System as i32,
                    origin: Origin::User as i32,
                }],
                next_page_token: self.next.clone(),
            },
        )
    }

    async fn edit_block(
        &self,
        request: tonic::Request<EditBlockRequest>,
    ) -> Result<tonic::Response<EditBlockResponse>, tonic::Status> {
        self.seen.edits.lock().unwrap().push(request.into_inner());
        self.answer(
            "EditBlock",
            EditBlockResponse {
                meta: Some(meta(BLOCK_ID)),
            },
        )
    }

    async fn remove_block(
        &self,
        request: tonic::Request<RemoveBlockRequest>,
    ) -> Result<tonic::Response<RemoveBlockResponse>, tonic::Status> {
        self.seen.removes.lock().unwrap().push(request.into_inner());
        self.answer("RemoveBlock", RemoveBlockResponse {})
    }

    async fn sync_blocks(
        &self,
        _: tonic::Request<SyncBlocksRequest>,
    ) -> Result<tonic::Response<SyncBlocksResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "the gateway never syncs blocks",
        ))
    }
}

/// Serve a stub on an ephemeral port, bound before it is served.
async fn stub_with(refusal: Option<tonic::Status>, next: &str) -> (BlockUpstream, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    let served = Stub {
        seen: Arc::clone(&seen),
        refusal,
        next: next.into(),
    };
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(BlockServiceServer::new(served))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    (BlockUpstream::new(channel, Duration::from_secs(16)), seen)
}

async fn stub(refusal: Option<tonic::Status>) -> (BlockUpstream, Arc<Seen>) {
    stub_with(refusal, "").await
}

/// The attested scope, with fields a test can recognise on arrival.
fn scope() -> Scope {
    Scope {
        user_id: "user-sentinel".into(),
        project_id: PROJECT.into(),
        request_id: "req-b6".into(),
        team_ids: vec!["yadgar:team:sentinel".into()],
        project_class: crate::pb::yadgar::common::v1::ScopeProjectClass::Org as i32,
        ..Scope::default()
    }
}

/// An upstream that never dials: no block tool may reach it.
fn closed() -> crate::upstream::Upstream {
    crate::upstream::Upstream::new(
        tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(16),
    )
}

async fn run(block: &BlockUpstream, name: &str, args: Value) -> Result<Output, ToolError> {
    let (task, memory): (TaskUpstream, MemoryUpstream) = (closed(), closed());
    let memory = tools::MemoryHop {
        upstream: &memory,
        queued: false,
    };
    tools::call(
        tools::Hops {
            task: &task,
            memory,
            wiki: None,
            block,
            agent_prompt: &closed(),
            adr: None,
            recall: None,
        },
        scope(),
        name,
        &args,
        &reach(),
    )
    .await
}

fn ok(outcome: Result<Output, ToolError>) -> Output {
    match outcome {
        Ok(out) => out,
        Err(e) => panic!("expected an answer, got {e:?}"),
    }
}

fn refused(outcome: Result<Output, ToolError>) -> ToolError {
    match outcome {
        Ok(out) => panic!("expected a refusal, got {}", out.content),
        Err(e) => e,
    }
}

fn tool(name: &str) -> Value {
    tools::definitions()
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("{name} is listed"))
}

// ── membership, module, kind ────────────────────────────────────────────────

#[test]
fn served_ends_with_the_five_block_tools_each_once() {
    // After the eleven task, project and memory names and the six wiki names.
    assert_eq!(&tools::SERVED[17..22], &BLOCK_TOOLS);
    for name in BLOCK_TOOLS {
        assert_eq!(
            tools::SERVED.iter().filter(|n| **n == name).count(),
            1,
            "{name} is served once"
        );
        assert_eq!(tools::label_for(name), Some(name));
    }
}

#[test]
fn each_block_tool_belongs_to_block_and_only_two_read() {
    for name in BLOCK_TOOLS {
        assert_eq!(tools::module_for(name), Some("block"), "{name}");
    }
    for name in ["read_blocks", "find_blocks"] {
        assert!(!tools::is_write(name), "{name} only reads");
    }
    for name in ["create_block", "edit_block", "remove_block"] {
        assert!(tools::is_write(name), "{name} writes");
    }
}

// ── schemas ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn every_block_schema_and_call_refuses_an_unknown_property() {
    let (block, seen) = stub(None).await;
    for name in BLOCK_TOOLS {
        let schema = &tool(name)["inputSchema"];
        assert_eq!(schema["type"], "object", "{name}");
        assert_eq!(schema["additionalProperties"], false, "{name}");
        let err = refused(run(&block, name, json!({ "id": BLOCK_ID, "contents": "x" })).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m.contains("`contents`")),
            "{name}: {err:?}"
        );
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

#[test]
fn edit_and_remove_take_no_idempotency_key_and_edit_takes_no_patch() {
    for name in ["edit_block", "remove_block"] {
        let properties = &tool(name)["inputSchema"]["properties"];
        assert!(properties.get("idempotency_key").is_none(), "{name}");
    }
    let properties = &tool("edit_block")["inputSchema"]["properties"];
    for field in ["patch", "old", "append"] {
        assert!(properties.get(field).is_none(), "edit_block has {field}");
    }
    assert!(tool("create_block")["inputSchema"]["properties"]
        .get("idempotency_key")
        .is_some());
}

// ── requests ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn create_block_sends_the_attested_scope_and_the_callers_key() {
    let (block, seen) = stub(None).await;
    let out = ok(run(
        &block,
        "create_block",
        json!({ "name": "gotchas", "content": "g", "idempotency_key": "k" }),
    )
    .await);
    assert_eq!(
        out.content,
        json!({ "id": BLOCK_ID, "version": 3, "project_id": NAME })
    );
    assert_eq!(out.rows, 1);
    let creates = seen.creates.lock().unwrap();
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0].scope, Some(scope()));
    assert_eq!(creates[0].idempotency.as_ref().unwrap().key, "k");
    assert_eq!(creates[0].name, "gotchas");
    assert_eq!(creates[0].content, "g");
    assert_eq!(
        creates[0].byte_cap, 0,
        "no byte_cap sent: the module's default"
    );
}

#[tokio::test]
async fn create_block_with_no_key_sends_a_fresh_key_per_call() {
    let (block, seen) = stub(None).await;
    for _ in 0..2 {
        ok(run(
            &block,
            "create_block",
            json!({ "name": "gotchas", "content": "g", "byte_cap": 4096 }),
        )
        .await);
    }
    let creates = seen.creates.lock().unwrap();
    let keys: Vec<&str> = creates
        .iter()
        .map(|c| c.idempotency.as_ref().unwrap().key.as_str())
        .collect();
    assert!(keys.iter().all(|k| !k.is_empty()), "{keys:?}");
    assert_ne!(keys[0], keys[1], "a fresh key per call");
    assert_eq!(creates[0].byte_cap, 4096);
}

#[tokio::test]
async fn edit_and_remove_send_a_fresh_key_per_call_and_refuse_a_callers_key() {
    let (block, seen) = stub(None).await;
    for _ in 0..2 {
        ok(run(
            &block,
            "edit_block",
            json!({ "id": BLOCK_ID, "expect_version": 1, "content": "x" }),
        )
        .await);
        ok(run(
            &block,
            "remove_block",
            json!({ "id": BLOCK_ID, "expect_version": 1 }),
        )
        .await);
    }
    let edit_keys: Vec<String> = seen
        .edits
        .lock()
        .unwrap()
        .iter()
        .map(|e| e.idempotency.as_ref().unwrap().key.clone())
        .collect();
    let remove_keys: Vec<String> = seen
        .removes
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.idempotency.as_ref().unwrap().key.clone())
        .collect();
    for keys in [&edit_keys, &remove_keys] {
        assert!(keys.iter().all(|k| !k.is_empty()), "{keys:?}");
        assert_ne!(keys[0], keys[1], "a fresh key per call");
    }
    for (name, args) in [
        (
            "edit_block",
            json!({ "id": BLOCK_ID, "expect_version": 1, "content": "x", "idempotency_key": "k" }),
        ),
        (
            "remove_block",
            json!({ "id": BLOCK_ID, "expect_version": 1, "idempotency_key": "k" }),
        ),
    ] {
        let err = refused(run(&block, name, args).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m.contains("`idempotency_key`")),
            "{name}: {err:?}"
        );
    }
}

#[tokio::test]
async fn edit_block_sends_the_mask_of_the_fields_named() {
    let (block, seen) = stub(None).await;
    let out = ok(run(
        &block,
        "edit_block",
        json!({ "id": BLOCK_ID, "expect_version": 1, "content": "x" }),
    )
    .await);
    assert_eq!(
        out.content,
        json!({ "id": BLOCK_ID, "version": 3, "project_id": NAME })
    );
    ok(run(
        &block,
        "edit_block",
        json!({ "id": BLOCK_ID, "expect_version": 2, "byte_cap": 4096 }),
    )
    .await);
    {
        let edits = seen.edits.lock().unwrap();
        assert_eq!(edits[0].mask.as_ref().unwrap().paths, ["content"]);
        assert_eq!(edits[0].content, "x");
        assert_eq!(edits[0].expect_version, 1);
        assert_eq!(edits[0].id, BLOCK_ID);
        assert_eq!(edits[0].scope, Some(scope()));
        assert_eq!(edits[1].mask.as_ref().unwrap().paths, ["byte_cap"]);
        assert_eq!(edits[1].byte_cap, 4096);
    }
    let err = refused(
        run(
            &block,
            "edit_block",
            json!({ "id": BLOCK_ID, "expect_version": 1 }),
        )
        .await,
    );
    assert!(matches!(err, ToolError::Invalid(_)), "{err:?}");
}

#[tokio::test]
async fn remove_block_answers_the_id() {
    let (block, seen) = stub(None).await;
    let out = ok(run(
        &block,
        "remove_block",
        json!({ "id": BLOCK_ID, "expect_version": 3 }),
    )
    .await);
    assert_eq!(out.content, json!({ "id": BLOCK_ID, "removed": true }));
    let removes = seen.removes.lock().unwrap();
    assert_eq!(removes[0].id, BLOCK_ID);
    assert_eq!(removes[0].expect_version, 3);
    assert_eq!(removes[0].scope, Some(scope()));
}

// ── answers ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn read_blocks_lists_each_block_whole_then_each_ambiguous_name() {
    let (block, seen) = stub(None).await;
    let out = ok(run(&block, "read_blocks", json!({})).await);
    assert_eq!(
        out.content,
        json!({
            "blocks": [
                { "name": "style", "level": "system", "content": "line one\nline two",
                  "id": "yadgar:block:s", "version": 3 },
                { "name": "gotchas", "level": "user", "content": "g",
                  "id": BLOCK_ID, "version": 3 },
            ],
            "ambiguous": [
                { "name": "review", "team_ids": ["yadgar:team:a", "yadgar:team:b"] },
            ],
        })
    );
    assert_eq!(out.rows, 2);
    let reads = seen.reads.lock().unwrap();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].scope, Some(scope()));
    assert!(!out.content.to_string().contains("handle"));
}

#[tokio::test]
async fn find_blocks_forwards_the_page_and_lists_summaries_with_no_content() {
    let (block, seen) = stub(None).await;
    let out = ok(run(&block, "find_blocks", json!({})).await);
    assert_eq!(
        out.content,
        json!({
            "blocks": [{
                "id": BLOCK_ID, "version": 3, "name": "gotchas", "level": "team",
                "project": "acme/web", "byte_cap": 4096, "content_bytes": 17,
                "shadowed": true,
            }],
        }),
        "no next_page_token when the module sent none"
    );
    assert_eq!(out.rows, 1);
    let (block, paged) = stub_with(None, "t2").await;
    let out = ok(run(
        &block,
        "find_blocks",
        json!({ "page_size": 2, "page_token": "t" }),
    )
    .await);
    assert_eq!(out.content["next_page_token"], "t2");
    for (finds, size, token) in [(&seen.finds, 0, ""), (&paged.finds, 2, "t")] {
        let finds = finds.lock().unwrap();
        assert_eq!(finds.len(), 1);
        assert_eq!(finds[0].scope, Some(scope()));
        assert_eq!(finds[0].page_size, size);
        assert_eq!(finds[0].page_token, token);
    }
    assert!(out.content["blocks"][0].get("content").is_none());
}

// ── refusals (ADR-1625) ─────────────────────────────────────────────────────

#[tokio::test]
async fn block_budget_reaches_the_caller_byte_for_byte() {
    let (block, _) = stub(Some(tonic::Status::resource_exhausted(BUDGET))).await;
    for (name, args) in [
        ("create_block", json!({ "name": "gotchas", "content": "g" })),
        (
            "edit_block",
            json!({ "id": BLOCK_ID, "expect_version": 1, "byte_cap": 8192 }),
        ),
    ] {
        let err = refused(run(&block, name, args).await);
        assert_eq!(err.to_string(), BUDGET, "{name}");
    }
}

#[tokio::test]
async fn seeded_read_only_reaches_the_caller_byte_for_byte() {
    let (block, seen) = stub(Some(tonic::Status::failed_precondition(SEEDED))).await;
    for (name, args) in [
        (
            "edit_block",
            json!({ "id": BLOCK_ID, "expect_version": 1, "content": "x" }),
        ),
        (
            "remove_block",
            json!({ "id": BLOCK_ID, "expect_version": 1 }),
        ),
    ] {
        let err = refused(run(&block, name, args).await);
        assert_eq!(err.to_string(), SEEDED, "{name}");
    }
    assert_eq!(*seen.rpcs.lock().unwrap(), ["EditBlock", "RemoveBlock"]);
}

#[tokio::test]
async fn an_unavailable_block_keeps_tonics_rendering() {
    let (block, _) = stub(Some(tonic::Status::unavailable("m"))).await;
    let err = refused(run(&block, "read_blocks", json!({})).await);
    assert_eq!(err.to_string(), tonic::Status::unavailable("m").to_string());
    assert_ne!(
        err.to_string(),
        tonic::Status::unavailable(crate::tools::reason::TRANSPORT_FAILED).to_string()
    );
}

// ── the deadline (ADR-1019) ─────────────────────────────────────────────────

/// Every block RPC STATES its deadline as `grpc-timeout`, read off the raw
/// headers on arrival by `hang::Block` (a recording hook, not a race: the
/// header is recorded before anything can drop the handler, #1245).
#[tokio::test]
async fn every_block_rpc_states_its_deadline_and_answers_its_timeout() {
    const BOUND: Duration = Duration::from_secs(1);
    for (name, rpc, args) in [
        (
            "create_block",
            "CreateBlock",
            json!({ "name": "gotchas", "content": "g" }),
        ),
        ("read_blocks", "ReadBlocks", json!({})),
        ("find_blocks", "FindBlocks", json!({})),
        (
            "edit_block",
            "EditBlock",
            json!({ "id": BLOCK_ID, "expect_version": 1, "content": "x" }),
        ),
        (
            "remove_block",
            "RemoveBlock",
            json!({ "id": BLOCK_ID, "expect_version": 1 }),
        ),
    ] {
        let seen = Arc::new(hang::Seen::default());
        let block = BlockUpstream::new(hang::serve(hang::Block(Arc::clone(&seen))).await, BOUND);
        let started = Instant::now();
        let outcome = run(&block, name, args).await;
        let took = started.elapsed();
        assert!(
            took < BOUND + Duration::from_millis(500),
            "{name} took {took:?}"
        );
        match outcome {
            Err(ToolError::Upstream(s)) => {
                assert_eq!(s.code(), tonic::Code::DeadlineExceeded, "{name}: {s}");
                assert_eq!(s.message(), "block did not answer within 1s", "{name}");
            }
            Err(e) => panic!("{name}: expected an upstream deadline, got {e:?}"),
            Ok(_) => panic!("{name} cannot succeed against a block that never answers"),
        }
        let arrivals = seen.arrivals();
        assert_eq!(
            arrivals.iter().map(|a| a.path.as_str()).collect::<Vec<_>>(),
            [format!("/yadgar.blockapi.v1.BlockService/{rpc}")],
            "{name}: exactly one RPC reaches block"
        );
        let stated = arrivals[0]
            .timeout
            .unwrap_or_else(|| panic!("{name} must carry grpc-timeout (ADR-1019)"));
        assert!(stated <= BOUND, "{name} stated {stated:?}");
        assert!(
            stated >= BOUND - Duration::from_millis(500),
            "{name} stated {stated:?}, far below its {BOUND:?} deadline"
        );
    }
}
