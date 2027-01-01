//! Memory M6: the five memory tools (ADR-1640), against a `memory` stub that
//! records what reached it.
//!
//! Every name, field and sentence asserted here is WRITTEN OUT, never read from
//! the code under test, for the reason `EXPECTED` gives.

use std::sync::{Arc, Mutex};

use crate::pb::yadgar::common::v1::{Meta, Visibility};
use crate::pb::yadgar::memory::v1::{Memory, MemorySummary};
use crate::pb::yadgar::memoryapi::v1::memory_service_server::{MemoryService, MemoryServiceServer};
use crate::pb::yadgar::memoryapi::v1::*;
use crate::pb::yadgar::tag::v1::{ResolvedTag, Tag, TagStatus};
use crate::upstream::MemoryUpstream;

use super::*;

const MEMORY_TOOLS: [&str; 5] = [
    "create_memory",
    "read_memory",
    "find_memories",
    "edit_memory",
    "remove_memory",
];
const PROJECT: &str = "yadgar:project:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
/// The caller's name for [`PROJECT`] (ADR-1781): what every answer must carry.
const NAME: &str = "acme/web";

/// The read set the gateway hands `tools::call`: the resolved project first.
fn reach() -> Vec<(String, String)> {
    vec![(PROJECT.to_string(), NAME.to_string())]
}
const MEMORY_ID: &str = "yadgar:memory:0192f3c1-8a4e-7c2d-9b11-000000000001";
const OTHER_ID: &str = "yadgar:memory:0192f3c1-8a4e-7c2d-9b11-000000000002";
const DECISION_ID: &str = "yadgar:tag:0192f3c1-8a4e-7c2d-9b11-00000000000d";
const ALIAS_ID: &str = "yadgar:tag:0192f3c1-8a4e-7c2d-9b11-00000000000a";

/// Every request that reached the stub, by RPC, in order.
#[derive(Default)]
struct Seen {
    rpcs: Mutex<Vec<&'static str>>,
    creates: Mutex<Vec<CreateMemoryRequest>>,
    submits: Mutex<Vec<SubmitMemoryRequest>>,
    reads: Mutex<Vec<ReadMemoryRequest>>,
    batches: Mutex<Vec<BatchReadMemoriesRequest>>,
    finds: Mutex<Vec<FindMemoriesRequest>>,
    edits: Mutex<Vec<EditMemoryRequest>>,
    removes: Mutex<Vec<RemoveMemoryRequest>>,
}

/// `memory`, answering every RPC with `refusal` when one is set.
struct Stub {
    seen: Arc<Seen>,
    refusal: Option<tonic::Status>,
}

fn meta(id: &str) -> Meta {
    Meta {
        id: id.into(),
        version: 3,
        project_id: PROJECT.into(),
        visibility: Visibility::Private as i32,
        updated_at: Some(prost_types::Timestamp {
            seconds: 1_798_675_200,
            nanos: 0,
        }),
        ..Meta::default()
    }
}

fn tag_row(id: &str, name: &str, status: TagStatus, target: &str) -> Tag {
    Tag {
        meta: Some(Meta {
            id: id.into(),
            ..Meta::default()
        }),
        name: name.into(),
        status: status as i32,
        canonical_urn: target.into(),
        ..Tag::default()
    }
}

/// Two tag ids: one canonical, one an alias of it (ADR-1796).
fn tag_rows() -> Vec<Tag> {
    vec![
        tag_row(DECISION_ID, "decision", TagStatus::Canonical, ""),
        tag_row(ALIAS_ID, "decided", TagStatus::Alias, DECISION_ID),
    ]
}

fn a_memory(id: &str) -> Memory {
    Memory {
        meta: Some(meta(id)),
        content: "the content".into(),
        tags: vec![DECISION_ID.into(), ALIAS_ID.into()],
        is_anchor: true,
        anchor_reason: Some("r".into()),
        ..Memory::default()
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
impl MemoryService for Stub {
    async fn create_memory(
        &self,
        request: tonic::Request<CreateMemoryRequest>,
    ) -> Result<tonic::Response<CreateMemoryResponse>, tonic::Status> {
        let request = request.into_inner();
        let tags = request
            .tags
            .iter()
            .map(|t| ResolvedTag {
                submitted: t.clone(),
                canonical: t.clone(),
                status: TagStatus::Proposed as i32,
                substituted: false,
                id: DECISION_ID.into(),
            })
            .collect();
        self.seen.creates.lock().unwrap().push(request);
        self.answer(
            "CreateMemory",
            CreateMemoryResponse {
                meta: Some(meta(MEMORY_ID)),
                tags,
            },
        )
    }

    async fn read_memory(
        &self,
        request: tonic::Request<ReadMemoryRequest>,
    ) -> Result<tonic::Response<ReadMemoryResponse>, tonic::Status> {
        self.seen.reads.lock().unwrap().push(request.into_inner());
        self.answer(
            "ReadMemory",
            ReadMemoryResponse {
                memory: Some(a_memory(MEMORY_ID)),
                tag_rows: tag_rows(),
                warnings: vec![],
            },
        )
    }

    async fn batch_read_memories(
        &self,
        request: tonic::Request<BatchReadMemoriesRequest>,
    ) -> Result<tonic::Response<BatchReadMemoriesResponse>, tonic::Status> {
        self.seen.batches.lock().unwrap().push(request.into_inner());
        // FAIL OPEN (MO18): no tag rows, ids only, and a warning.
        self.answer(
            "BatchReadMemories",
            BatchReadMemoriesResponse {
                memories: vec![a_memory(MEMORY_ID), a_memory(OTHER_ID)],
                tag_rows: vec![],
                warnings: vec!["TAG_NAMES_UNAVAILABLE: Unavailable".into()],
            },
        )
    }

    async fn find_memories(
        &self,
        request: tonic::Request<FindMemoriesRequest>,
    ) -> Result<tonic::Response<FindMemoriesResponse>, tonic::Status> {
        self.seen.finds.lock().unwrap().push(request.into_inner());
        self.answer(
            "FindMemories",
            FindMemoriesResponse {
                memories: vec![MemorySummary {
                    id: MEMORY_ID.into(),
                    version: 3,
                    tags: vec![ALIAS_ID.into()],
                    is_anchor: false,
                    updated_at: Some(prost_types::Timestamp {
                        seconds: 1_798_675_200,
                        nanos: 0,
                    }),
                    ..MemorySummary::default()
                }],
                next_page_token: "next".into(),
                tag_rows: tag_rows(),
                warnings: vec![],
            },
        )
    }

    async fn edit_memory(
        &self,
        request: tonic::Request<EditMemoryRequest>,
    ) -> Result<tonic::Response<EditMemoryResponse>, tonic::Status> {
        self.seen.edits.lock().unwrap().push(request.into_inner());
        self.answer(
            "EditMemory",
            EditMemoryResponse {
                meta: Some(meta(MEMORY_ID)),
                tags: vec![],
            },
        )
    }

    async fn remove_memory(
        &self,
        request: tonic::Request<RemoveMemoryRequest>,
    ) -> Result<tonic::Response<RemoveMemoryResponse>, tonic::Status> {
        self.seen.removes.lock().unwrap().push(request.into_inner());
        self.answer("RemoveMemory", RemoveMemoryResponse {})
    }
    // Queue QU8: `create_memory` where the deployment has a queue. Echoes the
    // key, as memory does, and answers job `J`.
    async fn submit_memory(
        &self,
        request: tonic::Request<SubmitMemoryRequest>,
    ) -> Result<tonic::Response<SubmitMemoryResponse>, tonic::Status> {
        let request = request.into_inner();
        let key = request.idempotency.clone().unwrap_or_default().key;
        self.seen.submits.lock().unwrap().push(request);
        self.answer(
            "SubmitMemory",
            SubmitMemoryResponse {
                idempotency_key: key,
                job_id: "J".into(),
            },
        )
    }
    async fn adjust_heat(
        &self,
        _: tonic::Request<AdjustHeatRequest>,
    ) -> Result<tonic::Response<AdjustHeatResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not called by any memory tool",
        ))
    }
    async fn list_heat_targets(
        &self,
        _: tonic::Request<ListHeatTargetsRequest>,
    ) -> Result<tonic::Response<ListHeatTargetsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not called by any memory tool",
        ))
    }
}

/// Serve a stub on an ephemeral port, bound before it is served.
async fn stub(refusal: Option<tonic::Status>) -> (MemoryUpstream, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    let served = Stub {
        seen: Arc::clone(&seen),
        refusal,
    };
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(MemoryServiceServer::new(served))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    (MemoryUpstream::new(channel, Duration::from_secs(16)), seen)
}

/// The attested scope, with fields a test can recognise on arrival. EVERY
/// FIELD memory decides on is set to a non-default value: the project class
/// (ADR-1818: an UNSPECIFIED class stores PRIVATE) and the team ids (TEAM
/// visibility). A gateway that dropped either would pass a default-only scope.
fn scope() -> Scope {
    Scope {
        user_id: "user-sentinel".into(),
        project_id: PROJECT.into(),
        request_id: "req-m6".into(),
        team_ids: vec![
            "yadgar:team:sentinel-a".into(),
            "yadgar:team:sentinel-b".into(),
        ],
        project_class: crate::pb::yadgar::common::v1::ScopeProjectClass::Org as i32,
        ..Scope::default()
    }
}

#[test]
fn the_scope_fixture_sets_what_a_default_scope_would_hide() {
    let s = scope();
    assert_ne!(s.project_class, 0);
    assert!(!s.team_ids.is_empty());
}

async fn run(memory: &MemoryUpstream, name: &str, args: Value) -> Result<Output, ToolError> {
    call(
        Hops {
            task: &closed_task(),
            memory: sync(memory),
            wiki: None,
            block: &super::closed_block(),
            agent_prompt: &super::closed_agent_prompt(),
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

/// [`run`], for a deployment with a queue: `create_memory` is queued.
async fn run_queued(memory: &MemoryUpstream, name: &str, args: Value) -> Result<Output, ToolError> {
    let hop = MemoryHop {
        upstream: memory,
        queued: true,
    };
    let block = super::closed_block();
    call(
        Hops {
            task: &closed_task(),
            memory: hop,
            wiki: None,
            block: &block,
            agent_prompt: &super::closed_agent_prompt(),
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

/// A `task` upstream that never dials: no memory tool may reach it.
fn closed_task() -> TaskUpstream {
    TaskUpstream::new(
        tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(16),
    )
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

// ── membership, module, kind ────────────────────────────────────────────────

#[test]
fn served_holds_the_six_names_then_the_five_memory_names_in_order() {
    assert_eq!(SERVED, EXPECTED, "SERVED, in catalogue order");
    assert_eq!(&SERVED[6..11], &MEMORY_TOOLS);
    let listed: Vec<String> = definitions()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(listed, EXPECTED, "tools/list follows SERVED's order");
}

#[test]
fn each_memory_tool_belongs_to_memory_and_reads_are_reads() {
    for name in MEMORY_TOOLS {
        assert_eq!(module_for(name), Some("memory"), "{name}");
    }
    for name in ["read_memory", "find_memories"] {
        assert!(!is_write(name), "{name} only reads");
    }
    for name in ["create_memory", "edit_memory", "remove_memory"] {
        assert!(is_write(name), "{name} writes");
    }
    // Neither spends `task`'s bucket, and the task tools still do.
    for name in [
        "create_task",
        "read_task",
        "find_tasks",
        "edit_task",
        "transition_task",
    ] {
        assert_eq!(module_for(name), Some("task"), "{name}");
    }
}

#[tokio::test]
async fn no_alias_tool_is_listed_or_callable() {
    let listed = definitions().to_string();
    for alias in [
        "memorize",
        "recall_memory",
        "forget",
        "memory_get",
        "memory_update",
    ] {
        assert!(
            !listed.contains(&format!("\"{alias}\"")),
            "{alias} is listed"
        );
        assert!(label_for(alias).is_none(), "{alias} has a label");
        assert!(module_for(alias).is_none(), "{alias} has a module");
    }
    let (memory, seen) = stub(None).await;
    for alias in ["memorize", "forget"] {
        let err = refused(run(&memory, alias, json!({ "content": "c" })).await);
        assert!(
            matches!(&err, ToolError::Unknown(n) if n == alias),
            "{alias}: {err:?}"
        );
        assert_eq!(err.to_string(), format!("unknown tool: {alias}"));
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

// ── descriptions and schemas ────────────────────────────────────────────────

fn tool(name: &str) -> Value {
    definitions()
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("{name} is listed"))
}

#[test]
fn create_memory_points_to_capture_routing_once() {
    let line = "Where a capture belongs: see the capture-routing block.";
    let text = tool("create_memory")["description"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(text.matches(line).count(), 1, "{text}");
    assert_eq!(text.lines().filter(|l| *l == line).count(), 1, "{text}");
}

#[test]
fn create_and_edit_state_what_administrators_see_of_a_new_tag() {
    for name in ["create_memory", "edit_memory"] {
        let text = tool(name)["description"].as_str().unwrap().to_string();
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for phrase in [
            "A new tag name on a PRIVATE or TEAM memory becomes a PROPOSED tag",
            "administrators see",
            "they never see the memory",
        ] {
            assert!(flat.contains(phrase), "{name} lacks {phrase:?}: {flat}");
        }
    }
}

#[test]
fn find_states_the_order_and_writes_name_both_secret_tokens() {
    let flat = |name: &str| {
        tool(name)["description"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert!(flat("find_memories").contains("oldest first (by id, a UUIDv7 timestamp)"));
    assert!(!flat("find_memories").contains("newest"));
    for name in ["create_memory", "edit_memory"] {
        for token in ["SECRET_DETECTED:", "SECRET_SCAN_INCOMPLETE:"] {
            assert!(flat(name).contains(token), "{name} lacks {token}");
        }
    }
}

#[tokio::test]
async fn every_memory_schema_and_call_refuses_an_unknown_property() {
    let (memory, seen) = stub(None).await;
    for name in MEMORY_TOOLS {
        let schema = &tool(name)["inputSchema"];
        assert_eq!(schema["type"], "object", "{name}");
        assert_eq!(schema["additionalProperties"], false, "{name}");
        let err = refused(run(&memory, name, json!({ "id": MEMORY_ID, "contents": "x" })).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m.contains("`contents`")),
            "{name}: {err:?}"
        );
    }
    assert!(
        seen.rpcs.lock().unwrap().is_empty(),
        "no refused call reaches memory"
    );
}

// ── create ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn create_memory_calls_create_with_the_attested_scope_and_answers_tag_statuses() {
    let (memory, seen) = stub(None).await;
    let out = ok(run(
        &memory,
        "create_memory",
        json!({ "content": "c1", "tags": ["decision"], "idempotency_key": "k" }),
    )
    .await);
    assert_eq!(*seen.rpcs.lock().unwrap(), ["CreateMemory"]);
    let sent = seen.creates.lock().unwrap().remove(0);
    assert_eq!(sent.scope, Some(scope()), "the attested scope, unchanged");
    assert_eq!(sent.content, "c1");
    assert_eq!(sent.tags, ["decision"]);
    assert_eq!(sent.idempotency.map(|i| i.key).as_deref(), Some("k"));
    assert_eq!(out.content["id"], MEMORY_ID);
    assert_eq!(out.content["version"], 3);
    assert_eq!(out.content["project_id"], NAME);
    assert_eq!(out.content["tags"][0]["canonical"], "decision");
    assert_eq!(out.content["tags"][0]["status"], "proposed");
    assert_eq!(out.rows, 1);
}

#[tokio::test]
async fn create_memory_without_a_key_sends_a_minted_one() {
    let (memory, seen) = stub(None).await;
    ok(run(&memory, "create_memory", json!({ "content": "c" })).await);
    let key = seen.creates.lock().unwrap()[0]
        .idempotency
        .clone()
        .map(|i| i.key)
        .unwrap_or_default();
    assert!(!key.is_empty(), "memory refuses an empty key");
}

#[tokio::test]
async fn create_memory_refuses_a_missing_content_or_a_bad_field_before_memory() {
    let (memory, seen) = stub(None).await;
    for args in [
        json!({}),
        json!({ "content": 7 }),
        json!({ "content": "c", "tags": "decision" }),
        json!({ "content": "c", "visibility": "everyone" }),
        json!({ "content": "c", "valid_until": "tomorrow" }),
        json!({ "content": "c", "idempotency_key": "" }),
    ] {
        let err = refused(run(&memory, "create_memory", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

#[test]
fn create_memory_lists_content_with_a_min_length_of_one() {
    assert_eq!(
        tool("create_memory")["inputSchema"]["properties"]["content"]["minLength"],
        1
    );
}

#[tokio::test]
async fn create_memory_refuses_empty_or_blank_content_before_memory() {
    let (memory, seen) = stub(None).await;
    for content in ["", " ", "\n\t "] {
        let err = refused(run(&memory, "create_memory", json!({ "content": content })).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m == "`content` must not be empty"),
            "{content:?}: {err:?}"
        );
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

// ── edit: the mask is the set of fields named ───────────────────────────────

async fn mask_of(args: Value) -> Vec<String> {
    let (memory, seen) = stub(None).await;
    ok(run(&memory, "edit_memory", args).await);
    let sent = seen.edits.lock().unwrap().remove(0);
    sent.update_mask.map(|m| m.paths).unwrap_or_default()
}

#[tokio::test]
async fn edit_memory_sends_the_mask_of_the_fields_named() {
    let base = json!({ "id": MEMORY_ID, "expect_version": 1 });
    let with = |field: &str, value: Value| {
        let mut args = base.clone();
        args[field] = value;
        args
    };
    assert_eq!(
        mask_of(with("anchor_reason", json!("r"))).await,
        ["anchor_reason"]
    );
    assert_eq!(mask_of(with("content", json!("c2"))).await, ["content"]);
    assert_eq!(
        mask_of(with("is_anchor", json!(false))).await,
        ["is_anchor"]
    );
    let mut both = with("tags", json!(["a"]));
    both["content"] = json!("c2");
    assert_eq!(mask_of(both).await, ["content", "tags"]);
    // A null on an optional field names it with no value: it is cleared.
    assert_eq!(
        mask_of(with("source_path", Value::Null)).await,
        ["source_path"]
    );
}

#[tokio::test]
async fn edit_memory_forwards_the_values_and_the_version() {
    let (memory, seen) = stub(None).await;
    ok(run(
        &memory,
        "edit_memory",
        json!({
            "id": MEMORY_ID, "expect_version": 1, "anchor_reason": "r",
            "valid_until": "2027-01-31T00:00:00Z", "idempotency_key": "ek",
        }),
    )
    .await);
    let sent = seen.edits.lock().unwrap().remove(0);
    assert_eq!(sent.id, MEMORY_ID);
    assert_eq!(sent.expect_version, 1);
    assert_eq!(sent.anchor_reason.as_deref(), Some("r"));
    assert_eq!(sent.valid_until.map(|t| t.seconds), Some(1_801_353_600));
    assert_eq!(sent.scope, Some(scope()));
    assert_eq!(sent.idempotency.map(|i| i.key).as_deref(), Some("ek"));
}

#[tokio::test]
async fn edit_memory_refuses_nothing_to_change_or_no_version_before_memory() {
    let (memory, seen) = stub(None).await;
    for args in [
        json!({ "id": MEMORY_ID, "expect_version": 1 }),
        json!({ "id": MEMORY_ID, "content": "c" }),
        json!({ "expect_version": 1, "content": "c" }),
        json!({ "id": MEMORY_ID, "expect_version": 1, "content": null }),
        json!({ "id": MEMORY_ID, "expect_version": 1, "tags": null }),
        json!({ "id": MEMORY_ID, "expect_version": 1, "is_anchor": null }),
    ] {
        let err = refused(run(&memory, "edit_memory", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

// ── read ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn read_memory_with_ids_calls_batch_and_with_id_calls_read() {
    let (memory, seen) = stub(None).await;
    let many = ok(run(
        &memory,
        "read_memory",
        json!({ "ids": [MEMORY_ID, OTHER_ID] }),
    )
    .await);
    let one = ok(run(&memory, "read_memory", json!({ "id": MEMORY_ID })).await);
    assert_eq!(
        *seen.rpcs.lock().unwrap(),
        ["BatchReadMemories", "ReadMemory"]
    );
    assert_eq!(seen.batches.lock().unwrap()[0].ids, [MEMORY_ID, OTHER_ID]);
    // Each memory of a batch names its project as the caller does (#1503).
    for row in many.content["memories"].as_array().expect("memories") {
        assert_eq!(row["project_id"], NAME, "{row}");
    }
    assert_eq!(seen.batches.lock().unwrap()[0].scope, Some(scope()));
    assert_eq!(seen.reads.lock().unwrap()[0].id, MEMORY_ID);
    assert_eq!(seen.reads.lock().unwrap()[0].scope, Some(scope()));
    assert_eq!(many.rows, 2);
    assert_eq!(many.content["memories"][1]["id"], OTHER_ID);
    // Fail open: no tag rows, so ids; the warning is passed on.
    assert_eq!(
        many.content["memories"][0]["tags"],
        json!([DECISION_ID, ALIAS_ID])
    );
    assert_eq!(
        many.content["warnings"],
        json!(["TAG_NAMES_UNAVAILABLE: Unavailable"])
    );
    // With rows: names, and the alias read as its target's name.
    assert_eq!(one.content["tags"], json!(["decision", "decision"]));
    assert_eq!(one.content["content"], "the content");
    assert_eq!(one.content["project_id"], NAME);
    assert_eq!(one.content["anchor_reason"], "r");
    assert!(one.content.get("warnings").is_none());
}

#[tokio::test]
async fn read_memory_refuses_both_neither_or_more_than_500_before_memory() {
    let (memory, seen) = stub(None).await;
    let ids: Vec<String> = (0..501).map(|n| format!("yadgar:memory:{n}")).collect();
    for args in [
        json!({ "id": MEMORY_ID, "ids": [MEMORY_ID] }),
        json!({}),
        json!({ "ids": [] }),
        json!({ "ids": ids }),
    ] {
        let err = refused(run(&memory, "read_memory", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{err:?}");
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
    // 500 is the bound, not past it.
    let ids: Vec<String> = (0..500).map(|n| format!("yadgar:memory:{n}")).collect();
    ok(run(&memory, "read_memory", json!({ "ids": ids })).await);
    assert_eq!(seen.batches.lock().unwrap()[0].ids.len(), 500);
}

// ── find ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn find_memories_rows_carry_no_content_and_the_answer_names_its_project() {
    let (memory, seen) = stub(None).await;
    let out = ok(run(
        &memory,
        "find_memories",
        json!({ "page_size": 7, "page_token": "t" }),
    )
    .await);
    let sent = seen.finds.lock().unwrap().remove(0);
    assert_eq!((sent.page_size, sent.page_token.as_str()), (7, "t"));
    assert_eq!(sent.scope, Some(scope()));
    assert_eq!(out.content["project_id"], NAME);
    assert_eq!(out.content["next_page_token"], "next");
    let row = out.content["memories"][0].as_object().expect("a row");
    let mut keys: Vec<&str> = row.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["id", "is_anchor", "tags", "updated_at", "version"]);
    assert_eq!(row["tags"], json!(["decision"]));
    assert_eq!(out.rows, 1);
}

#[tokio::test]
async fn find_memories_forwards_an_absent_page_size_as_zero() {
    let (memory, seen) = stub(None).await;
    ok(run(&memory, "find_memories", json!({})).await);
    assert_eq!(seen.finds.lock().unwrap()[0].page_size, 0);
    let err = refused(run(&memory, "find_memories", json!({ "page_size": -1 })).await);
    assert!(matches!(err, ToolError::Invalid(_)), "{err:?}");
}

// ── remove ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn remove_memory_sends_the_id_and_version() {
    let (memory, seen) = stub(None).await;
    let out = ok(run(
        &memory,
        "remove_memory",
        json!({ "id": MEMORY_ID, "expect_version": 2, "idempotency_key": "rk" }),
    )
    .await);
    let sent = seen.removes.lock().unwrap().remove(0);
    assert_eq!((sent.id.as_str(), sent.expect_version), (MEMORY_ID, 2));
    assert_eq!(sent.scope, Some(scope()));
    assert_eq!(sent.idempotency.map(|i| i.key).as_deref(), Some("rk"));
    assert_eq!(out.content, json!({ "id": MEMORY_ID, "removed": true }));
}

// ── refusals pass through byte for byte ─────────────────────────────────────

#[tokio::test]
async fn a_tokened_refusal_from_memory_is_the_tool_error_text_byte_for_byte() {
    for status in [
        tonic::Status::failed_precondition("VERSION_MISMATCH: x"),
        tonic::Status::invalid_argument(
            "SECRET_DETECTED: field content matches secret rule aws-access-key at bytes 4..24",
        ),
        tonic::Status::resource_exhausted(
            "SECRET_SCAN_INCOMPLETE: the input is over 4194304 bytes",
        ),
    ] {
        let (memory, _) = stub(Some(status.clone())).await;
        for (name, args) in [
            ("create_memory", json!({ "content": "AKIA..." })),
            (
                "edit_memory",
                json!({ "id": MEMORY_ID, "expect_version": 1, "content": "AKIA..." }),
            ),
        ] {
            let err = refused(run(&memory, name, args).await);
            assert_eq!(err.to_string(), status.message(), "{name}");
        }
    }
}

#[tokio::test]
async fn an_untokened_refusal_keeps_tonics_rendering() {
    let status = tonic::Status::resource_exhausted("2 of 3 memories fit the message limit");
    let (memory, _) = stub(Some(status.clone())).await;
    let err = refused(run(&memory, "read_memory", json!({ "ids": [MEMORY_ID] })).await);
    assert_eq!(err.to_string(), status.to_string());
}

// ── transport and deadline ──────────────────────────────────────────────────

#[tokio::test]
async fn an_unreachable_memory_is_transport_failed_without_its_address() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        l.local_addr().expect("its address").port()
    };
    let channel = crate::upstream::connect_memory("127.0.0.1", port, None, Duration::from_secs(2))
        .await
        .expect("a lazy channel");
    let memory = MemoryUpstream::new(channel, Duration::from_secs(2));
    let text = refused(run(&memory, "read_memory", json!({ "id": MEMORY_ID })).await).to_string();
    assert_eq!(
        text,
        tonic::Status::unavailable(reason::TRANSPORT_FAILED).to_string()
    );
    assert!(!text.contains(&port.to_string()), "{text}");
}

/// ADR-1019 on the `memory` path: every memory RPC is sent the deadline of the
/// chart's `memory.requestTimeoutSeconds` as `grpc-timeout`, and a `memory`
/// that never answers is cut at that bound, in the gateway's own words.
#[tokio::test]
async fn every_memory_rpc_states_its_deadline_and_answers_its_timeout() {
    use std::time::Instant;

    use crate::upstream::hang;

    const BOUND: Duration = Duration::from_secs(1);
    for (name, rpc, args) in [
        ("create_memory", "CreateMemory", json!({ "content": "c" })),
        ("read_memory", "ReadMemory", json!({ "id": MEMORY_ID })),
        (
            "read_memory",
            "BatchReadMemories",
            json!({ "ids": [MEMORY_ID] }),
        ),
        ("find_memories", "FindMemories", json!({})),
        (
            "edit_memory",
            "EditMemory",
            json!({ "id": MEMORY_ID, "expect_version": 1, "content": "c" }),
        ),
        (
            "remove_memory",
            "RemoveMemory",
            json!({ "id": MEMORY_ID, "expect_version": 1 }),
        ),
    ] {
        let seen = Arc::new(hang::Seen::default());
        let memory = MemoryUpstream::new(hang::serve(hang::Memory(Arc::clone(&seen))).await, BOUND);
        let started = Instant::now();
        // GUARDED, so a call that never states or keeps a deadline fails here
        // rather than hanging the suite.
        let outcome =
            tokio::time::timeout(BOUND + Duration::from_secs(2), run(&memory, name, args))
                .await
                .unwrap_or_else(|_| panic!("{rpc} hung past its {BOUND:?} deadline"));
        let took = started.elapsed();
        assert!(
            took < BOUND + Duration::from_millis(500),
            "{rpc} took {took:?}"
        );
        match outcome {
            Err(ToolError::Upstream(s)) => {
                assert_eq!(s.code(), tonic::Code::DeadlineExceeded, "{rpc}: {s}");
                assert_eq!(s.message(), "memory did not answer within 1s", "{rpc}");
            }
            Err(e) => panic!("{rpc}: expected an upstream deadline, got {e:?}"),
            Ok(_) => panic!("{rpc} cannot succeed against a memory that never answers"),
        }
        let arrivals = seen.arrivals();
        assert_eq!(
            arrivals.iter().map(|a| a.path.as_str()).collect::<Vec<_>>(),
            [format!("/yadgar.memoryapi.v1.MemoryService/{rpc}")],
            "{rpc}: exactly one RPC reaches memory"
        );
        let stated = arrivals[0]
            .timeout
            .unwrap_or_else(|| panic!("{rpc} must carry grpc-timeout (ADR-1019)"));
        assert!(
            stated <= BOUND - yadgar_dial::DEADLINE_MARGIN,
            "{rpc} stated {stated:?}"
        );
        assert!(
            stated >= BOUND - Duration::from_millis(500),
            "{rpc} stated {stated:?}, far below its {BOUND:?} deadline"
        );
    }
}

// ── queue QU8: create_memory queued ─────────────────────────────────────────

/// With a queue, `create_memory` calls `SubmitMemory` with the attested scope
/// and key `k1`, never `CreateMemory`, and answers the job (ADR-1701).
#[tokio::test]
async fn a_queued_create_memory_calls_submit_memory_and_answers_the_job() {
    let (memory, seen) = stub(None).await;
    let out = ok(run_queued(
        &memory,
        "create_memory",
        json!({ "content": "c1", "idempotency_key": "k1" }),
    )
    .await);
    assert_eq!(
        out.content,
        json!({ "queued": true, "job_id": "J", "idempotency_key": "k1" })
    );
    assert_eq!(out.rows, 1);
    assert_eq!(
        *seen.rpcs.lock().unwrap(),
        ["SubmitMemory"],
        "never CreateMemory"
    );
    let sent = seen.submits.lock().unwrap()[0].clone();
    assert_eq!(sent.scope, Some(scope()), "the attested scope, unchanged");
    assert_eq!(sent.idempotency.expect("a key").key, "k1");
    assert_eq!(sent.content, "c1");
}

/// Without a key, the gateway sends a fresh one, and the answer carries the
/// key `SubmitMemory` received.
#[tokio::test]
async fn a_queued_create_memory_without_a_key_sends_and_answers_a_fresh_one() {
    let (memory, seen) = stub(None).await;
    let out = ok(run_queued(&memory, "create_memory", json!({ "content": "c1" })).await);
    let sent = seen.submits.lock().unwrap()[0].clone();
    let key = sent.idempotency.expect("a key").key;
    assert!(!key.is_empty());
    assert_eq!(out.content["idempotency_key"], key);
}

/// Every field the caller can set reaches `SubmitMemory` at the number
/// `CreateMemory` carries it: the two requests encode to the same bytes.
#[tokio::test]
async fn a_queued_create_memory_forwards_every_field() {
    let args = json!({
        "content": "c1",
        "tags": ["decision", "decided"],
        "source_path": "src/lib.rs",
        "provenance_agent": "agent-1",
        "is_anchor": true,
        "anchor_reason": "why",
        "valid_until": "2027-01-31T00:00:00Z",
        "visibility": "team",
        "team_id": "yadgar:team:sentinel-a",
        "idempotency_key": "k1",
    });
    let (memory, seen) = stub(None).await;
    ok(run(&memory, "create_memory", args.clone()).await);
    ok(run_queued(&memory, "create_memory", args).await);
    let created = seen.creates.lock().unwrap()[0].clone();
    let submitted = seen.submits.lock().unwrap()[0].clone();
    assert!(created.valid_until.is_some() && created.source_path.is_some());
    assert_ne!(created.visibility, 0);
    assert_eq!(
        prost::Message::encode_to_vec(&submitted),
        prost::Message::encode_to_vec(&created),
        "every field, at the same number"
    );
}

/// A tokened refusal from `SubmitMemory` is the tool error text byte for
/// byte; a token-shaped PERMISSION_DENIED keeps tonic's rendering, a wiring
/// fault and never PROJECT_NOT_MEMBER (ADR-1769).
#[tokio::test]
async fn a_queued_create_memory_passes_tokens_through_verbatim() {
    let secret = "SECRET_DETECTED: field content matches secret rule generic at bytes 0..4";
    let (memory, _) = stub(Some(tonic::Status::invalid_argument(secret))).await;
    let err = refused(run_queued(&memory, "create_memory", json!({ "content": "c1" })).await);
    assert_eq!(err.to_string(), secret);

    let denied = "PROJECT_NOT_MEMBER: caller gateway-caller is not admitted";
    let (memory, _) = stub(Some(tonic::Status::permission_denied(denied))).await;
    let err = refused(run_queued(&memory, "create_memory", json!({ "content": "c1" })).await);
    assert_ne!(err.to_string(), denied);
    assert!(
        err.to_string().starts_with("code: "),
        "tonic's rendering: {err}"
    );
}

/// The other four memory tools are the same with or without a queue.
#[tokio::test]
async fn only_create_memory_is_queued() {
    let (memory, seen) = stub(None).await;
    ok(run_queued(&memory, "read_memory", json!({ "id": MEMORY_ID })).await);
    ok(run_queued(&memory, "find_memories", json!({})).await);
    assert_eq!(*seen.rpcs.lock().unwrap(), ["ReadMemory", "FindMemories"]);
}

// ── ADR-1860: the queued create_memory's key texts ──────────────────────────

/// One tool's entry in the catalogue of a deployment that queues
/// `create_memory`.
fn queued_tool(name: &str) -> Value {
    queued_catalogue(definitions())
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("{name} is listed"))
}

fn flattened(text: &Value) -> String {
    text.as_str()
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// ADR-1860: the same key only for a GAVE_UP notice or a lost answer; for any
/// other reason nothing was stored, so the memory is fixed and re-created under
/// a new key.
#[test]
fn queued_create_memory_scopes_the_same_key_to_gave_up_and_a_lost_answer() {
    let create = flattened(&queued_tool("create_memory")["description"]);
    assert!(
        !create.contains("retry with the same key to repeat the same write"),
        "{create}"
    );
    for sentence in [
        "If the notice's reason is GAVE_UP, or the answer to this call was lost, send the \
         same arguments again under the same idempotency_key.",
        "For any other reason nothing was stored: fix the content and create the memory \
         again under a new key.",
        "A DIFFERENT_REQUEST refusal means a different payload holds the key until its \
         claim expires, so use a new key for the new request.",
        "If the notice or answer names a target_urn, read the target by it.",
    ] {
        assert!(create.contains(sentence), "lacks {sentence:?}: {create}");
    }
}

/// On the queued path the key is held only while the job is pending. The
/// synchronous `create_memory` and `edit_memory` keep the plain text: there
/// the claim commits with the row.
#[test]
fn queued_create_memory_key_says_a_settled_job_takes_a_new_job_id() {
    let key = |tool: &Value| {
        flattened(&tool["inputSchema"]["properties"]["idempotency_key"]["description"])
    };
    let queued = key(&queued_tool("create_memory"));
    assert!(
        !queued.contains("returns the first call's answer"),
        "{queued}"
    );
    for sentence in [
        "While the queued job is pending, the same key with the same arguments returns the \
         same job_id, and with different arguments it is refused.",
        "Once the job settles, a resend under the same key is a new job with a new job_id.",
    ] {
        assert!(queued.contains(sentence), "lacks {sentence:?}: {queued}");
    }
    for plain in [
        key(&tool("create_memory")),
        key(&queued_tool("edit_memory")),
    ] {
        assert!(plain.contains("returns the first call's answer"), "{plain}");
        assert!(!plain.contains("pending"), "{plain}");
    }
}
