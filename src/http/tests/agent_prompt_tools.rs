//! Agent-prompt AP6: the seven agent-prompt tools (ADR-1684), against an
//! `agent-prompt` stub that records what reached it, and through the real
//! router for what one deployment offers (ADR-1851) and for the prelude text.
//!
//! Every name, field and sentence asserted here is WRITTEN OUT, never read from
//! the code under test, for the reason `tools::tests::EXPECTED` gives.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{json, Value};

use super::{a_live_credential, post, send, state_resolving_to};
use crate::http::AppState;
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};
use crate::pb::yadgar::agentprompt::v1::{
    AgentPrompt, AgentPromptSummary, AgentPromptVersionSummary, Kind,
};
use crate::pb::yadgar::agentpromptapi::v1::agent_prompt_service_server::{
    AgentPromptService, AgentPromptServiceServer,
};
use crate::pb::yadgar::agentpromptapi::v1::*;
use crate::pb::yadgar::common::v1::{Level, Meta, Scope};
use crate::tools::{self, Output, ToolError};
use crate::upstream::{hang, AgentPromptUpstream, BlockUpstream, MemoryUpstream, TaskUpstream};

const TOOLS: [&str; 7] = [
    "create_agent_prompt",
    "read_agent_prompt",
    "find_agent_prompts",
    "find_agent_prompt_versions",
    "edit_agent_prompt",
    "remove_agent_prompt",
    "compose_agent_prelude",
];
const READS: [&str; 4] = [
    "read_agent_prompt",
    "find_agent_prompts",
    "find_agent_prompt_versions",
    "compose_agent_prelude",
];
const WRITES: [&str; 3] = [
    "create_agent_prompt",
    "edit_agent_prompt",
    "remove_agent_prompt",
];
const CAPTURE_LINE: &str = "Where a capture belongs: see the capture-routing block.";
const PROJECT: &str = "yadgar:project:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
const ID: &str = "yadgar:agent-prompt:0192f3c1-8a4e-7c2d-9b11-000000000001";
/// A prelude with the bytes a JSON spelling would change: quotes, a
/// backslash, newlines, a tab and non-ASCII text.
const PRELUDE: &str = "## Contract\n\"recall\" first\\then act\n\tdone — ✓\n";

/// Every request that reached the stub, by RPC, in order.
#[derive(Default)]
struct Seen {
    rpcs: Mutex<Vec<&'static str>>,
    creates: Mutex<Vec<CreateAgentPromptRequest>>,
    reads: Mutex<Vec<ReadAgentPromptRequest>>,
    finds: Mutex<Vec<FindAgentPromptsRequest>>,
    versions: Mutex<Vec<ListAgentPromptVersionsRequest>>,
    edits: Mutex<Vec<EditAgentPromptRequest>>,
    removes: Mutex<Vec<RemoveAgentPromptRequest>>,
    composes: Mutex<Vec<ComposePreludeRequest>>,
}

/// `agent-prompt`, answering every RPC with `refusal` when one is set, and
/// `content` as the content a read answers.
struct Stub {
    seen: Arc<Seen>,
    refusal: Option<tonic::Status>,
    content: String,
}

fn meta(version: u64) -> Meta {
    Meta {
        id: ID.into(),
        version,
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
impl AgentPromptService for Stub {
    async fn create_agent_prompt(
        &self,
        request: tonic::Request<CreateAgentPromptRequest>,
    ) -> Result<tonic::Response<CreateAgentPromptResponse>, tonic::Status> {
        self.seen.creates.lock().unwrap().push(request.into_inner());
        let ok = CreateAgentPromptResponse {
            meta: Some(meta(1)),
        };
        self.answer("CreateAgentPrompt", ok)
    }

    async fn read_agent_prompt(
        &self,
        request: tonic::Request<ReadAgentPromptRequest>,
    ) -> Result<tonic::Response<ReadAgentPromptResponse>, tonic::Status> {
        self.seen.reads.lock().unwrap().push(request.into_inner());
        let digest: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(8).wrapping_add(0x0a));
        let ok = ReadAgentPromptResponse {
            prompt: Some(AgentPrompt {
                meta: Some(meta(4)),
                level: Level::Team as i32,
                kind: Kind::Pattern as i32,
                name: "dispatch-fix-bug".into(),
                purpose: "fix one bug".into(),
                content: self.content.clone(),
                composes: vec!["recall-first".into()],
                content_bytes: self.content.len() as u32,
                content_sha256: digest.to_vec(),
            }),
        };
        self.answer("ReadAgentPrompt", ok)
    }

    async fn find_agent_prompts(
        &self,
        request: tonic::Request<FindAgentPromptsRequest>,
    ) -> Result<tonic::Response<FindAgentPromptsResponse>, tonic::Status> {
        self.seen.finds.lock().unwrap().push(request.into_inner());
        let ok = FindAgentPromptsResponse {
            prompts: vec![AgentPromptSummary {
                id: ID.into(),
                version: 4,
                level: Level::User as i32,
                kind: Kind::Pattern as i32,
                name: "dispatch-fix-bug".into(),
                purpose: "fix one bug".into(),
                content_bytes: 812,
                updated_at: None,
                shadowed: true,
            }],
            next_page_token: "t2".into(),
        };
        self.answer("FindAgentPrompts", ok)
    }

    async fn list_agent_prompt_versions(
        &self,
        request: tonic::Request<ListAgentPromptVersionsRequest>,
    ) -> Result<tonic::Response<ListAgentPromptVersionsResponse>, tonic::Status> {
        self.seen
            .versions
            .lock()
            .unwrap()
            .push(request.into_inner());
        let ok = ListAgentPromptVersionsResponse {
            versions: vec![AgentPromptVersionSummary {
                version: 2,
                updated_by: "yadgar:user:u".into(),
                created_at: Some(prost_types::Timestamp {
                    seconds: 1_798_675_200,
                    nanos: 0,
                }),
                content_bytes: 9,
            }],
            next_page_token: String::new(),
        };
        self.answer("ListAgentPromptVersions", ok)
    }

    async fn edit_agent_prompt(
        &self,
        request: tonic::Request<EditAgentPromptRequest>,
    ) -> Result<tonic::Response<EditAgentPromptResponse>, tonic::Status> {
        self.seen.edits.lock().unwrap().push(request.into_inner());
        let ok = EditAgentPromptResponse {
            meta: Some(meta(2)),
        };
        self.answer("EditAgentPrompt", ok)
    }

    async fn remove_agent_prompt(
        &self,
        request: tonic::Request<RemoveAgentPromptRequest>,
    ) -> Result<tonic::Response<RemoveAgentPromptResponse>, tonic::Status> {
        self.seen.removes.lock().unwrap().push(request.into_inner());
        self.answer("RemoveAgentPrompt", RemoveAgentPromptResponse {})
    }

    async fn compose_prelude(
        &self,
        request: tonic::Request<ComposePreludeRequest>,
    ) -> Result<tonic::Response<ComposePreludeResponse>, tonic::Status> {
        self.seen
            .composes
            .lock()
            .unwrap()
            .push(request.into_inner());
        let ok = ComposePreludeResponse {
            text: PRELUDE.into(),
            parts: vec![PreludePart {
                id: ID.into(),
                name: "p".into(),
                ..PreludePart::default()
            }],
        };
        self.answer("ComposePrelude", ok)
    }
}

/// Serve a stub on an ephemeral port, bound before it is served.
async fn stub_with(
    refusal: Option<tonic::Status>,
    content: &str,
) -> (AgentPromptUpstream, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    let served = Stub {
        seen: Arc::clone(&seen),
        refusal,
        content: content.into(),
    };
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(AgentPromptServiceServer::new(served))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    (
        AgentPromptUpstream::new(channel, Duration::from_secs(16)),
        seen,
    )
}

async fn stub(refusal: Option<tonic::Status>) -> (AgentPromptUpstream, Arc<Seen>) {
    stub_with(refusal, "c").await
}

/// The attested scope, with fields a test can recognise on arrival.
fn scope() -> Scope {
    Scope {
        user_id: "user-sentinel".into(),
        project_id: PROJECT.into(),
        request_id: "req-ap6".into(),
        team_ids: vec!["yadgar:team:sentinel".into()],
        ..Scope::default()
    }
}

/// An upstream that never dials: no agent-prompt tool may reach it.
fn closed() -> crate::upstream::Upstream {
    crate::upstream::Upstream::new(
        tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(16),
    )
}

async fn run_on(
    agent_prompt: Option<&AgentPromptUpstream>,
    name: &str,
    args: Value,
) -> Result<Output, ToolError> {
    let (task, memory, block): (TaskUpstream, MemoryUpstream, BlockUpstream) =
        (closed(), closed(), closed());
    let memory = tools::MemoryHop {
        upstream: &memory,
        queued: false,
    };
    tools::call(
        tools::Hops {
            task: &task,
            memory,
            wiki: None,
            block: &block,
            agent_prompt,
        },
        scope(),
        name,
        &args,
        &[],
    )
    .await
}

async fn run(upstream: &AgentPromptUpstream, name: &str, args: Value) -> Result<Output, ToolError> {
    run_on(Some(upstream), name, args).await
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
fn served_ends_with_the_seven_agent_prompt_tools_each_once_and_no_alias() {
    // After the twenty-two task, project, memory, wiki and block names.
    assert_eq!(&tools::SERVED[22..], &TOOLS);
    for name in TOOLS {
        assert_eq!(
            tools::SERVED.iter().filter(|n| **n == name).count(),
            1,
            "{name} is served once"
        );
        assert_eq!(tools::label_for(name), Some(name));
    }
    // ADR-1684: the engine's tool is not carried over, and there is no alias.
    assert!(!tools::SERVED.contains(&"agent_dispatch_prelude"));
    assert_eq!(tools::label_for("agent_dispatch_prelude"), None);
    assert_eq!(tools::module_for("agent_dispatch_prelude"), None);
}

#[test]
fn each_agent_prompt_tool_belongs_to_agent_prompt_and_four_read() {
    for name in TOOLS {
        assert_eq!(tools::module_for(name), Some("agent-prompt"), "{name}");
    }
    for name in READS {
        assert!(!tools::is_write(name), "{name} only reads");
    }
    for name in WRITES {
        assert!(tools::is_write(name), "{name} writes");
    }
}

#[test]
fn the_seven_are_offered_only_where_an_agent_prompt_is_configured() {
    let with = |agent_prompt| tools::Optional {
        wiki: true,
        agent_prompt,
        queue: true,
    };
    for name in TOOLS {
        assert!(tools::offered(name, with(true)), "{name}");
        assert!(!tools::offered(name, with(false)), "{name}");
    }
    let listed = |agent_prompt| -> Vec<String> {
        tools::offered_definitions(with(agent_prompt))
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    let without = listed(false);
    for name in TOOLS {
        assert!(!without.iter().any(|n| n == name), "{name}: {without:?}");
    }
    assert_eq!(listed(true).len(), without.len() + TOOLS.len());
    assert!(tools::offered("read_task", with(false)));
    assert!(tools::offered("read_wiki_page", with(false)));
}

#[tokio::test]
async fn an_agent_prompt_tool_with_no_agent_prompt_is_unknown() {
    for name in TOOLS {
        let err = refused(run_on(None, name, json!({ "id": ID })).await);
        assert!(
            matches!(&err, ToolError::Unknown(n) if n == name),
            "{name}: {err:?}"
        );
    }
}

// ── schemas and descriptions ────────────────────────────────────────────────

#[test]
fn only_create_carries_the_capture_routing_line_and_it_carries_it_once() {
    let create = tool("create_agent_prompt")["description"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(create.matches(CAPTURE_LINE).count(), 1, "{create}");
    for name in TOOLS.iter().filter(|n| **n != "create_agent_prompt") {
        let description = tool(name)["description"].as_str().unwrap().to_string();
        assert!(!description.contains(CAPTURE_LINE), "{name}: {description}");
    }
}

#[tokio::test]
async fn every_agent_prompt_schema_and_call_refuses_an_unknown_property() {
    let (upstream, seen) = stub(None).await;
    for name in TOOLS {
        let schema = &tool(name)["inputSchema"];
        assert_eq!(schema["type"], "object", "{name}");
        assert_eq!(schema["additionalProperties"], false, "{name}");
        let err = refused(run(&upstream, name, json!({ "id": ID, "contents": "x" })).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m.contains("`contents`")),
            "{name}: {err:?}"
        );
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

#[test]
fn only_create_takes_an_idempotency_key() {
    assert!(tool("create_agent_prompt")["inputSchema"]["properties"]
        .get("idempotency_key")
        .is_some());
    for name in TOOLS.iter().filter(|n| **n != "create_agent_prompt") {
        let properties = &tool(name)["inputSchema"]["properties"];
        assert!(properties.get("idempotency_key").is_none(), "{name}");
    }
}

// ── create ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn create_sends_the_attested_scope_the_pattern_kind_and_the_callers_key() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(
        &upstream,
        "create_agent_prompt",
        json!({ "kind": "pattern", "name": "x", "purpose": "p", "content": "c", "idempotency_key": "k" }),
    )
    .await);
    assert_eq!(
        out.content,
        json!({ "id": ID, "version": 1, "level": "user" })
    );
    assert_eq!(out.rows, 1);
    let creates = seen.creates.lock().unwrap();
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0].scope, Some(scope()));
    assert_eq!(creates[0].kind, Kind::Pattern as i32);
    assert_eq!(creates[0].idempotency.as_ref().unwrap().key, "k");
    assert_eq!(creates[0].name, "x");
    assert_eq!(creates[0].purpose, "p");
    assert_eq!(creates[0].content, "c");
    assert!(creates[0].composes.is_empty());
}

#[tokio::test]
async fn create_with_no_key_sends_a_fresh_key_per_call() {
    let (upstream, seen) = stub(None).await;
    for _ in 0..2 {
        ok(run(
            &upstream,
            "create_agent_prompt",
            json!({ "kind": "discipline", "name": "d", "purpose": "p", "content": "c" }),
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
    assert_eq!(creates[0].kind, Kind::Discipline as i32);
}

// ── read ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn read_by_name_kind_id_and_version() {
    use crate::pb::yadgar::agentpromptapi::v1::read_agent_prompt_request::Key;
    let (upstream, seen) = stub(None).await;
    for args in [
        json!({ "name": "x" }),
        json!({ "name": "x", "kind": "discipline" }),
        json!({ "id": ID }),
        json!({ "id": ID, "version": 3 }),
    ] {
        ok(run(&upstream, "read_agent_prompt", args).await);
    }
    let reads = seen.reads.lock().unwrap();
    let by_name = |kind: Kind| {
        Some(Key::ByName(ByName {
            kind: kind as i32,
            name: "x".into(),
        }))
    };
    assert_eq!(reads[0].key, by_name(Kind::Pattern));
    assert_eq!(reads[1].key, by_name(Kind::Discipline));
    assert_eq!(reads[2].key, Some(Key::Id(ID.into())));
    assert_eq!(reads[2].version, 0);
    assert_eq!(reads[3].key, Some(Key::Id(ID.into())));
    assert_eq!(reads[3].version, 3);
    assert!(reads.iter().all(|r| r.scope == Some(scope())));
}

#[tokio::test]
async fn read_refuses_both_neither_or_a_version_with_a_name_before_any_call() {
    let (upstream, seen) = stub(None).await;
    for args in [
        json!({ "id": ID, "name": "x" }),
        json!({}),
        json!({ "name": "x", "version": 3 }),
    ] {
        let err = refused(run(&upstream, "read_agent_prompt", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn read_answers_the_whole_content_untruncated_with_its_level_version_and_digest() {
    let content = "ab\n".repeat(30_000);
    let (upstream, _) = stub_with(None, &content).await;
    let out = ok(run(&upstream, "read_agent_prompt", json!({ "id": ID })).await);
    assert_eq!(out.content["content"].as_str().unwrap(), content);
    assert_eq!(out.content["level"], "team");
    assert_eq!(out.content["version"], 4);
    assert_eq!(out.content["kind"], "pattern");
    let digest = out.content["content_sha256"].as_str().unwrap();
    assert_eq!(
        digest,
        "0a121a222a323a424a525a626a727a828a929aa2aab2bac2cad2dae2eaf2fa02"
    );
    assert_eq!(digest.len(), 64);
    assert!(digest
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
}

// ── find and versions ───────────────────────────────────────────────────────

#[tokio::test]
async fn find_sends_the_kind_and_rows_carry_no_content_and_no_handle() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(
        &upstream,
        "find_agent_prompts",
        json!({ "kind": "pattern" }),
    )
    .await);
    assert_eq!(
        out.content,
        json!({
            "prompts": [{
                "id": ID, "name": "dispatch-fix-bug", "level": "user", "kind": "pattern",
                "purpose": "fix one bug", "version": 4, "content_bytes": 812, "shadowed": true,
            }],
            "next_page_token": "t2",
        })
    );
    assert_eq!(out.rows, 1);
    assert!(!out.content.to_string().contains("handle"));
    {
        let finds = seen.finds.lock().unwrap();
        assert_eq!(finds[0].kind, Kind::Pattern as i32);
        assert_eq!(finds[0].scope, Some(scope()));
    }
    ok(run(&upstream, "find_agent_prompts", json!({})).await);
    assert_eq!(
        seen.finds.lock().unwrap()[1].kind,
        0,
        "no kind is every kind"
    );
}

#[tokio::test]
async fn find_versions_calls_list_versions_with_the_id_and_rows_carry_no_content() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(&upstream, "find_agent_prompt_versions", json!({ "id": ID })).await);
    assert_eq!(
        out.content,
        json!({
            "versions": [{
                "version": 2,
                "updated_by": "yadgar:user:u",
                "created_at": "2026-12-31T00:00:00Z",
            }],
        })
    );
    assert_eq!(*seen.rpcs.lock().unwrap(), ["ListAgentPromptVersions"]);
    assert_eq!(seen.versions.lock().unwrap()[0].id, ID);
    assert_eq!(seen.versions.lock().unwrap()[0].scope, Some(scope()));
    let err = refused(run(&upstream, "find_agent_prompt_versions", json!({})).await);
    assert!(matches!(err, ToolError::Invalid(_)), "{err:?}");
    assert_eq!(
        seen.rpcs.lock().unwrap().len(),
        1,
        "no id reaches no upstream"
    );
}

// ── edit and remove ─────────────────────────────────────────────────────────

#[tokio::test]
async fn edit_sends_the_mask_of_the_fields_named() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(
        &upstream,
        "edit_agent_prompt",
        json!({ "id": ID, "expect_version": 1, "purpose": "q" }),
    )
    .await);
    assert_eq!(out.content, json!({ "id": ID, "version": 2 }));
    ok(run(
        &upstream,
        "edit_agent_prompt",
        json!({ "id": ID, "expect_version": 2, "content": "c2", "composes": ["d"] }),
    )
    .await);
    {
        let edits = seen.edits.lock().unwrap();
        assert_eq!(edits[0].mask.as_ref().unwrap().paths, ["purpose"]);
        assert_eq!(edits[0].purpose, "q");
        assert_eq!(edits[0].expect_version, 1);
        assert_eq!(edits[0].id, ID);
        assert_eq!(edits[0].scope, Some(scope()));
        assert_eq!(
            edits[1].mask.as_ref().unwrap().paths,
            ["content", "composes"]
        );
        assert_eq!(edits[1].composes, ["d"]);
    }
    let err = refused(
        run(
            &upstream,
            "edit_agent_prompt",
            json!({ "id": ID, "expect_version": 1 }),
        )
        .await,
    );
    assert!(matches!(err, ToolError::Invalid(_)), "{err:?}");
}

#[tokio::test]
async fn edit_and_remove_send_a_fresh_key_per_call_and_refuse_a_callers_key() {
    let (upstream, seen) = stub(None).await;
    for _ in 0..2 {
        ok(run(
            &upstream,
            "edit_agent_prompt",
            json!({ "id": ID, "expect_version": 1, "content": "x" }),
        )
        .await);
        let out = ok(run(
            &upstream,
            "remove_agent_prompt",
            json!({ "id": ID, "expect_version": 1 }),
        )
        .await);
        assert_eq!(out.content, json!({ "id": ID, "removed": true }));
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
    assert_eq!(seen.removes.lock().unwrap()[0].scope, Some(scope()));
    for (name, args) in [
        (
            "edit_agent_prompt",
            json!({ "id": ID, "expect_version": 1, "content": "x", "idempotency_key": "k" }),
        ),
        (
            "remove_agent_prompt",
            json!({ "id": ID, "expect_version": 1, "idempotency_key": "k" }),
        ),
    ] {
        let err = refused(run(&upstream, name, args).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m.contains("`idempotency_key`")),
            "{name}: {err:?}"
        );
    }
}

// ── compose ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn compose_calls_compose_prelude_and_answers_its_text_byte_for_byte() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(
        &upstream,
        "compose_agent_prelude",
        json!({ "pattern": "p", "task_topic": "t" }),
    )
    .await);
    assert_eq!(out.content, Value::String(PRELUDE.into()));
    let composes = seen.composes.lock().unwrap();
    assert_eq!(composes.len(), 1);
    assert_eq!(composes[0].pattern, "p");
    assert_eq!(composes[0].task_topic, "t");
    assert_eq!(composes[0].scope, Some(scope()));
}

// ── refusals (ADR-1625) ─────────────────────────────────────────────────────

#[tokio::test]
async fn a_tokened_refusal_reaches_the_caller_byte_for_byte() {
    for status in [
        tonic::Status::not_found("UNRESOLVED_NAME: PATTERN p"),
        tonic::Status::failed_precondition("AMBIGUOUS_LEVEL: p is defined by teams t1, t2"),
        tonic::Status::failed_precondition("UNRESOLVED_DISCIPLINE: d2"),
        tonic::Status::failed_precondition("SEEDED_READ_ONLY: governed"),
    ] {
        let (upstream, _) = stub(Some(status.clone())).await;
        for (name, args) in [
            ("read_agent_prompt", json!({ "name": "p" })),
            ("compose_agent_prelude", json!({ "pattern": "p" })),
            (
                "edit_agent_prompt",
                json!({ "id": ID, "expect_version": 1, "purpose": "q" }),
            ),
        ] {
            let err = refused(run(&upstream, name, args).await);
            assert_eq!(err.to_string(), status.message(), "{name}");
        }
    }
}

#[tokio::test]
async fn an_untokened_not_found_and_an_unavailable_keep_tonics_rendering() {
    for status in [
        tonic::Status::not_found("no such prompt"),
        tonic::Status::unavailable("m"),
    ] {
        let (upstream, _) = stub(Some(status.clone())).await;
        let err = refused(run(&upstream, "read_agent_prompt", json!({ "id": ID })).await);
        assert_eq!(err.to_string(), status.to_string());
        assert_ne!(
            err.to_string(),
            tonic::Status::new(status.code(), crate::tools::reason::TRANSPORT_FAILED).to_string()
        );
    }
}

/// Lazy dial (ADR-0532): a configured `agent-prompt` that nothing answers
/// costs its tools `TRANSPORT_FAILED`'s text, and names no address.
#[tokio::test]
async fn an_unreachable_agent_prompt_is_transport_failed_without_its_address() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        l.local_addr().expect("its address").port()
    };
    let channel =
        crate::upstream::connect_agent_prompt("127.0.0.1", port, None, Duration::from_secs(2))
            .await
            .expect("a lazy channel");
    let upstream = AgentPromptUpstream::new(channel, Duration::from_secs(2));
    let err = refused(run(&upstream, "read_agent_prompt", json!({ "name": "p" })).await);
    let text = err.to_string();
    assert!(
        text.contains(crate::tools::reason::TRANSPORT_FAILED),
        "{text}"
    );
    assert!(!text.contains(&port.to_string()), "{text}");
}

// ── the deadline (ADR-1019) ─────────────────────────────────────────────────

/// Every agent-prompt RPC STATES its deadline as `grpc-timeout`, read off the
/// raw headers on arrival by `hang::AgentPrompt` (a recording hook, not a
/// race, #1245).
#[tokio::test]
async fn every_agent_prompt_rpc_states_its_deadline_and_answers_its_timeout() {
    const BOUND: Duration = Duration::from_secs(1);
    for (name, rpc, args) in [
        (
            "create_agent_prompt",
            "CreateAgentPrompt",
            json!({ "kind": "pattern", "name": "x", "purpose": "p", "content": "c" }),
        ),
        ("read_agent_prompt", "ReadAgentPrompt", json!({ "id": ID })),
        ("find_agent_prompts", "FindAgentPrompts", json!({})),
        (
            "find_agent_prompt_versions",
            "ListAgentPromptVersions",
            json!({ "id": ID }),
        ),
        (
            "edit_agent_prompt",
            "EditAgentPrompt",
            json!({ "id": ID, "expect_version": 1, "purpose": "q" }),
        ),
        (
            "remove_agent_prompt",
            "RemoveAgentPrompt",
            json!({ "id": ID, "expect_version": 1 }),
        ),
        (
            "compose_agent_prelude",
            "ComposePrelude",
            json!({ "pattern": "p" }),
        ),
    ] {
        let seen = Arc::new(hang::Seen::default());
        let upstream = AgentPromptUpstream::new(
            hang::serve(hang::AgentPrompt(Arc::clone(&seen))).await,
            BOUND,
        );
        let started = Instant::now();
        let outcome = run(&upstream, name, args).await;
        let took = started.elapsed();
        assert!(
            took < BOUND + Duration::from_millis(500),
            "{name} took {took:?}"
        );
        match outcome {
            Err(ToolError::Upstream(s)) => {
                assert_eq!(s.code(), tonic::Code::DeadlineExceeded, "{name}: {s}");
                assert_eq!(
                    s.message(),
                    "agent-prompt did not answer within 1s",
                    "{name}"
                );
            }
            Err(e) => panic!("{name}: expected an upstream deadline, got {e:?}"),
            Ok(_) => panic!("{name} cannot succeed against an agent-prompt that never answers"),
        }
        let arrivals = seen.arrivals();
        assert_eq!(
            arrivals.iter().map(|a| a.path.as_str()).collect::<Vec<_>>(),
            [format!(
                "/yadgar.agentpromptapi.v1.AgentPromptService/{rpc}"
            )],
            "{name}: exactly one RPC reaches agent-prompt"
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

// ── through the router ──────────────────────────────────────────────────────

/// A gateway attesting against a stub `iam`, with `agent_prompt` as given, and
/// the stub's resolve counter.
async fn gateway(
    agent_prompt: Option<AgentPromptUpstream>,
) -> (Arc<AppState>, Arc<std::sync::atomic::AtomicUsize>) {
    let (mut state, resolves) =
        state_resolving_to(a_live_credential(), Duration::from_secs(30)).await;
    Arc::get_mut(&mut state)
        .expect("the only reference to a state just built")
        .agent_prompt = agent_prompt;
    (state, resolves)
}

fn envelope(method: &str, params: Value) -> String {
    let mut params = params;
    params["_meta"] = json!({
        meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
        meta_keys::CLIENT_CAPABILITIES: {},
    });
    json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string()
}

async fn list(state: Arc<AppState>) -> Vec<String> {
    let req = post()
        .header(headers::METHOD, "tools/list")
        .body(Body::from(envelope("tools/list", json!({}))))
        .expect("request");
    let (status, body) = send(state, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["result"]["tools"]
        .as_array()
        .expect("a tool array")
        .iter()
        .map(|t| t["name"].as_str().expect("a name").to_string())
        .collect()
}

async fn call(state: Arc<AppState>, tool: &str, arguments: Value) -> (StatusCode, Value) {
    let req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, tool)
        .header("x-yadgar-project", "acme/sentinel-project")
        .header(
            axum::http::header::AUTHORIZATION,
            "Bearer a-token-iam-resolves",
        )
        .body(Body::from(envelope(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )))
        .expect("request");
    send(state, req).await
}

#[tokio::test]
async fn with_no_agent_prompt_tools_list_names_none_of_the_seven() {
    let (state, _) = gateway(None).await;
    let names = list(state).await;
    for name in TOOLS {
        assert!(
            !names.iter().any(|n| n == name),
            "{name} is listed: {names:?}"
        );
    }
    assert!(names.iter().any(|n| n == "read_task"), "{names:?}");
}

#[tokio::test]
async fn with_an_agent_prompt_tools_list_names_all_seven() {
    let (upstream, _) = stub(None).await;
    let (state, _) = gateway(Some(upstream)).await;
    let names = list(state).await;
    for name in TOOLS {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is missing: {names:?}"
        );
    }
    assert!(!names.iter().any(|n| n == "agent_dispatch_prelude"));
}

/// The unknown-tool protocol error, refused before attestation: `iam` is never
/// asked to resolve the token. `agent_dispatch_prelude` answers the same with
/// an agent-prompt configured (ADR-1684).
#[tokio::test]
async fn an_unoffered_tool_and_agent_dispatch_prelude_are_unknown_before_attestation() {
    let (state, resolves) = gateway(None).await;
    for name in TOOLS {
        let (status, body) = call(Arc::clone(&state), name, json!({ "id": ID })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["error"]["message"],
            format!("unknown tool: {name}"),
            "{body}"
        );
    }
    let (upstream, seen) = stub(None).await;
    let (state, configured) = gateway(Some(upstream)).await;
    let (status, body) = call(
        state,
        "agent_dispatch_prelude",
        json!({ "pattern": "p", "task_topic": "t" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["error"]["message"], "unknown tool: agent_dispatch_prelude",
        "{body}"
    );
    assert_eq!(resolves.load(Ordering::SeqCst), 0, "no call reached iam");
    assert_eq!(configured.load(Ordering::SeqCst), 0, "no call reached iam");
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

/// The criterion end to end: the tool answer's text is `ComposePrelude`'s
/// `text`, byte for byte, followed by nothing. The text item is the prelude,
/// not its JSON spelling.
#[tokio::test]
async fn compose_agent_prelude_answers_the_prelude_text_as_it_is() {
    let (upstream, seen) = stub(None).await;
    let (state, _) = gateway(Some(upstream)).await;
    let (status, body) = call(
        state,
        "compose_agent_prelude",
        json!({ "pattern": "p", "task_topic": "t" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let result = &body["result"];
    assert!(result.get("isError").is_none(), "{body}");
    let content = result["content"].as_array().expect("a content array");
    assert_eq!(content.len(), 1, "followed by nothing: {body}");
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[0]["text"].as_str(), Some(PRELUDE), "{body}");
    assert_eq!(result["structuredContent"], json!({ "text": PRELUDE }));
    assert_eq!(*seen.rpcs.lock().unwrap(), ["ComposePrelude"]);
}
