//! Adr S7: the five adr tools (ADR-1640) against an `adr` stub that records
//! what reached it, and what one deployment offers (ADR-1851 step 1).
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
use crate::pb::yadgar::adr::v1::{Adr, AdrStatus, AdrSummary};
use crate::pb::yadgar::adrapi::v1::adr_ref::Key;
use crate::pb::yadgar::adrapi::v1::adr_service_server::{AdrService, AdrServiceServer};
use crate::pb::yadgar::adrapi::v1::*;
use crate::pb::yadgar::common::v1::{Meta, Scope, Visibility};
use crate::tools::{self, Output, ToolError};
use crate::upstream::{
    hang, AdrUpstream, AgentPromptUpstream, BlockUpstream, MemoryUpstream, TaskUpstream,
};

const TOOLS: [&str; 5] = [
    "create_adr",
    "read_adr",
    "find_adrs",
    "edit_adr",
    "transition_adr",
];
const READS: [&str; 2] = ["read_adr", "find_adrs"];
const WRITES: [&str; 3] = ["create_adr", "edit_adr", "transition_adr"];
const CAPTURE_LINE: &str = "Where a capture belongs: see the capture-routing block.";
const PROJECT: &str = "yadgar:project:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
/// The caller's name for [`PROJECT`] (ADR-1781): what every answer must carry.
const NAME: &str = "acme/web";

/// The read set the gateway hands `tools::call`: the resolved project first.
fn reach() -> Vec<(String, String)> {
    vec![(PROJECT.to_string(), NAME.to_string())]
}
const ID: &str = "yadgar:adr:0192f3c1-8a4e-7c2d-9b11-000000000001";
const PRECONDITION: &str = "version mismatch, or no such record in reach";

/// Every request that reached the stub, by RPC, in order.
#[derive(Default)]
struct Seen {
    rpcs: Mutex<Vec<&'static str>>,
    creates: Mutex<Vec<CreateAdrRequest>>,
    reads: Mutex<Vec<ReadAdrRequest>>,
    finds: Mutex<Vec<FindAdrsRequest>>,
    edits: Mutex<Vec<EditAdrRequest>>,
    transitions: Mutex<Vec<TransitionAdrRequest>>,
}

/// `adr`, answering every RPC with `refusal` when one is set.
struct Stub {
    seen: Arc<Seen>,
    refusal: Option<tonic::Status>,
}

fn meta(version: u64) -> Meta {
    Meta {
        id: ID.into(),
        version,
        project_id: PROJECT.into(),
        visibility: Visibility::Project as i32,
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
impl AdrService for Stub {
    async fn create_adr(
        &self,
        request: tonic::Request<CreateAdrRequest>,
    ) -> Result<tonic::Response<CreateAdrResponse>, tonic::Status> {
        self.seen.creates.lock().unwrap().push(request.into_inner());
        let ok = CreateAdrResponse {
            meta: Some(meta(1)),
            number: 1900,
            superseded_numbers: vec![803],
        };
        self.answer("CreateAdr", ok)
    }

    async fn read_adr(
        &self,
        request: tonic::Request<ReadAdrRequest>,
    ) -> Result<tonic::Response<ReadAdrResponse>, tonic::Status> {
        self.seen.reads.lock().unwrap().push(request.into_inner());
        let digest: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(8).wrapping_add(1));
        let ok = ReadAdrResponse {
            adr: Some(Adr {
                meta: Some(meta(2)),
                number: 1900,
                title: "t".into(),
                status: AdrStatus::Accepted as i32,
                decision: "d".into(),
                context: "c".into(),
                consequences: "q".into(),
                alternatives_rejected: vec!["a".into()],
                supersedes: vec!["yadgar:adr:old".into()],
                rationale: "r".into(),
                revisit_trigger: "v".into(),
                decided_on: "2026-12-30".into(),
                subsystem: "gateway".into(),
                superseded_by: vec!["yadgar:adr:new".into()],
                legacy_supersedes: vec!["ADR-0001".into()],
                fields_sha256: digest.to_vec(),
            }),
        };
        self.answer("ReadAdr", ok)
    }

    async fn find_adrs(
        &self,
        request: tonic::Request<FindAdrsRequest>,
    ) -> Result<tonic::Response<FindAdrsResponse>, tonic::Status> {
        self.seen.finds.lock().unwrap().push(request.into_inner());
        let ok = FindAdrsResponse {
            adrs: vec![AdrSummary {
                id: ID.into(),
                version: 2,
                number: 1900,
                title: "t".into(),
                status: AdrStatus::Proposed as i32,
                decided_on: "2026-12-30".into(),
                subsystem: "gateway".into(),
                supersedes_numbers: vec![803],
                superseded_by_numbers: vec![],
                legacy_supersedes: vec![],
            }],
            next_page_token: "t2".into(),
        };
        self.answer("FindAdrs", ok)
    }

    async fn edit_adr(
        &self,
        request: tonic::Request<EditAdrRequest>,
    ) -> Result<tonic::Response<EditAdrResponse>, tonic::Status> {
        self.seen.edits.lock().unwrap().push(request.into_inner());
        let ok = EditAdrResponse {
            meta: Some(meta(3)),
        };
        self.answer("EditAdr", ok)
    }

    async fn transition_adr(
        &self,
        request: tonic::Request<TransitionAdrRequest>,
    ) -> Result<tonic::Response<TransitionAdrResponse>, tonic::Status> {
        self.seen
            .transitions
            .lock()
            .unwrap()
            .push(request.into_inner());
        let ok = TransitionAdrResponse {
            meta: Some(meta(3)),
            from: AdrStatus::Proposed as i32,
            superseded_numbers: vec![803],
        };
        self.answer("TransitionAdr", ok)
    }
}

/// Serve a stub on an ephemeral port, bound before it is served.
async fn stub(refusal: Option<tonic::Status>) -> (AdrUpstream, Arc<Seen>) {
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
            .add_service(AdrServiceServer::new(served))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    (AdrUpstream::new(channel, Duration::from_secs(16)), seen)
}

/// The attested scope, with fields a test can recognise on arrival.
fn scope() -> Scope {
    Scope {
        user_id: "user-sentinel".into(),
        project_id: PROJECT.into(),
        request_id: "req-s7".into(),
        team_ids: vec!["yadgar:team:sentinel".into()],
        ..Scope::default()
    }
}

/// An upstream that never dials: no adr tool may reach it.
fn closed() -> crate::upstream::Upstream {
    crate::upstream::Upstream::new(
        tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(16),
    )
}

async fn run_on(adr: Option<&AdrUpstream>, name: &str, args: Value) -> Result<Output, ToolError> {
    let (task, memory, block, agent_prompt): (
        TaskUpstream,
        MemoryUpstream,
        BlockUpstream,
        AgentPromptUpstream,
    ) = (closed(), closed(), closed(), closed());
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
            agent_prompt: &agent_prompt,
            adr,
            recall: None,
        },
        scope(),
        name,
        &args,
        &reach(),
    )
    .await
}

async fn run(upstream: &AdrUpstream, name: &str, args: Value) -> Result<Output, ToolError> {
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

/// A valid `create_adr` argument set, every required field present.
fn a_create() -> Value {
    json!({
        "title": "t",
        "status": "proposed",
        "decided_on": "2026-12-30",
        "context": "c",
        "decision": "d",
        "rationale": "r",
        "consequences": "q",
        "revisit_trigger": "v",
    })
}

fn with(mut base: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    base
}

// ── membership, module, kind ────────────────────────────────────────────────

/// § S7: `SERVED` holds the base names plus exactly the five, each once.
#[test]
fn served_ends_with_the_five_adr_tools_each_once() {
    // After the twenty-nine task, project, memory, wiki, block and
    // agent-prompt names the base serves, and before `recall` (recall R5).
    assert_eq!(tools::SERVED.len(), 29 + 5 + 1);
    assert_eq!(&tools::SERVED[29..34], &TOOLS);
    for name in TOOLS {
        assert_eq!(
            tools::SERVED.iter().filter(|n| **n == name).count(),
            1,
            "{name} is served once"
        );
        assert_eq!(tools::label_for(name), Some(name));
    }
}

/// § S7: `module_for` is `adr`; `is_write` false for the two reads and true
/// for the three writes, so `adr.read` and `adr.write` are the buckets.
#[test]
fn each_adr_tool_belongs_to_adr_and_two_read() {
    for name in TOOLS {
        assert_eq!(tools::module_for(name), Some("adr"), "{name}");
    }
    for name in READS {
        assert!(!tools::is_write(name), "{name} only reads");
    }
    for name in WRITES {
        assert!(tools::is_write(name), "{name} writes");
    }
}

/// ADR-1851 step 1: the five are offered only where the deployment configured
/// an `adr`; every other tool is unaffected by the flag.
#[test]
fn the_five_are_offered_only_where_an_adr_is_configured() {
    let none = tools::Optional::default();
    let adr = tools::Optional {
        adr: true,
        ..tools::Optional::default()
    };
    for name in TOOLS {
        assert!(!tools::offered(name, none), "{name}");
        assert!(tools::offered(name, adr), "{name}");
        assert!(tools::offered(name, tools::Optional::ALL), "{name}");
    }
    let names = |o: tools::Optional| -> Vec<String> {
        tools::offered_definitions(o)
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert!(!names(none)
        .iter()
        .any(|n| n.ends_with("_adr") || n == "find_adrs"));
    assert_eq!(names(adr).len(), names(none).len() + 5);
    assert!(tools::offered("read_task", none));
    assert!(tools::offered("read_agent_prompt", none));
}

/// With no `adr` hop, a direct call of an adr tool is the unknown-tool error.
#[tokio::test]
async fn with_no_adr_hop_a_call_is_the_unknown_tool_error() {
    for name in TOOLS {
        let err = refused(run_on(None, name, json!({})).await);
        assert!(
            matches!(&err, ToolError::Unknown(n) if n == name),
            "{name}: {err:?}"
        );
    }
}

// ── schemas and descriptions ────────────────────────────────────────────────

/// § S7: `create_adr` requires the eight fields; `status` is `proposed` or
/// `accepted`; `title` has `maxLength` 256; `visibility` is optional,
/// `private` or `project`.
#[test]
fn create_requires_the_eight_fields_and_bounds_title_status_and_visibility() {
    let schema = &tool("create_adr")["inputSchema"];
    let mut required: Vec<&str> = schema["required"]
        .as_array()
        .expect("a required list")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    required.sort_unstable();
    assert_eq!(
        required,
        [
            "consequences",
            "context",
            "decided_on",
            "decision",
            "rationale",
            "revisit_trigger",
            "status",
            "title",
        ]
    );
    let properties = &schema["properties"];
    assert_eq!(properties["title"]["maxLength"], 256);
    assert_eq!(
        properties["status"]["enum"],
        json!(["proposed", "accepted"])
    );
    assert_eq!(
        properties["visibility"]["enum"],
        json!(["private", "project"])
    );
}

/// § S7: `create_adr`'s description ENDS with the capture-routing line, and no
/// other adr tool's description carries it.
#[test]
fn only_create_ends_with_the_capture_routing_line() {
    let create = tool("create_adr")["description"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(create.ends_with(CAPTURE_LINE), "{create}");
    assert_eq!(create.matches(CAPTURE_LINE).count(), 1, "{create}");
    for name in TOOLS.iter().filter(|n| **n != "create_adr") {
        let description = tool(name)["description"].as_str().unwrap().to_string();
        assert!(!description.contains(CAPTURE_LINE), "{name}: {description}");
    }
}

/// § S7: each `inputSchema` refuses an unknown property, and so does each call,
/// before any upstream call.
#[tokio::test]
async fn every_adr_schema_and_call_refuses_an_unknown_property() {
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

/// § S7: `find_adrs`' description names the default binding set.
#[test]
fn find_says_it_defaults_to_proposed_and_accepted() {
    let description = tool("find_adrs")["description"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        description.contains("With no statuses, the answer holds proposed and accepted records"),
        "{description}"
    );
}

#[test]
fn only_create_takes_an_idempotency_key() {
    assert!(tool("create_adr")["inputSchema"]["properties"]
        .get("idempotency_key")
        .is_some());
    for name in TOOLS.iter().filter(|n| **n != "create_adr") {
        let properties = &tool(name)["inputSchema"]["properties"];
        assert!(properties.get("idempotency_key").is_none(), "{name}");
    }
}

// ── create ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn create_sends_the_attested_scope_the_fields_and_the_callers_key() {
    let (upstream, seen) = stub(None).await;
    let args = with(
        a_create(),
        json!({
            "alternatives_rejected": ["a1", "a2"],
            "subsystem": "Gateway",
            "legacy_supersedes": ["ADR-0001"],
            "idempotency_key": "k",
        }),
    );
    let out = ok(run(&upstream, "create_adr", args).await);
    assert_eq!(
        out.content,
        json!({
            "id": ID,
            "version": 1,
            "project_id": NAME,
            "number": 1900,
            "superseded_numbers": [803],
        })
    );
    assert_eq!(out.rows, 1);
    let creates = seen.creates.lock().unwrap();
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0].scope, Some(scope()));
    assert_eq!(creates[0].idempotency.as_ref().unwrap().key, "k");
    let f = creates[0].fields.as_ref().expect("fields");
    assert_eq!(f.title, "t");
    assert_eq!(f.status, AdrStatus::Proposed as i32);
    assert_eq!(f.decided_on, "2026-12-30");
    assert_eq!(f.context, "c");
    assert_eq!(f.decision, "d");
    assert_eq!(f.rationale, "r");
    assert_eq!(f.consequences, "q");
    assert_eq!(f.revisit_trigger, "v");
    assert_eq!(f.alternatives_rejected, ["a1", "a2"]);
    // Forwarded as sent: `adr` trims and lower-cases (S6).
    assert_eq!(f.subsystem, "Gateway");
    assert_eq!(f.legacy_supersedes, ["ADR-0001"]);
    assert!(f.supersedes.is_empty());
}

/// § S7: `supersedes: [803]` arrives as `AdrRef{number: 803}`; a URN arrives as
/// `AdrRef{id}`.
#[tokio::test]
async fn create_sends_a_superseded_number_as_an_adr_ref_number() {
    let (upstream, seen) = stub(None).await;
    ok(run(
        &upstream,
        "create_adr",
        with(a_create(), json!({ "supersedes": [803, "yadgar:adr:x"] })),
    )
    .await);
    let creates = seen.creates.lock().unwrap();
    let refs = &creates[0].fields.as_ref().unwrap().supersedes;
    assert_eq!(
        refs,
        &[
            AdrRef {
                key: Some(Key::Number(803))
            },
            AdrRef {
                key: Some(Key::Id("yadgar:adr:x".into()))
            },
        ]
    );
}

/// § S7: no `idempotency_key` means a fresh key per call, as for tasks.
#[tokio::test]
async fn create_with_no_key_sends_a_fresh_key_per_call() {
    let (upstream, seen) = stub(None).await;
    for _ in 0..2 {
        ok(run(&upstream, "create_adr", a_create()).await);
    }
    let creates = seen.creates.lock().unwrap();
    let keys: Vec<&str> = creates
        .iter()
        .map(|c| c.idempotency.as_ref().unwrap().key.as_str())
        .collect();
    assert!(keys.iter().all(|k| !k.is_empty()), "{keys:?}");
    assert_ne!(keys[0], keys[1], "a fresh key per call");
}

/// § S7 (AO15): `visibility` is sent as `AdrFields.visibility`, unset when
/// absent.
#[tokio::test]
async fn create_sends_the_visibility_named_and_none_when_absent() {
    let (upstream, seen) = stub(None).await;
    for (args, want) in [
        (a_create(), Visibility::Unspecified),
        (
            with(a_create(), json!({ "visibility": "private" })),
            Visibility::Private,
        ),
        (
            with(a_create(), json!({ "visibility": "project" })),
            Visibility::Project,
        ),
    ] {
        ok(run(&upstream, "create_adr", args).await);
        let creates = seen.creates.lock().unwrap();
        let got = creates.last().unwrap().fields.as_ref().unwrap().visibility;
        assert_eq!(got, want as i32);
    }
}

/// A missing required field, a status outside the two, a team visibility or
/// an over-long title is the caller's error, before any upstream call.
#[tokio::test]
async fn create_refuses_a_bad_call_before_any_upstream_call() {
    let (upstream, seen) = stub(None).await;
    let mut missing = a_create();
    missing.as_object_mut().unwrap().remove("revisit_trigger");
    for args in [
        missing,
        with(a_create(), json!({ "status": "rejected" })),
        with(a_create(), json!({ "visibility": "team" })),
        with(a_create(), json!({ "title": "x".repeat(257) })),
        with(a_create(), json!({ "supersedes": [true] })),
    ] {
        let err = refused(run(&upstream, "create_adr", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    // 256 code points is the bound, not bytes.
    ok(run(
        &upstream,
        "create_adr",
        with(a_create(), json!({ "title": "é".repeat(256) })),
    )
    .await);
    assert_eq!(seen.rpcs.lock().unwrap().as_slice(), ["CreateAdr"]);
}

// ── read and find ───────────────────────────────────────────────────────────

#[tokio::test]
async fn read_by_id_or_number_answers_the_whole_record() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(&upstream, "read_adr", json!({ "number": 1900 })).await);
    ok(run(&upstream, "read_adr", json!({ "id": ID })).await);
    let reads = seen.reads.lock().unwrap();
    assert_eq!(reads[0].scope, Some(scope()));
    assert_eq!(
        reads[0].adr,
        Some(AdrRef {
            key: Some(Key::Number(1900))
        })
    );
    assert_eq!(
        reads[1].adr,
        Some(AdrRef {
            key: Some(Key::Id(ID.into()))
        })
    );
    let c = &out.content;
    assert_eq!(c["id"], ID);
    assert_eq!(c["version"], 2);
    assert_eq!(c["project_id"], NAME);
    assert_eq!(c["number"], 1900);
    assert_eq!(c["status"], "accepted");
    assert_eq!(c["visibility"], "project");
    assert_eq!(c["title"], "t");
    assert_eq!(c["decided_on"], "2026-12-30");
    assert_eq!(c["context"], "c");
    assert_eq!(c["decision"], "d");
    assert_eq!(c["rationale"], "r");
    assert_eq!(c["alternatives_rejected"], json!(["a"]));
    assert_eq!(c["consequences"], "q");
    assert_eq!(c["revisit_trigger"], "v");
    assert_eq!(c["subsystem"], "gateway");
    assert_eq!(c["supersedes"], json!(["yadgar:adr:old"]));
    assert_eq!(c["superseded_by"], json!(["yadgar:adr:new"]));
    assert_eq!(c["legacy_supersedes"], json!(["ADR-0001"]));
    let digest = c["fields_sha256"].as_str().expect("a hex digest");
    assert_eq!(digest.len(), 64);
    assert!(digest.starts_with("0109111921"), "{digest}");
}

#[tokio::test]
async fn a_ref_with_both_or_neither_key_is_refused_before_any_call() {
    let (upstream, seen) = stub(None).await;
    for (name, args) in [
        ("read_adr", json!({})),
        ("read_adr", json!({ "id": ID, "number": 1 })),
        ("edit_adr", json!({ "expect_version": 1, "title": "t" })),
        (
            "transition_adr",
            json!({ "id": ID, "number": 1, "expect_version": 1, "to": "accepted" }),
        ),
    ] {
        let err = refused(run(&upstream, name, args.clone()).await);
        assert!(
            matches!(err, ToolError::Invalid(_)),
            "{name} {args}: {err:?}"
        );
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

/// § S7: no `statuses` sends the binding set `[PROPOSED, ACCEPTED]`; named
/// statuses are sent as named.
#[tokio::test]
async fn find_with_no_statuses_sends_the_binding_set() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(&upstream, "find_adrs", json!({})).await);
    ok(run(
        &upstream,
        "find_adrs",
        json!({ "statuses": ["superseded", "rejected"], "page_size": 3, "page_token": "p" }),
    )
    .await);
    let finds = seen.finds.lock().unwrap();
    assert_eq!(finds[0].scope, Some(scope()));
    assert_eq!(
        finds[0].statuses,
        [AdrStatus::Proposed as i32, AdrStatus::Accepted as i32]
    );
    assert_eq!(
        finds[1].statuses,
        [AdrStatus::Superseded as i32, AdrStatus::Rejected as i32]
    );
    assert_eq!((finds[1].page_size, finds[1].page_token.as_str()), (3, "p"));
    assert_eq!(
        out.content,
        json!({
            "adrs": [{
                "id": ID,
                "version": 2,
                "number": 1900,
                "title": "t",
                "status": "proposed",
                "decided_on": "2026-12-30",
                "subsystem": "gateway",
                "supersedes_numbers": [803],
                "superseded_by_numbers": [],
                "legacy_supersedes": [],
            }],
            "next_page_token": "t2",
        })
    );
    assert_eq!(out.rows, 1);
}

// ── edit and transition ─────────────────────────────────────────────────────

/// The edit mask is the set of fields the call names; a fresh key per call.
#[tokio::test]
async fn edit_sends_the_mask_of_the_fields_named_and_a_fresh_key() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(
        &upstream,
        "edit_adr",
        json!({ "number": 1900, "expect_version": 2, "decision": "d2", "supersedes": [803] }),
    )
    .await);
    assert_eq!(
        out.content,
        json!({ "id": ID, "version": 3, "project_id": NAME })
    );
    ok(run(
        &upstream,
        "edit_adr",
        json!({ "id": ID, "expect_version": 3, "title": "t2" }),
    )
    .await);
    let edits = seen.edits.lock().unwrap();
    assert_eq!(edits[0].scope, Some(scope()));
    assert_eq!(edits[0].expect_version, 2);
    assert_eq!(
        edits[0].adr,
        Some(AdrRef {
            key: Some(Key::Number(1900))
        })
    );
    assert_eq!(
        edits[0].update_mask.as_ref().unwrap().paths,
        ["decision", "supersedes"]
    );
    let f = edits[0].fields.as_ref().unwrap();
    assert_eq!(f.decision, "d2");
    assert_eq!(
        f.supersedes,
        [AdrRef {
            key: Some(Key::Number(803))
        }]
    );
    assert_eq!(edits[1].update_mask.as_ref().unwrap().paths, ["title"]);
    let keys: Vec<&str> = edits
        .iter()
        .map(|e| e.idempotency.as_ref().unwrap().key.as_str())
        .collect();
    assert!(keys.iter().all(|k| !k.is_empty()));
    assert_ne!(keys[0], keys[1]);
}

#[tokio::test]
async fn edit_refuses_no_field_no_version_or_a_status() {
    let (upstream, seen) = stub(None).await;
    for args in [
        json!({ "id": ID, "expect_version": 1 }),
        json!({ "id": ID, "title": "t" }),
        json!({ "id": ID, "expect_version": 1, "status": "accepted" }),
        json!({ "id": ID, "expect_version": 1, "idempotency_key": "k", "title": "t" }),
    ] {
        let err = refused(run(&upstream, "edit_adr", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn transition_sends_the_target_status_and_answers_the_move() {
    let (upstream, seen) = stub(None).await;
    let out = ok(run(
        &upstream,
        "transition_adr",
        json!({ "id": ID, "expect_version": 2, "to": "accepted" }),
    )
    .await);
    assert_eq!(
        out.content,
        json!({
            "id": ID,
            "version": 3,
            "project_id": NAME,
            "from": "proposed",
            "superseded_numbers": [803],
        })
    );
    ok(run(
        &upstream,
        "transition_adr",
        json!({ "number": 7, "expect_version": 1, "to": "rejected" }),
    )
    .await);
    for args in [
        json!({ "id": ID, "expect_version": 1, "to": "superseded" }),
        json!({ "id": ID, "expect_version": 1 }),
    ] {
        let err = refused(run(&upstream, "transition_adr", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    let moves = seen.transitions.lock().unwrap();
    assert_eq!(moves[0].scope, Some(scope()));
    assert_eq!(moves[0].to, AdrStatus::Accepted as i32);
    assert_eq!(moves[0].expect_version, 2);
    assert_eq!(moves[1].to, AdrStatus::Rejected as i32);
    assert_eq!(
        moves[1].adr,
        Some(AdrRef {
            key: Some(Key::Number(7))
        })
    );
    assert!(!moves[0].idempotency.as_ref().unwrap().key.is_empty());
    assert_ne!(
        moves[0].idempotency.as_ref().unwrap().key,
        moves[1].idempotency.as_ref().unwrap().key
    );
}

// ── refusals ────────────────────────────────────────────────────────────────

/// § S7: an `adr` answering `FAILED_PRECONDITION` is one tool-error text that
/// names a version conflict or a missing record, as for tasks: the module's
/// one sentence, under its code, on every tool.
#[tokio::test]
async fn a_failed_precondition_is_one_text_naming_a_version_conflict_or_a_missing_record() {
    let (upstream, _) = stub(Some(tonic::Status::failed_precondition(PRECONDITION))).await;
    for (name, args) in [
        ("create_adr", a_create()),
        ("read_adr", json!({ "id": ID })),
        ("find_adrs", json!({})),
        (
            "edit_adr",
            json!({ "id": ID, "expect_version": 1, "title": "t" }),
        ),
        (
            "transition_adr",
            json!({ "id": ID, "expect_version": 1, "to": "accepted" }),
        ),
    ] {
        let err = refused(run(&upstream, name, args).await);
        assert!(
            matches!(&err, ToolError::Upstream(s) if s.code() == tonic::Code::FailedPrecondition),
            "{name}: {err:?}"
        );
        // tonic's rendering, which names the code, with the module's one
        // sentence for both cases: what a task tool's caller reads.
        let text = err.to_string();
        assert!(text.contains(PRECONDITION), "{name}: {text}");
        assert_eq!(
            text,
            tonic::Status::failed_precondition(PRECONDITION).to_string(),
            "{name}"
        );
    }
}

/// A `VERSION_MISMATCH:` token passes through byte for byte (ADR-1625), as on
/// every module tool.
#[tokio::test]
async fn a_tokened_version_mismatch_reaches_the_caller_byte_for_byte() {
    let message = "VERSION_MISMATCH: expect_version 1, current 2";
    let (upstream, _) = stub(Some(tonic::Status::failed_precondition(message))).await;
    let err = refused(
        run(
            &upstream,
            "edit_adr",
            json!({ "id": ID, "expect_version": 1, "title": "t" }),
        )
        .await,
    );
    assert_eq!(err.to_string(), message);
}

/// § S7: `ADR_HOST`/`ADR_PORT` where nothing listens: `read_adr` answers a
/// tool error whose text is `TRANSPORT_FAILED`'s, naming no address.
#[tokio::test]
async fn an_unreachable_adr_is_transport_failed_without_its_address() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        l.local_addr().expect("its address").port()
    };
    let channel = crate::upstream::connect_adr("127.0.0.1", port, None, Duration::from_secs(2))
        .await
        .expect("a lazy channel");
    let upstream = AdrUpstream::new(channel, Duration::from_secs(2));
    let err = refused(run(&upstream, "read_adr", json!({ "number": 1 })).await);
    let text = err.to_string();
    assert!(
        text.contains(crate::tools::reason::TRANSPORT_FAILED),
        "{text}"
    );
    assert!(!text.contains(&port.to_string()), "{text}");
}

// ── the deadline (ADR-1019) ─────────────────────────────────────────────────

/// § S7: every adr RPC STATES its deadline as `grpc-timeout`, no larger than
/// the hop's timeout, read off the raw headers on arrival by `hang::Adr`.
#[tokio::test]
async fn every_adr_rpc_states_its_deadline_and_answers_its_timeout() {
    const BOUND: Duration = Duration::from_secs(1);
    for (name, rpc, args) in [
        ("create_adr", "CreateAdr", a_create()),
        ("read_adr", "ReadAdr", json!({ "id": ID })),
        ("find_adrs", "FindAdrs", json!({})),
        (
            "edit_adr",
            "EditAdr",
            json!({ "id": ID, "expect_version": 1, "title": "t" }),
        ),
        (
            "transition_adr",
            "TransitionAdr",
            json!({ "id": ID, "expect_version": 1, "to": "accepted" }),
        ),
    ] {
        let seen = Arc::new(hang::Seen::default());
        let upstream = AdrUpstream::new(hang::serve(hang::Adr(Arc::clone(&seen))).await, BOUND);
        let started = Instant::now();
        // Bounded here too, so a call that states no deadline fails this test
        // rather than hanging it: `hang::Adr` never answers.
        let outcome =
            tokio::time::timeout(BOUND + Duration::from_secs(2), run(&upstream, name, args))
                .await
                .unwrap_or_else(|_| {
                    panic!("{name} never returned: it carries no deadline (ADR-1019)")
                });
        let took = started.elapsed();
        assert!(
            took < BOUND + Duration::from_millis(500),
            "{name} took {took:?}"
        );
        match outcome {
            Err(ToolError::Upstream(s)) => {
                assert_eq!(s.code(), tonic::Code::DeadlineExceeded, "{name}: {s}");
                assert_eq!(s.message(), "adr did not answer within 1s", "{name}");
            }
            Err(e) => panic!("{name}: expected an upstream deadline, got {e:?}"),
            Ok(_) => panic!("{name} cannot succeed against an adr that never answers"),
        }
        let arrivals = seen.arrivals();
        assert_eq!(
            arrivals.iter().map(|a| a.path.as_str()).collect::<Vec<_>>(),
            [format!("/yadgar.adrapi.v1.AdrService/{rpc}")],
            "{name}: exactly one RPC reaches adr"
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

/// A gateway attesting against a stub `iam`, with `adr` as given, and the
/// stub's resolve counter.
async fn gateway(adr: Option<AdrUpstream>) -> (Arc<AppState>, Arc<std::sync::atomic::AtomicUsize>) {
    let (mut state, resolves) =
        state_resolving_to(a_live_credential(), Duration::from_secs(30)).await;
    Arc::get_mut(&mut state)
        .expect("the only reference to a state just built")
        .adr = adr;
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
async fn with_an_adr_tools_list_names_all_five() {
    let (upstream, _) = stub(None).await;
    let (state, _) = gateway(Some(upstream)).await;
    let names = list(state).await;
    for name in TOOLS {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is missing: {names:?}"
        );
    }
}

/// ADR-1851 step 1: with no adr, `tools/list` names none of the five, and a
/// call of one is the unknown-tool protocol error, refused before attestation.
#[tokio::test]
async fn with_no_adr_tools_list_names_none_and_a_call_is_unknown_before_attestation() {
    let (state, resolves) = gateway(None).await;
    let names = list(Arc::clone(&state)).await;
    for name in TOOLS {
        assert!(!names.iter().any(|n| n == name), "{name}: {names:?}");
    }
    let (status, body) = call(state, "read_adr", json!({ "number": 1 })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["error"]["message"], "unknown tool: read_adr", "{body}");
    assert_eq!(resolves.load(Ordering::SeqCst), 0, "no call reached iam");
}

/// Through the router, a configured adr is reached and answers the record.
#[tokio::test]
async fn read_adr_through_the_router_reaches_adr() {
    let (upstream, seen) = stub(None).await;
    let (state, _) = gateway(Some(upstream)).await;
    let (status, body) = call(state, "read_adr", json!({ "number": 1900 })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["result"].get("isError").is_none(), "{body}");
    assert_eq!(seen.rpcs.lock().unwrap().as_slice(), ["ReadAdr"]);
}
