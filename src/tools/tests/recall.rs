//! Recall R5: the `recall` tool (D77), against a `recall` stub that records
//! what reached it and an in-memory handle store.
//!
//! Every name, field and sentence asserted here is WRITTEN OUT, never read from
//! the code under test, for the reason `EXPECTED` gives.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use prost::Message as _;

use crate::pb::yadgar::common::v1::Meta;
use crate::pb::yadgar::recall::v1::recall_service_server::{RecallService, RecallServiceServer};
use crate::pb::yadgar::recall::v1::{Hit, RecallRequest, RecallResponse};
use crate::pb::yadgar::tag::v1::{Tag, TagStatus};
use crate::upstream::RecallUpstream;

use super::handle::{self, Handles, Pending, Store};
use super::*;

const PROJECT: &str = "yadgar:project:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
const OPS: &str = "yadgar:tag:0192f3c1-8a4e-7c2d-9b11-00000000000a";
const OPS_ALIAS: &str = "yadgar:tag:0192f3c1-8a4e-7c2d-9b11-00000000000b";
const UNNAMED: &str = "yadgar:tag:0192f3c1-8a4e-7c2d-9b11-00000000000c";
/// The sentence every unusable handle gets, whichever case it was (D77).
const GONE: &str = "expired or evicted; run the query again";
const TTL: Duration = Duration::from_secs(1234);
const CAP: usize = 131_072;

// ── the stub and the store ──────────────────────────────────────────────────

struct Stub {
    seen: Arc<Mutex<Vec<RecallRequest>>>,
    answer: Result<RecallResponse, tonic::Status>,
}

#[tonic::async_trait]
impl RecallService for Stub {
    async fn recall(
        &self,
        request: tonic::Request<RecallRequest>,
    ) -> Result<tonic::Response<RecallResponse>, tonic::Status> {
        self.seen.lock().unwrap().push(request.into_inner());
        self.answer.clone().map(tonic::Response::new)
    }
}

async fn serve(stub: Stub, timeout: Duration) -> RecallUpstream {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(RecallServiceServer::new(stub))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    RecallUpstream::new(channel, timeout)
}

/// How the in-memory store behaves.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Works,
    Fails,
    Stalls,
    /// A read is a test failure: the call must not get that far.
    NeverRead,
}

#[derive(Default)]
struct Memory {
    entries: Mutex<HashMap<String, (Vec<u8>, Duration)>>,
    puts: Mutex<u32>,
    gets: Mutex<u32>,
}

struct Mem {
    data: Arc<Memory>,
    mode: Mode,
}

impl Store for Mem {
    fn put(&self, key: String, value: Vec<u8>, ttl: Duration) -> Pending<'_, ()> {
        Box::pin(async move {
            *self.data.puts.lock().unwrap() += 1;
            match self.mode {
                Mode::Fails => Err("refused".into()),
                Mode::Stalls => std::future::pending().await,
                _ => {
                    // A real cache answers a few milliseconds later: a write
                    // given no time at all must not succeed here.
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    self.data.entries.lock().unwrap().insert(key, (value, ttl));
                    Ok(())
                }
            }
        })
    }

    fn get(&self, key: String) -> Pending<'_, Option<Vec<u8>>> {
        Box::pin(async move {
            *self.data.gets.lock().unwrap() += 1;
            match self.mode {
                Mode::NeverRead => panic!("the handle cache was read"),
                Mode::Fails => Err("refused".into()),
                Mode::Stalls => std::future::pending().await,
                Mode::Works => Ok(self
                    .data
                    .entries
                    .lock()
                    .unwrap()
                    .get(&key)
                    .map(|(v, _)| v.clone())),
            }
        })
    }
}

/// One deployment's recall hop: the stub, its record, and the store.
struct Rig {
    hop: Recall,
    seen: Arc<Mutex<Vec<RecallRequest>>>,
    data: Arc<Memory>,
}

async fn rig_with(
    answer: Result<RecallResponse, tonic::Status>,
    mode: Mode,
    cap: usize,
    timeout: Duration,
) -> Rig {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let data = Arc::new(Memory::default());
    let upstream = serve(
        Stub {
            seen: Arc::clone(&seen),
            answer,
        },
        timeout,
    )
    .await;
    let store = Arc::new(Mem {
        data: Arc::clone(&data),
        mode,
    });
    Rig {
        hop: Recall {
            upstream,
            handles: Handles::new(store, TTL, cap),
        },
        seen,
        data,
    }
}

async fn rig(answer: RecallResponse) -> Rig {
    rig_with(Ok(answer), Mode::Works, CAP, Duration::from_secs(16)).await
}

// ── fixtures ────────────────────────────────────────────────────────────────

fn tag(id: &str, name: &str, status: TagStatus, target: &str) -> Tag {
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

/// Two hits: the first tagged with a canonical tag and an alias of it, the
/// second with an id `tag_rows` has no row for.
fn answer() -> RecallResponse {
    RecallResponse {
        hits: vec![
            Hit {
                urn: "yadgar:memory:one".into(),
                snippet: "the borrow checker".into(),
                score: 0.75,
                provider: "memory".into(),
                tags: vec![OPS.into(), OPS_ALIAS.into()],
                anchor: String::new(),
                heading_path: vec![],
            },
            Hit {
                urn: "yadgar:wiki:two".into(),
                snippet: "lifetimes".into(),
                score: 0.5,
                provider: "wiki".into(),
                tags: vec![UNNAMED.into()],
                anchor: String::new(),
                heading_path: vec![],
            },
        ],
        degraded_providers: vec![],
        reranked: true,
        tag_rows: vec![
            tag(OPS, "ops", TagStatus::Canonical, ""),
            tag(OPS_ALIAS, "operations", TagStatus::Alias, OPS),
        ],
        warnings: vec![],
    }
}

fn scope_of(user: &str) -> Scope {
    Scope {
        user_id: user.into(),
        project_id: PROJECT.into(),
        request_id: "req-r5".into(),
        team_ids: vec!["yadgar:team:sentinel".into()],
        project_class: crate::pb::yadgar::common::v1::ScopeProjectClass::Org as i32,
        ..Scope::default()
    }
}

fn closed_task() -> TaskUpstream {
    TaskUpstream::new(
        tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(16),
    )
}

/// [`call`] on a deployment with a recall, as `user`.
async fn run_as(hop: &Recall, user: &str, args: Value) -> Result<Output, ToolError> {
    let memory = closed_memory();
    call(
        Hops {
            task: &closed_task(),
            memory: sync(&memory),
            wiki: None,
            block: &closed_block(),
            agent_prompt: &closed_agent_prompt(),
            adr: None,
            recall: Some(hop),
        },
        scope_of(user),
        RECALL_TOOL,
        &args,
        &[],
    )
    .await
}

async fn run(hop: &Recall, args: Value) -> Result<Output, ToolError> {
    run_as(hop, "user-sentinel", args).await
}

const RECALL_TOOL: &str = "recall";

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

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().expect("an object").keys().cloned().collect();
    k.sort_unstable();
    k
}

// ── membership, module, kind, offer ─────────────────────────────────────────

#[test]
fn served_ends_with_recall_once() {
    assert_eq!(SERVED.last(), Some(&RECALL_TOOL));
    assert_eq!(SERVED.iter().filter(|&&n| n == RECALL_TOOL).count(), 1);
}

#[test]
fn recall_belongs_to_recall_and_reads() {
    assert_eq!(module_for(RECALL_TOOL), Some("recall"));
    assert!(!is_write(RECALL_TOOL), "recall spends recall.read");
}

#[test]
fn recall_is_offered_only_where_a_recall_is_configured() {
    assert!(!offered(RECALL_TOOL, Optional::default()));
    let with = Optional {
        recall: true,
        ..Optional::default()
    };
    assert!(offered(RECALL_TOOL, with));
    // Every other tool is unaffected by the flag.
    for name in SERVED.iter().filter(|&&n| n != RECALL_TOOL) {
        assert_eq!(
            offered(name, with),
            offered(name, Optional::default()),
            "{name}"
        );
    }
}

#[tokio::test]
async fn with_no_recall_hop_a_call_is_the_unknown_tool_error() {
    let memory = closed_memory();
    let outcome = call(
        Hops {
            task: &closed_task(),
            memory: sync(&memory),
            wiki: None,
            block: &closed_block(),
            agent_prompt: &closed_agent_prompt(),
            adr: None,
            recall: None,
        },
        scope_of("u"),
        RECALL_TOOL,
        &json!({ "query": "borrow" }),
        &[],
    )
    .await;
    assert!(matches!(refused(outcome), ToolError::Unknown(n) if n == RECALL_TOOL));
}

// ── schema and arguments ────────────────────────────────────────────────────

fn entry() -> Value {
    definitions()
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == RECALL_TOOL)
        .cloned()
        .expect("recall is in the catalogue")
}

#[test]
fn the_schema_offers_query_limit_tags_and_handle_and_nothing_else() {
    let schema = &entry()["inputSchema"];
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    let p = &schema["properties"];
    assert_eq!(keys(p), ["handle", "limit", "query", "tags"]);
    assert_eq!(p["query"]["type"], "string");
    assert_eq!(p["query"]["maxLength"], 4096);
    assert_eq!(p["limit"]["type"], "integer");
    assert_eq!(p["limit"]["minimum"], 1);
    assert_eq!(p["limit"]["maximum"], 50);
    assert_eq!(p["tags"]["type"], "array");
    assert_eq!(p["tags"]["items"]["type"], "string");
    assert_eq!(p["handle"]["type"], "string");
}

#[test]
fn the_description_says_exactly_one_of_query_and_handle() {
    let text = entry()["description"].as_str().unwrap().to_string();
    assert!(text.contains("exactly one of query and handle"), "{text}");
}

#[tokio::test]
async fn exactly_one_of_query_and_handle_is_required() {
    let r = rig(answer()).await;
    for args in [
        json!({}),
        json!({ "query": "borrow", "handle": "0123456789abc" }),
        json!({ "handle": "0123456789abc", "limit": 3 }),
        json!({ "handle": "0123456789abc", "tags": ["ops"] }),
    ] {
        let err = refused(run(&r.hop, args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    assert!(r.seen.lock().unwrap().is_empty(), "no Recall call");
    assert_eq!(*r.data.gets.lock().unwrap(), 0, "no cache read");
}

#[tokio::test]
async fn profile_and_mode_are_unknown_properties_and_reach_no_recall() {
    let r = rig(answer()).await;
    for args in [
        json!({ "query": "borrow", "profile": "fast" }),
        json!({ "query": "borrow", "mode": "landscape" }),
    ] {
        let text = refused(run(&r.hop, args.clone()).await).to_string();
        assert!(
            text.contains("is not an argument of this tool"),
            "{args}: {text}"
        );
    }
    assert!(
        r.seen.lock().unwrap().is_empty(),
        "RecallService receives no call"
    );
}

#[tokio::test]
async fn a_bad_query_limit_or_tags_is_refused_before_any_call() {
    let r = rig(answer()).await;
    for args in [
        json!({ "query": 7 }),
        json!({ "query": "a".repeat(4097) }),
        json!({ "query": "borrow", "limit": 0 }),
        json!({ "query": "borrow", "limit": 51 }),
        json!({ "query": "borrow", "limit": "3" }),
        json!({ "query": "borrow", "tags": "ops" }),
        json!({ "query": "borrow", "tags": [1] }),
        json!({ "handle": 7 }),
    ] {
        let err = refused(run(&r.hop, args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    // 4,096 code points of a two-byte letter is inside the schema's bound.
    ok(run(&r.hop, json!({ "query": "é".repeat(4096) })).await);
    assert_eq!(
        r.seen.lock().unwrap().len(),
        1,
        "only the good query reached recall"
    );
}

#[test]
fn the_description_states_the_thin_full_form() {
    let text = entry()["description"].as_str().unwrap().to_string();
    for needle in [
        "content, tags, scores and URNs",
        "no other record field",
        "read by its URN",
    ] {
        assert!(text.contains(needle), "{needle:?} missing from: {text}");
    }
}

// ── the query and the compact form ──────────────────────────────────────────

#[tokio::test]
async fn a_query_reaches_recall_with_the_attested_scope_and_answers_the_compact_form() {
    let r = rig(answer()).await;
    let out = ok(run(
        &r.hop,
        json!({ "query": "borrow", "limit": 7, "tags": ["ops", "rust"] }),
    )
    .await);

    let seen = r.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0],
        RecallRequest {
            scope: Some(scope_of("user-sentinel")),
            query: "borrow".into(),
            limit: 7,
            providers: vec![],
            require_tags: vec!["ops".into(), "rust".into()],
            exclude_urns: vec![],
        }
    );

    let body = out.content;
    assert_eq!(keys(&body), ["handle", "results"], "{body}");
    let h = body["handle"].as_str().unwrap();
    assert!(handle::well_formed(h), "{h}");
    assert_eq!(
        body["results"],
        json!([
            { "n": 1, "content": "the borrow checker", "tags": ["ops", "ops"] },
            { "n": 2, "content": "lifetimes", "tags": [UNNAMED] },
        ])
    );
    assert_eq!(out.rows, 2);
}

#[tokio::test]
async fn an_absent_limit_is_sent_as_zero() {
    let r = rig(answer()).await;
    ok(run(&r.hop, json!({ "query": "borrow" })).await);
    assert_eq!(
        r.seen.lock().unwrap()[0].limit,
        0,
        "recall reads 0 as its default"
    );
}

#[tokio::test]
async fn the_full_response_is_cached_under_the_user_and_handle_for_the_ttl() {
    let r = rig(answer()).await;
    let out = ok(run(&r.hop, json!({ "query": "borrow" })).await);
    let h = out.content["handle"].as_str().unwrap().to_string();
    let entries = r.data.entries.lock().unwrap();
    let (bytes, ttl) = entries
        .get(&handle::key("user-sentinel", &h))
        .expect("the entry is under (user_id, handle)");
    assert_eq!(*ttl, TTL);
    assert_eq!(
        RecallResponse::decode(bytes.as_slice()).expect("a RecallResponse"),
        answer(),
        "every hit's urn, score and provider, degraded_providers and reranked"
    );
}

#[test]
fn the_key_holds_neither_the_user_id_nor_another_users_handle() {
    let a = handle::key("alice", "0123456789abc");
    assert!(!a.contains("alice"), "{a}");
    assert_ne!(a, handle::key("bob", "0123456789abc"));
    assert!(a.starts_with("gw:exp:"), "{a}");
}

// ── expansion ───────────────────────────────────────────────────────────────

fn full() -> Value {
    json!({
        "results": [
            {
                "n": 1,
                "urn": "yadgar:memory:one",
                "content": "the borrow checker",
                "tags": ["ops", "ops"],
                "score": 0.75,
                "provider": "memory",
            },
            {
                "n": 2,
                "urn": "yadgar:wiki:two",
                "content": "lifetimes",
                "tags": [UNNAMED],
                "score": 0.5,
                "provider": "wiki",
            },
        ],
    })
}

#[tokio::test]
async fn an_expansion_by_the_same_user_answers_the_full_payload_without_a_recall_call() {
    let r = rig(answer()).await;
    let h = ok(run(&r.hop, json!({ "query": "borrow" })).await).content["handle"]
        .as_str()
        .unwrap()
        .to_string();
    let out = ok(run(&r.hop, json!({ "handle": h })).await);
    assert_eq!(out.content, full());
    assert_eq!(out.rows, 2);
    assert_eq!(
        r.seen.lock().unwrap().len(),
        1,
        "RecallService receives no call"
    );
}

#[tokio::test]
async fn another_user_an_unknown_and_an_expired_handle_get_one_error() {
    let r = rig(answer()).await;
    let h = ok(run(&r.hop, json!({ "query": "borrow" })).await).content["handle"]
        .as_str()
        .unwrap()
        .to_string();
    let other_user = refused(run_as(&r.hop, "someone-else", json!({ "handle": h.clone() })).await);
    let unknown = refused(run(&r.hop, json!({ "handle": "zzzzzzzzzzzzz" })).await);
    let malformed = refused(run(&r.hop, json!({ "handle": "not a handle" })).await);
    // Expired or evicted: the entry is gone from the store.
    r.data.entries.lock().unwrap().clear();
    let expired = refused(run(&r.hop, json!({ "handle": h.clone() })).await);

    let texts: Vec<String> = [other_user, unknown, malformed, expired]
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(texts[0].contains(GONE), "{}", texts[0]);
    assert!(texts.iter().all(|t| t == &texts[0]), "{texts:?}");
    assert!(!texts[0].contains(&h), "the error never carries the handle");
    assert_eq!(r.seen.lock().unwrap().len(), 1, "no expansion calls recall");
}

#[tokio::test]
async fn an_unreachable_cache_on_expansion_is_a_tool_error_naming_the_cache() {
    let r = rig_with(Ok(answer()), Mode::Fails, CAP, Duration::from_secs(16)).await;
    let text = refused(run(&r.hop, json!({ "handle": "0123456789abc" })).await).to_string();
    assert!(text.contains("handle cache"), "{text}");
    assert!(
        !text.contains(GONE),
        "not the unknown-handle sentence: {text}"
    );
    assert!(r.seen.lock().unwrap().is_empty());
}

// ── handles ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_thousand_handles_for_one_query_are_crockford_base32_and_distinct() {
    let r = rig(answer()).await;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let out = ok(run(&r.hop, json!({ "query": "borrow" })).await);
        let h = out.content["handle"].as_str().unwrap().to_string();
        assert_eq!(h.len(), 13, "{h}");
        assert!(
            h.bytes()
                .all(|b| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&b)),
            "{h}"
        );
        assert!(seen.insert(h.clone()), "{h} was issued twice");
    }
}

// ── the cap and the cache outage ────────────────────────────────────────────

#[tokio::test]
async fn an_answer_over_the_cap_issues_no_handle_and_says_too_large() {
    let cap = answer().encode_to_vec().len() - 1;
    let r = rig_with(Ok(answer()), Mode::Works, cap, Duration::from_secs(16)).await;
    let out = ok(run(&r.hop, json!({ "query": "borrow" })).await);
    assert_eq!(
        out.content,
        json!({
            "results": [
                { "n": 1, "content": "the borrow checker", "tags": ["ops", "ops"] },
                { "n": 2, "content": "lifetimes", "tags": [UNNAMED] },
            ],
            "no_handle": "too_large",
        })
    );
    assert_eq!(*r.data.puts.lock().unwrap(), 0, "nothing is written");

    // AT the cap a handle is issued: the bound is "exceeds".
    let at = rig_with(Ok(answer()), Mode::Works, cap + 1, Duration::from_secs(16)).await;
    let out = ok(run(&at.hop, json!({ "query": "borrow" })).await);
    assert!(out.content.get("handle").is_some(), "{}", out.content);
}

fn inline() -> Value {
    let mut v = full();
    v["no_handle"] = json!("cache_unavailable");
    v
}

#[tokio::test]
async fn an_unreachable_cache_answers_the_full_payload_inline() {
    let r = rig_with(Ok(answer()), Mode::Fails, CAP, Duration::from_secs(16)).await;
    let out = ok(run(&r.hop, json!({ "query": "borrow" })).await);
    assert_eq!(out.content, inline());
}

/// ADR-1667: the write shares the Recall call's deadline, and a write still
/// running when it passes sets `no_handle`; the call does not fail.
#[tokio::test]
async fn a_write_late_past_the_shared_deadline_answers_inline_within_it() {
    const BOUND: Duration = Duration::from_secs(1);
    let r = rig_with(Ok(answer()), Mode::Stalls, CAP, BOUND).await;
    let started = std::time::Instant::now();
    let out = tokio::time::timeout(
        BOUND + Duration::from_secs(2),
        run(&r.hop, json!({ "query": "borrow" })),
    )
    .await
    .expect("the stalled write is cut at the shared deadline");
    let took = started.elapsed();
    assert!(took < BOUND + Duration::from_millis(500), "{took:?}");
    assert_eq!(ok(out).content, inline());
    assert_eq!(*r.data.puts.lock().unwrap(), 1, "the write was attempted");
}

// ── degraded and reranked ───────────────────────────────────────────────────

#[tokio::test]
async fn degraded_and_reranked_show_only_when_something_degraded() {
    let mut partial = answer();
    partial.degraded_providers = vec!["wiki".into()];
    let r = rig(partial).await;
    let body = ok(run(&r.hop, json!({ "query": "borrow" })).await).content;
    assert_eq!(body["degraded"], json!(["wiki"]));
    assert!(body.get("reranked").is_none(), "{body}");

    let mut unranked = answer();
    unranked.reranked = false;
    let r = rig(unranked).await;
    let body = ok(run(&r.hop, json!({ "query": "borrow" })).await).content;
    assert_eq!(body["reranked"], json!(false));
    assert!(body.get("degraded").is_none(), "{body}");

    let r = rig(answer()).await;
    let body = ok(run(&r.hop, json!({ "query": "borrow" })).await).content;
    assert!(body.get("degraded").is_none() && body.get("reranked").is_none());
}

#[tokio::test]
async fn the_expansion_carries_the_flags_too() {
    let mut partial = answer();
    partial.degraded_providers = vec!["wiki".into()];
    partial.reranked = false;
    let r = rig(partial).await;
    let h = ok(run(&r.hop, json!({ "query": "borrow" })).await).content["handle"]
        .as_str()
        .unwrap()
        .to_string();
    let body = ok(run(&r.hop, json!({ "handle": h })).await).content;
    assert_eq!(body["degraded"], json!(["wiki"]));
    assert_eq!(body["reranked"], json!(false));
}

#[tokio::test]
async fn a_tag_names_warning_is_passed_on() {
    let mut warned = answer();
    warned.tag_rows.clear();
    warned.warnings = vec!["TAG_NAMES_UNAVAILABLE: UNAVAILABLE".into()];
    let r = rig(warned).await;
    let body = ok(run(&r.hop, json!({ "query": "borrow" })).await).content;
    assert_eq!(
        body["results"][0]["tags"],
        json!([OPS, OPS_ALIAS]),
        "ids fail open"
    );
    assert_eq!(
        body["warnings"],
        json!(["TAG_NAMES_UNAVAILABLE: UNAVAILABLE"])
    );
}

// ── upstream failures ───────────────────────────────────────────────────────

#[tokio::test]
async fn an_unavailable_recall_passes_its_message_through_in_tonics_words() {
    let m = "every selected provider degraded: memory, wiki";
    let r = rig_with(
        Err(tonic::Status::unavailable(m)),
        Mode::NeverRead,
        CAP,
        Duration::from_secs(16),
    )
    .await;
    let text = refused(run(&r.hop, json!({ "query": "borrow" })).await).to_string();
    assert_eq!(text, tonic::Status::unavailable(m).to_string());
    assert!(text.contains(m), "{text}");
    assert_eq!(
        *r.data.puts.lock().unwrap(),
        0,
        "a refusal writes no handle"
    );
}

#[tokio::test]
async fn an_unreachable_recall_is_transport_failed_without_its_address() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        l.local_addr().expect("its address").port()
    };
    let channel = crate::upstream::connect_recall("127.0.0.1", port, None, Duration::from_secs(2))
        .await
        .expect("a lazy channel");
    let data = Arc::new(Memory::default());
    let hop = Recall {
        upstream: RecallUpstream::new(channel, Duration::from_secs(2)),
        handles: Handles::new(
            Arc::new(Mem {
                data,
                mode: Mode::NeverRead,
            }),
            TTL,
            CAP,
        ),
    };
    let text = refused(run(&hop, json!({ "query": "borrow" })).await).to_string();
    assert_eq!(
        text,
        tonic::Status::unavailable(reason::TRANSPORT_FAILED).to_string()
    );
    assert!(!text.contains(&port.to_string()), "{text}");
}

/// ADR-1019 on the `recall` path: `Recall` is sent the deadline of the chart's
/// `recall.requestTimeoutSeconds` as `grpc-timeout`, and a `recall` that never
/// answers is cut at that bound, in the gateway's own words.
#[tokio::test]
async fn the_recall_rpc_states_its_deadline_and_answers_its_timeout() {
    use crate::upstream::hang;

    const BOUND: Duration = Duration::from_secs(1);
    let seen = Arc::new(hang::Seen::default());
    let data = Arc::new(Memory::default());
    let hop = Recall {
        upstream: RecallUpstream::new(hang::serve(hang::Recall(Arc::clone(&seen))).await, BOUND),
        handles: Handles::new(
            Arc::new(Mem {
                data: Arc::clone(&data),
                mode: Mode::NeverRead,
            }),
            TTL,
            CAP,
        ),
    };
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(
        BOUND + Duration::from_secs(2),
        run(&hop, json!({ "query": "borrow" })),
    )
    .await
    .expect("recall hung past its deadline");
    assert!(started.elapsed() < BOUND + Duration::from_millis(500));
    match outcome {
        Err(ToolError::Upstream(s)) => {
            assert_eq!(s.code(), tonic::Code::DeadlineExceeded, "{s}");
            assert_eq!(s.message(), "recall did not answer within 1s");
        }
        Err(e) => panic!("expected an upstream deadline, got {e:?}"),
        Ok(out) => panic!(
            "a recall that never answers cannot succeed: {}",
            out.content
        ),
    }
    let arrivals = seen.arrivals();
    assert_eq!(
        arrivals.iter().map(|a| a.path.as_str()).collect::<Vec<_>>(),
        ["/yadgar.recall.v1.RecallService/Recall"]
    );
    let sent = arrivals[0].timeout.expect("grpc-timeout is sent");
    assert!(sent <= BOUND, "{sent:?}");
    assert_eq!(*data.puts.lock().unwrap(), 0);
}

/// The expansion read shares the tool's deadline too: a cache that never
/// answers is cut at the bound, and the caller is told the cache cannot be
/// read, not that the handle is gone.
#[tokio::test]
async fn a_stalled_cache_read_is_cut_at_the_deadline() {
    const BOUND: Duration = Duration::from_secs(1);
    let r = rig_with(Ok(answer()), Mode::Stalls, CAP, BOUND).await;
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(
        BOUND + Duration::from_secs(2),
        run(&r.hop, json!({ "handle": "0123456789abc" })),
    )
    .await
    .expect("the stalled read is cut at the deadline");
    assert!(started.elapsed() < BOUND + Duration::from_millis(500));
    let text = refused(outcome).to_string();
    assert!(text.contains("handle cache"), "{text}");
}

/// A `recall` that answers after most of the bound, in front of a cache that
/// never answers. The write gets only what the RPC left (ADR-1667: "the
/// handle write shares the Recall call's Deadline"), so the whole call ends
/// at the one bound; a write given a fresh bound of its own would end near
/// twice that.
#[tokio::test]
async fn the_write_gets_only_what_the_rpc_left_of_the_deadline() {
    struct Slow;
    #[tonic::async_trait]
    impl RecallService for Slow {
        async fn recall(
            &self,
            _request: tonic::Request<RecallRequest>,
        ) -> Result<tonic::Response<RecallResponse>, tonic::Status> {
            tokio::time::sleep(Duration::from_millis(700)).await;
            Ok(tonic::Response::new(answer()))
        }
    }
    const BOUND: Duration = Duration::from_secs(1);
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(RecallServiceServer::new(Slow))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    let hop = Recall {
        upstream: RecallUpstream::new(channel, BOUND),
        handles: Handles::new(
            Arc::new(Mem {
                data: Arc::new(Memory::default()),
                mode: Mode::Stalls,
            }),
            TTL,
            CAP,
        ),
    };
    let started = std::time::Instant::now();
    let out = ok(run(&hop, json!({ "query": "borrow" })).await);
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(700), "{took:?}");
    assert!(took < BOUND + Duration::from_millis(250), "{took:?}");
    assert_eq!(out.content["no_handle"], "cache_unavailable");
}
