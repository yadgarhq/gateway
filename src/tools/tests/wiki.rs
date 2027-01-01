//! Wiki W6: the six wiki tools (ADR-1671), against a `wiki` stub that records
//! what reached it.
//!
//! Every name, field and sentence asserted here is WRITTEN OUT, never read from
//! the code under test, for the reason `EXPECTED` gives.

use std::sync::{Arc, Mutex};

use sha2::Digest as _;

use crate::pb::yadgar::common::v1::{Meta, Visibility};
use crate::pb::yadgar::tag::v1::{ResolvedTag, Tag, TagStatus};
use crate::pb::yadgar::wiki::v1::{
    GetWikiPageSectionResponse, WikiPage, WikiPageSummary, WikiPageVersionSummary,
};
use crate::pb::yadgar::wikiapi::v1::wiki_service_server::{WikiService, WikiServiceServer};
use crate::pb::yadgar::wikiapi::v1::*;
use crate::upstream::WikiUpstream;

use super::*;

const WIKI_TOOLS: [&str; 6] = [
    "create_wiki_page",
    "read_wiki_page",
    "find_wiki_pages",
    "find_wiki_page_versions",
    "edit_wiki_page",
    "remove_wiki_page",
];
const PROJECT: &str = "yadgar:project:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
/// The caller's name for [`PROJECT`] (ADR-1781): what every answer must carry.
const NAME: &str = "acme/web";

/// The read set the gateway hands `tools::call`: the resolved project first.
fn reach() -> Vec<(String, String)> {
    vec![(PROJECT.to_string(), NAME.to_string())]
}
const PAGE_ID: &str = "yadgar:wiki:0192f3c1-8a4e-7c2d-9b11-000000000001";
const OTHER_ID: &str = "yadgar:wiki:0192f3c1-8a4e-7c2d-9b11-000000000002";
const OPS_ID: &str = "yadgar:tag:0192f3c1-8a4e-7c2d-9b11-00000000000d";
/// The body of the section a section read answers (wiki W13).
const SECTION: &str = "## Borrow\n\nOne owner at a time.";
const LARGE: &str = "LARGE_PAGE: content is 70000 bytes; split the page";

/// Every request that reached the stub, by RPC, in order.
#[derive(Default)]
struct Seen {
    rpcs: Mutex<Vec<&'static str>>,
    creates: Mutex<Vec<CreateWikiPageRequest>>,
    submits: Mutex<Vec<SubmitWikiPageRequest>>,
    reads: Mutex<Vec<ReadWikiPageRequest>>,
    batches: Mutex<Vec<BatchReadWikiPagesRequest>>,
    finds: Mutex<Vec<FindWikiPagesRequest>>,
    versions: Mutex<Vec<ListWikiPageVersionsRequest>>,
    edits: Mutex<Vec<EditWikiPageRequest>>,
    removes: Mutex<Vec<RemoveWikiPageRequest>>,
}

/// `wiki`, answering every RPC with `refusal` when one is set, and the write
/// RPCs with `warnings`.
struct Stub {
    seen: Arc<Seen>,
    refusal: Option<tonic::Status>,
    warnings: Vec<String>,
    body: String,
}

fn meta(id: &str) -> Meta {
    Meta {
        id: id.into(),
        version: 3,
        project_id: PROJECT.into(),
        visibility: Visibility::Project as i32,
        updated_at: Some(prost_types::Timestamp {
            seconds: 1_798_675_200,
            nanos: 0,
        }),
        ..Meta::default()
    }
}

fn tag_rows() -> Vec<Tag> {
    vec![Tag {
        meta: Some(Meta {
            id: OPS_ID.into(),
            ..Meta::default()
        }),
        name: "ops".into(),
        status: TagStatus::Canonical as i32,
        ..Tag::default()
    }]
}

fn a_page(id: &str, body: &str) -> WikiPage {
    WikiPage {
        meta: Some(meta(id)),
        name: "runbook".into(),
        title: "T".into(),
        content: body.into(),
        category: "ops".into(),
        tags: vec![OPS_ID.into()],
        links: vec!["yadgar:task:x".into()],
    }
}

fn resolved(tags: &[String]) -> Vec<ResolvedTag> {
    tags.iter()
        .map(|t| ResolvedTag {
            submitted: t.clone(),
            canonical: t.clone(),
            status: TagStatus::Proposed as i32,
            substituted: false,
            id: OPS_ID.into(),
        })
        .collect()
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
impl WikiService for Stub {
    async fn create_wiki_page(
        &self,
        request: tonic::Request<CreateWikiPageRequest>,
    ) -> Result<tonic::Response<CreateWikiPageResponse>, tonic::Status> {
        let request = request.into_inner();
        let tags = resolved(&request.tags);
        self.seen.creates.lock().unwrap().push(request);
        self.answer(
            "CreateWikiPage",
            CreateWikiPageResponse {
                meta: Some(meta(PAGE_ID)),
                tags,
                warnings: self.warnings.clone(),
            },
        )
    }
    // Queue QU12: `create_wiki_page`. Answers a key that differs from the key
    // sent (`resp-<key>`), job `J` and the stub's `warnings`, so a tool that
    // reads the answer's key instead of the sent key fails its test.
    async fn submit_wiki_page(
        &self,
        request: tonic::Request<SubmitWikiPageRequest>,
    ) -> Result<tonic::Response<SubmitWikiPageResponse>, tonic::Status> {
        let request = request.into_inner();
        let key = request.idempotency.clone().unwrap_or_default().key;
        self.seen.submits.lock().unwrap().push(request);
        self.answer(
            "SubmitWikiPage",
            SubmitWikiPageResponse {
                idempotency_key: format!("resp-{key}"),
                job_id: "J".into(),
                warnings: self.warnings.clone(),
            },
        )
    }
    async fn read_wiki_page(
        &self,
        request: tonic::Request<ReadWikiPageRequest>,
    ) -> Result<tonic::Response<ReadWikiPageResponse>, tonic::Status> {
        let request = request.into_inner();
        // As wiki W10 answers: an anchor gets `section` alone, with no page, no
        // tag rows and no warnings (wiki#40), so a view that reads `page` for a
        // section read answers nothing.
        let answer = if request.anchor.is_empty() {
            ReadWikiPageResponse {
                page: Some(a_page(PAGE_ID, &self.body)),
                tag_rows: tag_rows(),
                warnings: vec![],
                section: None,
            }
        } else {
            ReadWikiPageResponse {
                section: Some(GetWikiPageSectionResponse {
                    id: request.id.clone(),
                    version: 3,
                    anchor: request.anchor.clone(),
                    heading_path: vec!["Runbook".into(), "Borrow".into()],
                    content: SECTION.into(),
                }),
                ..ReadWikiPageResponse::default()
            }
        };
        self.seen.reads.lock().unwrap().push(request);
        self.answer("ReadWikiPage", answer)
    }
    async fn batch_read_wiki_pages(
        &self,
        request: tonic::Request<BatchReadWikiPagesRequest>,
    ) -> Result<tonic::Response<BatchReadWikiPagesResponse>, tonic::Status> {
        self.seen.batches.lock().unwrap().push(request.into_inner());
        self.answer(
            "BatchReadWikiPages",
            BatchReadWikiPagesResponse {
                pages: vec![a_page(OTHER_ID, &self.body), a_page(PAGE_ID, &self.body)],
                tag_rows: vec![],
                warnings: vec!["TAG_NAMES_UNAVAILABLE: UNAVAILABLE".into()],
            },
        )
    }
    async fn find_wiki_pages(
        &self,
        request: tonic::Request<FindWikiPagesRequest>,
    ) -> Result<tonic::Response<FindWikiPagesResponse>, tonic::Status> {
        self.seen.finds.lock().unwrap().push(request.into_inner());
        self.answer(
            "FindWikiPages",
            FindWikiPagesResponse {
                pages: vec![WikiPageSummary {
                    id: PAGE_ID.into(),
                    version: 3,
                    name: "runbook".into(),
                    title: "T".into(),
                    category: "ops".into(),
                    tags: vec![OPS_ID.into()],
                    visibility: Visibility::Project as i32,
                    updated_at: Some(prost_types::Timestamp {
                        seconds: 1_798_675_200,
                        nanos: 0,
                    }),
                    content_bytes: 9,
                }],
                next_page_token: "n".into(),
                tag_rows: tag_rows(),
                warnings: vec![],
            },
        )
    }
    async fn list_wiki_page_versions(
        &self,
        request: tonic::Request<ListWikiPageVersionsRequest>,
    ) -> Result<tonic::Response<ListWikiPageVersionsResponse>, tonic::Status> {
        self.seen
            .versions
            .lock()
            .unwrap()
            .push(request.into_inner());
        self.answer(
            "ListWikiPageVersions",
            ListWikiPageVersionsResponse {
                versions: vec![WikiPageVersionSummary {
                    version: 2,
                    title: "T".into(),
                    updated_by: "user-sentinel".into(),
                    created_at: None,
                    content_bytes: 5,
                }],
                next_page_token: String::new(),
            },
        )
    }
    async fn edit_wiki_page(
        &self,
        request: tonic::Request<EditWikiPageRequest>,
    ) -> Result<tonic::Response<EditWikiPageResponse>, tonic::Status> {
        let request = request.into_inner();
        let tags = resolved(&request.tags);
        self.seen.edits.lock().unwrap().push(request);
        self.answer(
            "EditWikiPage",
            EditWikiPageResponse {
                meta: Some(meta(PAGE_ID)),
                tags,
                warnings: self.warnings.clone(),
            },
        )
    }
    async fn remove_wiki_page(
        &self,
        request: tonic::Request<RemoveWikiPageRequest>,
    ) -> Result<tonic::Response<RemoveWikiPageResponse>, tonic::Status> {
        self.seen.removes.lock().unwrap().push(request.into_inner());
        self.answer("RemoveWikiPage", RemoveWikiPageResponse {})
    }
}

/// Serve a stub on an ephemeral port, bound before it is served.
async fn serve(stub: Stub) -> WikiUpstream {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(WikiServiceServer::new(stub))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    WikiUpstream::new(channel, Duration::from_secs(16))
}

async fn stub_with(
    refusal: Option<tonic::Status>,
    warnings: Vec<String>,
    body: &str,
) -> (WikiUpstream, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let wiki = serve(Stub {
        seen: Arc::clone(&seen),
        refusal,
        warnings,
        body: body.into(),
    })
    .await;
    (wiki, seen)
}

async fn stub(refusal: Option<tonic::Status>) -> (WikiUpstream, Arc<Seen>) {
    stub_with(refusal, vec![], "the body").await
}

/// The attested scope, every field wiki decides on set to a non-default
/// value, as the memory tests' fixture does.
fn scope() -> Scope {
    Scope {
        user_id: "user-sentinel".into(),
        project_id: PROJECT.into(),
        request_id: "req-w6".into(),
        team_ids: vec!["yadgar:team:sentinel-a".into()],
        project_class: crate::pb::yadgar::common::v1::ScopeProjectClass::Org as i32,
        ..Scope::default()
    }
}

/// A `task` upstream that never dials: no wiki tool may reach it.
fn closed_task() -> TaskUpstream {
    TaskUpstream::new(
        tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(16),
    )
}

/// [`call`] on a deployment with a wiki and a queue: `create_wiki_page` needs
/// the queue for its notice (#1296), so every wiki tool is callable here.
async fn run(wiki: &WikiUpstream, name: &str, args: Value) -> Result<Output, ToolError> {
    let memory = closed_memory();
    call(
        Hops {
            task: &closed_task(),
            memory: MemoryHop {
                upstream: &memory,
                queued: true,
            },
            wiki: Some(wiki),
            block: &closed_block(),
            agent_prompt: &closed_agent_prompt(),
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ── membership, module, kind, offer ─────────────────────────────────────────

#[test]
fn served_ends_with_the_six_wiki_names_in_order() {
    // The five block names (block B6) follow them.
    assert_eq!(&SERVED[11..17], &WIKI_TOOLS);
}

#[test]
fn each_wiki_tool_belongs_to_wiki_and_reads_are_reads() {
    for name in WIKI_TOOLS {
        assert_eq!(module_for(name), Some("wiki"), "{name}");
        assert_eq!(label_for(name), Some(name), "{name}");
    }
    for name in [
        "read_wiki_page",
        "find_wiki_pages",
        "find_wiki_page_versions",
    ] {
        assert!(!is_write(name), "{name} only reads");
    }
    for name in ["create_wiki_page", "edit_wiki_page", "remove_wiki_page"] {
        assert!(is_write(name), "{name} writes");
    }
}

/// ADR-1851: with no `WIKI_HOST` the six are not offered; every other member
/// is, either way.
#[test]
fn the_wiki_tools_are_offered_only_where_a_wiki_is_configured() {
    // The other optional module configured, so only the wiki flag moves.
    let with = |wiki| Optional {
        wiki,
        queue: true,
        adr: true,
        recall: true,
    };
    let names = |wiki| -> Vec<String> {
        offered_definitions(with(wiki))
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        names(true),
        EXPECTED,
        "a configured wiki lists every member"
    );
    let without: Vec<&str> = EXPECTED
        .iter()
        .copied()
        .filter(|name| !WIKI_TOOLS.contains(name))
        .collect();
    assert_eq!(names(false), without, "no wiki lists none of the six");
    for name in WIKI_TOOLS {
        assert!(offered(name, with(true)), "{name}");
        assert!(!offered(name, with(false)), "{name}");
    }
    for name in &without {
        assert!(offered(name, with(false)), "{name}");
    }
    assert!(!offered("memorize", Optional::ALL));
}

/// A wiki tool called with no wiki configured is the unknown-tool error, and
/// reaches no upstream: the defence behind the router's refusal.
#[tokio::test]
async fn a_wiki_tool_with_no_wiki_is_unknown() {
    for name in WIKI_TOOLS {
        let err = refused(
            call(
                Hops {
                    task: &closed_task(),
                    memory: sync(&closed_memory()),
                    wiki: None,
                    block: &closed_block(),
                    agent_prompt: &closed_agent_prompt(),
                    adr: None,
                    recall: None,
                },
                scope(),
                name,
                &json!({ "id": PAGE_ID }),
                &reach(),
            )
            .await,
        );
        assert_eq!(err.to_string(), format!("unknown tool: {name}"));
    }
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

fn flat(name: &str) -> String {
    tool(name)["description"]
        .as_str()
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn create_wiki_page_points_to_capture_routing_and_states_the_default_reach() {
    let line = "Where a capture belongs: see the capture-routing block.";
    let text = tool("create_wiki_page")["description"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(text.lines().filter(|l| *l == line).count(), 1, "{text}");
    let create = flat("create_wiki_page");
    assert!(
        create.contains("the project's teams can read it unless you set visibility to private"),
        "{create}"
    );
    for token in ["\"queued\":true", "job_id", "idempotency_key", "notice"] {
        assert!(create.contains(token), "create lacks {token}: {create}");
    }
    for name in ["create_wiki_page", "edit_wiki_page"] {
        for token in ["SECRET_DETECTED:", "SECRET_SCAN_INCOMPLETE:", "LARGE_PAGE:"] {
            assert!(flat(name).contains(token), "{name} lacks {token}");
        }
    }
}

#[test]
fn only_create_takes_an_idempotency_key() {
    assert!(tool("create_wiki_page")["inputSchema"]["properties"]
        .get("idempotency_key")
        .is_some());
    for name in ["edit_wiki_page", "remove_wiki_page"] {
        assert!(
            tool(name)["inputSchema"]["properties"]
                .get("idempotency_key")
                .is_none(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn every_wiki_schema_and_call_refuses_an_unknown_property() {
    let (wiki, seen) = stub(None).await;
    for name in WIKI_TOOLS {
        let schema = &tool(name)["inputSchema"];
        assert_eq!(schema["type"], "object", "{name}");
        assert_eq!(schema["additionalProperties"], false, "{name}");
        let err = refused(run(&wiki, name, json!({ "id": PAGE_ID, "contents": "x" })).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m.contains("`contents`")),
            "{name}: {err:?}"
        );
    }
    for name in ["edit_wiki_page", "remove_wiki_page"] {
        let args =
            json!({ "id": PAGE_ID, "expect_version": 1, "title": "t", "idempotency_key": "k" });
        let err = refused(run(&wiki, name, args).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m.contains("`idempotency_key`")),
            "{name}: {err:?}"
        );
    }
    assert!(
        seen.rpcs.lock().unwrap().is_empty(),
        "no refused call reaches wiki"
    );
}

// ── create ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn create_wiki_page_calls_submit_with_the_attested_scope_and_answers_the_job() {
    let (wiki, seen) = stub(None).await;
    let out = ok(run(
        &wiki,
        "create_wiki_page",
        json!({ "title": "T", "content": "c", "tags": ["ops"], "idempotency_key": "k1" }),
    )
    .await);
    assert_eq!(
        *seen.rpcs.lock().unwrap(),
        ["SubmitWikiPage"],
        "never CreateWikiPage"
    );
    assert!(seen.creates.lock().unwrap().is_empty());
    let sent = seen.submits.lock().unwrap().remove(0);
    assert_eq!(sent.scope, Some(scope()));
    assert_eq!(sent.idempotency.map(|i| i.key).as_deref(), Some("k1"));
    assert_eq!((sent.title.as_str(), sent.content.as_str()), ("T", "c"));
    assert_eq!(sent.tags, ["ops"]);
    assert_eq!(
        out.content,
        json!({ "queued": true, "job_id": "J", "idempotency_key": "k1" })
    );
    assert_eq!(out.rows, 1);
}

/// Every field of `create_wiki_page`'s arguments reaches `SubmitWikiPage` at
/// its own field: a field dropped here is dropped from the stored page.
#[tokio::test]
async fn create_wiki_page_sends_every_field_to_submit() {
    let (wiki, seen) = stub(None).await;
    ok(run(
        &wiki,
        "create_wiki_page",
        json!({
            "name": "runbook", "title": "T", "content": "c", "category": "ops",
            "tags": ["ops"], "links": ["yadgar:wiki:x"], "visibility": "team",
            "team_id": "yadgar:team:t", "idempotency_key": "k1",
        }),
    )
    .await);
    let sent = seen.submits.lock().unwrap().remove(0);
    assert_eq!(
        (
            sent.name.as_str(),
            sent.category.as_str(),
            sent.team_id.as_str()
        ),
        ("runbook", "ops", "yadgar:team:t")
    );
    assert_eq!(sent.links, ["yadgar:wiki:x"]);
    assert_eq!(sent.visibility, Visibility::Team as i32);
}

#[tokio::test]
async fn create_wiki_page_carries_the_warnings_submit_answers() {
    let (wiki, _) = stub_with(None, vec![LARGE.into()], "").await;
    let out = ok(run(
        &wiki,
        "create_wiki_page",
        json!({ "title": "T", "content": "c", "idempotency_key": "k1" }),
    )
    .await);
    assert_eq!(
        out.content,
        json!({
            "queued": true,
            "job_id": "J",
            "idempotency_key": "k1",
            "warnings": [LARGE],
        })
    );
}

/// A refusal the queue hop makes at once reaches the caller with its token,
/// byte for byte, as `CreateWikiPage`'s did.
#[tokio::test]
async fn create_wiki_page_passes_a_tokened_refusal_through() {
    let status = tonic::Status::invalid_argument("SECRET_DETECTED: x");
    let (wiki, seen) = stub(Some(status.clone())).await;
    let err = refused(
        run(
            &wiki,
            "create_wiki_page",
            json!({ "title": "T", "content": "c", "idempotency_key": "k1" }),
        )
        .await,
    );
    assert_eq!(err.to_string(), status.message());
    assert_eq!(*seen.rpcs.lock().unwrap(), ["SubmitWikiPage"]);
}

#[tokio::test]
async fn create_wiki_page_sends_the_visibility_named_or_unspecified() {
    let (wiki, seen) = stub(None).await;
    for (args, expected) in [
        (
            json!({ "title": "T", "content": "c", "visibility": "project" }),
            Visibility::Project,
        ),
        (
            json!({ "title": "T", "content": "c" }),
            Visibility::Unspecified,
        ),
    ] {
        let out = ok(run(&wiki, "create_wiki_page", args).await);
        assert!(
            out.content.get("warnings").is_none(),
            "no warnings sent, none shown"
        );
        let sent = seen.submits.lock().unwrap().remove(0);
        assert_eq!(sent.visibility, expected as i32);
    }
}

#[tokio::test]
async fn create_wiki_page_without_a_key_sends_a_fresh_one() {
    let (wiki, seen) = stub(None).await;
    let mut answered = vec![];
    for _ in 0..2 {
        let out = ok(run(
            &wiki,
            "create_wiki_page",
            json!({ "title": "T", "content": "c" }),
        )
        .await);
        answered.push(out.content["idempotency_key"].as_str().unwrap().to_string());
    }
    let keys: Vec<String> = seen
        .submits
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.idempotency.clone().unwrap().key)
        .collect();
    assert!(keys.iter().all(|k| !k.is_empty()), "{keys:?}");
    assert_ne!(keys[0], keys[1], "a fresh key per call");
    assert_eq!(answered, keys, "the answer carries the key sent");
}

// ── read ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn read_wiki_page_calls_read_read_at_a_version_or_batch() {
    let (wiki, seen) = stub(None).await;
    ok(run(&wiki, "read_wiki_page", json!({ "id": PAGE_ID })).await);
    ok(run(
        &wiki,
        "read_wiki_page",
        json!({ "id": PAGE_ID, "version": 3 }),
    )
    .await);
    let out = ok(run(
        &wiki,
        "read_wiki_page",
        json!({ "ids": [PAGE_ID, OTHER_ID] }),
    )
    .await);
    assert_eq!(
        *seen.rpcs.lock().unwrap(),
        ["ReadWikiPage", "ReadWikiPage", "BatchReadWikiPages"]
    );
    let reads = seen.reads.lock().unwrap();
    assert_eq!((reads[0].id.as_str(), reads[0].version), (PAGE_ID, 0));
    assert_eq!((reads[1].id.as_str(), reads[1].version), (PAGE_ID, 3));
    assert_eq!(reads[0].scope, Some(scope()));
    assert_eq!(
        (reads[0].anchor.as_str(), reads[1].anchor.as_str()),
        ("", ""),
        "no anchor sent, the whole page"
    );
    let batch = seen.batches.lock().unwrap().remove(0);
    assert_eq!(batch.ids, [PAGE_ID, OTHER_ID]);
    assert_eq!(batch.scope, Some(scope()));
    assert_eq!(out.rows, 2);
    assert_eq!(
        out.content["warnings"],
        json!(["TAG_NAMES_UNAVAILABLE: UNAVAILABLE"])
    );
    assert_eq!(
        out.content["pages"][0]["tags"],
        json!([OPS_ID]),
        "fail open: ids"
    );
}

#[tokio::test]
async fn read_wiki_page_refuses_both_neither_version_with_ids_or_more_than_500() {
    let (wiki, seen) = stub(None).await;
    let many: Vec<String> = (0..501).map(|i| format!("yadgar:wiki:{i}")).collect();
    for args in [
        json!({ "id": PAGE_ID, "ids": [OTHER_ID] }),
        json!({}),
        json!({ "ids": [PAGE_ID], "version": 3 }),
        json!({ "ids": many }),
        json!({ "ids": [] }),
    ] {
        let err = refused(run(&wiki, "read_wiki_page", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

/// Wiki W13, criterion 1 (ADR-1679): `anchor` reaches `ReadWikiPage`, and the
/// answer is the section: its id, version, anchor, heading path and content,
/// with no page field the module did not send.
#[tokio::test]
async fn read_wiki_page_with_an_anchor_reads_that_section() {
    let (wiki, seen) = stub(None).await;
    let out = ok(run(
        &wiki,
        "read_wiki_page",
        json!({ "id": PAGE_ID, "anchor": "b" }),
    )
    .await);
    assert_eq!(*seen.rpcs.lock().unwrap(), ["ReadWikiPage"]);
    let sent = seen.reads.lock().unwrap().remove(0);
    assert_eq!(
        (sent.id.as_str(), sent.version, sent.anchor.as_str()),
        (PAGE_ID, 0, "b")
    );
    assert_eq!(sent.scope, Some(scope()));
    assert_eq!(
        out.content,
        json!({
            "id": PAGE_ID,
            "version": 3,
            "anchor": "b",
            "heading_path": ["Runbook", "Borrow"],
            "content": SECTION,
        })
    );
    assert_eq!(out.rows, 1);
}

/// Wiki W13, criterion 2: `anchor` with `version` (0 included: the argument is
/// present), with `ids`, or with `ids` and no `id`, is a tool error before any
/// upstream call. An empty or non-string `anchor` is refused too: the wire's
/// empty anchor means the whole page, not the section before the first heading.
#[tokio::test]
async fn read_wiki_page_refuses_an_anchor_with_a_version_or_ids() {
    let (wiki, seen) = stub(None).await;
    for args in [
        json!({ "id": PAGE_ID, "anchor": "b", "version": 3 }),
        json!({ "id": PAGE_ID, "anchor": "b", "version": 0 }),
        json!({ "ids": [PAGE_ID], "anchor": "b" }),
        json!({ "id": PAGE_ID, "ids": [OTHER_ID], "anchor": "b" }),
        json!({ "id": PAGE_ID, "anchor": "" }),
        json!({ "id": PAGE_ID, "anchor": 7 }),
    ] {
        let err = refused(run(&wiki, "read_wiki_page", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    let err = refused(
        run(
            &wiki,
            "read_wiki_page",
            json!({ "id": PAGE_ID, "anchor": "b", "version": 3 }),
        )
        .await,
    );
    assert!(
        matches!(&err, ToolError::Invalid(m)
            if m == "`anchor` reads a section of the current version; send it without `version`"),
        "{err:?}"
    );
    let err = refused(
        run(
            &wiki,
            "read_wiki_page",
            json!({ "ids": [PAGE_ID], "anchor": "b" }),
        )
        .await,
    );
    assert!(
        matches!(&err, ToolError::Invalid(m)
            if m == "`anchor` reads a section of one page; send it with `id`, not with `ids`"),
        "{err:?}"
    );
    let err = refused(
        run(
            &wiki,
            "read_wiki_page",
            json!({ "id": PAGE_ID, "anchor": "" }),
        )
        .await,
    );
    assert!(
        matches!(&err, ToolError::Invalid(m)
            if m == "`anchor` must not be empty; leave it out to read the whole page"),
        "{err:?}"
    );
    assert!(
        seen.rpcs.lock().unwrap().is_empty(),
        "no refused call reaches wiki"
    );
}

/// Wiki W13, criterion 3: `anchor` is an optional string property, and the
/// description says a search hit's `anchor` reads that section.
#[test]
fn read_wiki_page_schema_takes_an_optional_string_anchor() {
    let schema = &tool("read_wiki_page")["inputSchema"];
    assert_eq!(schema["properties"]["anchor"]["type"], "string", "{schema}");
    let required = schema["required"].as_array().cloned().unwrap_or_default();
    assert!(!required.contains(&json!("anchor")), "{schema}");
    assert!(
        flat("read_wiki_page").contains("a search hit's `anchor` reads that section"),
        "{}",
        flat("read_wiki_page")
    );
}

#[tokio::test]
async fn read_wiki_page_answers_the_whole_body_untruncated() {
    let body = "x".repeat(70_000);
    let (wiki, _) = stub_with(None, vec![], &body).await;
    let out = ok(run(&wiki, "read_wiki_page", json!({ "id": PAGE_ID })).await);
    assert_eq!(out.content["content"].as_str().map(str::len), Some(70_000));
    assert_eq!(
        out.content["tags"],
        json!(["ops"]),
        "tag ids shown as names"
    );
    assert_eq!(out.content["visibility"], "project");
    assert_eq!(out.content["links"], json!(["yadgar:task:x"]));
}

// ── find ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn find_wiki_pages_sends_the_name_and_rows_carry_no_content() {
    let (wiki, seen) = stub(None).await;
    let out = ok(run(&wiki, "find_wiki_pages", json!({ "name": "runbook" })).await);
    let sent = seen.finds.lock().unwrap().remove(0);
    assert_eq!(sent.name.as_deref(), Some("runbook"));
    assert_eq!(sent.scope, Some(scope()));
    let row = &out.content["pages"][0];
    for field in ["id", "version", "name", "title", "tags", "updated_at"] {
        assert!(row.get(field).is_some(), "the row lacks {field}: {row}");
    }
    assert!(row.get("content").is_none(), "{row}");
    assert_eq!(row["tags"], json!(["ops"]));
    assert_eq!(out.content["project_id"], NAME);
    assert_eq!(out.content["next_page_token"], "n");
}

#[tokio::test]
async fn find_wiki_pages_sends_tags_as_require_tags() {
    let (wiki, seen) = stub(None).await;
    ok(run(&wiki, "find_wiki_pages", json!({ "tags": ["ops"] })).await);
    let sent = seen.finds.lock().unwrap().remove(0);
    assert_eq!(sent.require_tags, ["ops"]);
    assert_eq!(sent.name, None);
}

#[tokio::test]
async fn find_wiki_page_versions_calls_list_wiki_page_versions() {
    let (wiki, seen) = stub(None).await;
    let out = ok(run(
        &wiki,
        "find_wiki_page_versions",
        json!({ "id": PAGE_ID, "page_size": 5, "page_token": "2" }),
    )
    .await);
    assert_eq!(*seen.rpcs.lock().unwrap(), ["ListWikiPageVersions"]);
    let sent = seen.versions.lock().unwrap().remove(0);
    assert_eq!(
        (sent.id.as_str(), sent.page_size, sent.page_token.as_str()),
        (PAGE_ID, 5, "2")
    );
    assert_eq!(sent.scope, Some(scope()));
    assert_eq!(out.content["versions"][0]["version"], 2);
    assert_eq!(out.content["versions"][0]["updated_by"], "user-sentinel");
}

// ── edit and remove ─────────────────────────────────────────────────────────

async fn edit(args: Value) -> Result<(Output, EditWikiPageRequest), ToolError> {
    let (wiki, seen) = stub(None).await;
    let out = run(&wiki, "edit_wiki_page", args).await?;
    let sent = seen.edits.lock().unwrap().remove(0);
    Ok((out, sent))
}

#[tokio::test]
async fn edit_wiki_page_sends_the_mask_of_the_fields_named() {
    let (_, sent) = edit(json!({ "id": PAGE_ID, "expect_version": 1, "title": "T2" }))
        .await
        .expect("an answer");
    assert_eq!(sent.update_mask.unwrap().paths, ["title"]);
    assert_eq!((sent.id.as_str(), sent.expect_version), (PAGE_ID, 1));
    assert_eq!(sent.title, "T2");
    assert_eq!(sent.scope, Some(scope()));
}

#[tokio::test]
async fn edit_wiki_page_sends_a_patch_with_its_digest_as_32_bytes() {
    let digest = sha2::Sha256::digest(b"y");
    let (_, sent) = edit(json!({
        "id": PAGE_ID,
        "expect_version": 1,
        "patch": { "old": "x", "new": "y", "expect_count": 1, "expect_new_sha256": hex(&digest) },
    }))
    .await
    .expect("an answer");
    assert_eq!(sent.update_mask.unwrap().paths, ["patch"]);
    let patch = sent.patch.expect("the patch");
    assert_eq!(
        (patch.old.as_str(), patch.new.as_str(), patch.expect_count),
        ("x", "y", 1)
    );
    assert_eq!(patch.expect_new_sha256, digest.as_slice());
}

#[tokio::test]
async fn edit_wiki_page_forwards_the_body_digest_as_32_bytes() {
    let stored = sha2::Sha256::digest(b"the stored body");
    let (_, sent) = edit(json!({
        "id": PAGE_ID,
        "expect_version": 1,
        "expect_body_sha256": hex(&stored),
        "patch": { "old": "x", "new": "y", "expect_count": 1 },
    }))
    .await
    .expect("an answer");
    assert_eq!(sent.expect_body_sha256, stored.as_slice());
    let content = sha2::Sha256::digest(b"c2");
    let (_, sent) = edit(json!({
        "id": PAGE_ID,
        "expect_version": 1,
        "content": "c2",
        "expect_body_sha256": hex(&content),
    }))
    .await
    .expect("an answer");
    assert_eq!(sent.expect_body_sha256, content.as_slice());
    assert_eq!(sent.update_mask.unwrap().paths, ["content"]);
}

#[tokio::test]
async fn a_short_digest_is_refused_before_wiki() {
    let (wiki, seen) = stub(None).await;
    let short = "a".repeat(63);
    for args in [
        json!({ "id": PAGE_ID, "expect_version": 1,
                "patch": { "old": "x", "new": "y", "expect_count": 1, "expect_new_sha256": short } }),
        json!({ "id": PAGE_ID, "expect_version": 1, "content": "c", "expect_body_sha256": short }),
        json!({ "id": PAGE_ID, "expect_version": 1, "content": "c",
                "expect_body_sha256": "A".repeat(64) }),
    ] {
        let err = refused(run(&wiki, "edit_wiki_page", args.clone()).await);
        assert!(
            matches!(&err, ToolError::Invalid(m) if m.contains("64 lowercase hex characters")),
            "{args}: {err:?}"
        );
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn edit_wiki_page_refuses_nothing_to_change_a_null_or_no_version_before_wiki() {
    let (wiki, seen) = stub(None).await;
    for args in [
        json!({ "id": PAGE_ID, "expect_version": 1 }),
        json!({ "id": PAGE_ID, "expect_version": 1, "title": null }),
        json!({ "id": PAGE_ID, "title": "t" }),
        json!({ "expect_version": 1, "title": "t" }),
    ] {
        let err = refused(run(&wiki, "edit_wiki_page", args.clone()).await);
        assert!(matches!(err, ToolError::Invalid(_)), "{args}: {err:?}");
    }
    assert!(seen.rpcs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn edit_and_remove_send_a_fresh_key_per_call() {
    let (wiki, seen) = stub(None).await;
    for _ in 0..2 {
        ok(run(
            &wiki,
            "edit_wiki_page",
            json!({ "id": PAGE_ID, "expect_version": 1, "title": "t" }),
        )
        .await);
        ok(run(
            &wiki,
            "remove_wiki_page",
            json!({ "id": PAGE_ID, "expect_version": 1 }),
        )
        .await);
    }
    let edits: Vec<String> = seen
        .edits
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.idempotency.clone().unwrap().key)
        .collect();
    let removes: Vec<String> = seen
        .removes
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.idempotency.clone().unwrap().key)
        .collect();
    for keys in [edits, removes] {
        assert!(keys.iter().all(|k| !k.is_empty()), "{keys:?}");
        assert_ne!(keys[0], keys[1], "a fresh key per call");
    }
}

#[tokio::test]
async fn edit_wiki_page_passes_the_large_page_warning_through() {
    let warning = "LARGE_PAGE: content is 70000 bytes; ...";
    let (wiki, _) = stub_with(None, vec![warning.into()], "").await;
    let out = ok(run(
        &wiki,
        "edit_wiki_page",
        json!({ "id": PAGE_ID, "expect_version": 1, "content": "c" }),
    )
    .await);
    assert_eq!(out.content["warnings"], json!([warning]));
}

#[tokio::test]
async fn remove_wiki_page_sends_the_id_and_version() {
    let (wiki, seen) = stub(None).await;
    let out = ok(run(
        &wiki,
        "remove_wiki_page",
        json!({ "id": PAGE_ID, "expect_version": 2 }),
    )
    .await);
    let sent = seen.removes.lock().unwrap().remove(0);
    assert_eq!((sent.id.as_str(), sent.expect_version), (PAGE_ID, 2));
    assert_eq!(sent.scope, Some(scope()));
    assert_eq!(out.content, json!({ "id": PAGE_ID, "removed": true }));
}

// ── refusals ────────────────────────────────────────────────────────────────

/// A tokened refusal is the tool error text, byte for byte (ADR-1625).
#[tokio::test]
async fn a_tokened_refusal_from_wiki_is_the_tool_error_text_byte_for_byte() {
    for status in [
        tonic::Status::failed_precondition("PATCH_COUNT_MISMATCH: x"),
        tonic::Status::invalid_argument("SECRET_DETECTED: x"),
        tonic::Status::resource_exhausted("SECRET_SCAN_INCOMPLETE: x"),
        tonic::Status::failed_precondition("SEEDED_READ_ONLY: x"),
        tonic::Status::failed_precondition("VERSION_MISMATCH: x"),
    ] {
        let (wiki, _) = stub(Some(status.clone())).await;
        let err = refused(
            run(
                &wiki,
                "edit_wiki_page",
                json!({ "id": PAGE_ID, "expect_version": 1, "content": "c" }),
            )
            .await,
        );
        assert_eq!(err.to_string(), status.message());
    }
}

/// UNAVAILABLE with no transport source keeps tonic's rendering, not
/// TRANSPORT_FAILED's: it is wiki's own answer off the wire.
#[tokio::test]
async fn an_unavailable_answer_keeps_tonics_rendering() {
    let status = tonic::Status::unavailable("m");
    let (wiki, _) = stub(Some(status.clone())).await;
    let err = refused(run(&wiki, "read_wiki_page", json!({ "id": PAGE_ID })).await);
    assert_eq!(err.to_string(), status.to_string());
    assert!(!err.to_string().contains(reason::TRANSPORT_FAILED));
}

/// ADR-1769: a caller-check PERMISSION_DENIED from wiki is a WIRING fault (the
/// gateway's leaf is not `gateway-caller`), never a membership refusal. It
/// keeps tonic's rendering, which names the code, and is never shown as
/// PROJECT_NOT_MEMBER, even when its words are token-shaped.
#[tokio::test]
async fn a_permission_denied_from_wiki_is_never_project_not_member() {
    for message in [
        "the caller is not gateway-caller",
        "PROJECT_NOT_MEMBER: forged",
    ] {
        let status = tonic::Status::permission_denied(message);
        let (wiki, _) = stub(Some(status.clone())).await;
        let err = refused(run(&wiki, "read_wiki_page", json!({ "id": PAGE_ID })).await);
        let text = err.to_string();
        assert_eq!(text, status.to_string());
        assert!(!text.starts_with("PROJECT_NOT_MEMBER"), "{text}");
    }
}

// ── transport and deadline ──────────────────────────────────────────────────

#[tokio::test]
async fn an_unreachable_wiki_is_transport_failed_without_its_address() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        l.local_addr().expect("its address").port()
    };
    let channel = crate::upstream::connect_wiki("127.0.0.1", port, None, Duration::from_secs(2))
        .await
        .expect("a lazy channel");
    let wiki = WikiUpstream::new(channel, Duration::from_secs(2));
    let text = refused(run(&wiki, "read_wiki_page", json!({ "id": PAGE_ID })).await).to_string();
    assert_eq!(
        text,
        tonic::Status::unavailable(reason::TRANSPORT_FAILED).to_string()
    );
    assert!(!text.contains(&port.to_string()), "{text}");
}

/// ADR-1019 on the `wiki` path: every wiki RPC is sent the deadline of the
/// chart's `wiki.requestTimeoutSeconds` as `grpc-timeout`, and a `wiki` that
/// never answers is cut at that bound, in the gateway's own words.
#[tokio::test]
async fn every_wiki_rpc_states_its_deadline_and_answers_its_timeout() {
    use std::time::Instant;

    use crate::upstream::hang;

    const BOUND: Duration = Duration::from_secs(1);
    for (name, rpc, args) in [
        (
            "create_wiki_page",
            "SubmitWikiPage",
            json!({ "title": "T", "content": "c" }),
        ),
        ("read_wiki_page", "ReadWikiPage", json!({ "id": PAGE_ID })),
        (
            "read_wiki_page",
            "BatchReadWikiPages",
            json!({ "ids": [PAGE_ID] }),
        ),
        ("find_wiki_pages", "FindWikiPages", json!({})),
        (
            "find_wiki_page_versions",
            "ListWikiPageVersions",
            json!({ "id": PAGE_ID }),
        ),
        (
            "edit_wiki_page",
            "EditWikiPage",
            json!({ "id": PAGE_ID, "expect_version": 1, "title": "t" }),
        ),
        (
            "remove_wiki_page",
            "RemoveWikiPage",
            json!({ "id": PAGE_ID, "expect_version": 1 }),
        ),
    ] {
        let seen = Arc::new(hang::Seen::default());
        let wiki = WikiUpstream::new(hang::serve(hang::Wiki(Arc::clone(&seen))).await, BOUND);
        let started = Instant::now();
        let outcome = tokio::time::timeout(BOUND + Duration::from_secs(2), run(&wiki, name, args))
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
                assert_eq!(s.message(), "wiki did not answer within 1s", "{rpc}");
            }
            Err(e) => panic!("{rpc}: expected an upstream deadline, got {e:?}"),
            Ok(_) => panic!("{rpc} cannot succeed against a wiki that never answers"),
        }
        let arrivals = seen.arrivals();
        assert_eq!(
            arrivals.iter().map(|a| a.path.as_str()).collect::<Vec<_>>(),
            [format!("/yadgar.wikiapi.v1.WikiService/{rpc}")],
            "{rpc}: exactly one RPC reaches wiki"
        );
        let stated = arrivals[0]
            .timeout
            .unwrap_or_else(|| panic!("{rpc} must carry grpc-timeout (ADR-1019)"));
        assert!(
            stated <= BOUND - yadgar_dial::DEADLINE_MARGIN,
            "{rpc} stated {stated:?}"
        );
    }
}

// ── #1296: create_wiki_page needs the queue ─────────────────────────────────

/// #1296: `create_wiki_page` queues, and a refusal reaches the caller only as
/// a notice, which needs `QUEUE_HOST`. With a wiki and no queue it is not
/// offered; the five other wiki tools are.
#[test]
fn create_wiki_page_is_offered_only_where_a_queue_is_configured() {
    let with = |queue| Optional {
        wiki: true,
        queue,
        adr: true,
        recall: true,
    };
    assert!(offered("create_wiki_page", with(true)));
    assert!(!offered("create_wiki_page", with(false)));
    for name in WIKI_TOOLS.iter().filter(|n| **n != "create_wiki_page") {
        assert!(offered(name, with(false)), "{name}");
    }
    let listed = |queue| -> Vec<String> {
        offered_definitions(with(queue))
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    let without = listed(false);
    assert!(
        !without.iter().any(|n| n == "create_wiki_page"),
        "{without:?}"
    );
    assert_eq!(listed(true).len(), without.len() + 1);
    let no_wiki = Optional {
        wiki: false,
        ..Optional::ALL
    };
    assert!(
        !offered("create_wiki_page", no_wiki),
        "a queue adds no wiki"
    );
}

/// The defence behind the router: with no queue, `create_wiki_page` is the
/// unknown-tool error and reaches no wiki; a read still does.
#[tokio::test]
async fn a_create_wiki_page_with_no_queue_is_unknown_and_reaches_no_wiki() {
    let (wiki, seen) = stub(None).await;
    let memory = closed_memory();
    let run_sync = |name: &'static str, args: Value| {
        let (wiki, memory) = (&wiki, &memory);
        async move {
            call(
                Hops {
                    task: &closed_task(),
                    memory: sync(memory),
                    wiki: Some(wiki),
                    block: &closed_block(),
                    agent_prompt: &closed_agent_prompt(),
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
    };
    let err = refused(run_sync("create_wiki_page", json!({ "title": "T", "content": "c" })).await);
    assert_eq!(err.to_string(), "unknown tool: create_wiki_page");
    assert!(seen.rpcs.lock().unwrap().is_empty(), "no wiki call");
    ok(run_sync("read_wiki_page", json!({ "id": PAGE_ID })).await);
    assert_eq!(*seen.rpcs.lock().unwrap(), ["ReadWikiPage"]);
}

/// ADR-1860: the same key only for a GAVE_UP notice or a lost answer; for any
/// other reason nothing was stored, so the page is fixed and re-created under
/// a new key.
#[test]
fn create_wiki_page_scopes_the_same_key_to_gave_up_and_a_lost_answer() {
    let create = flat("create_wiki_page");
    assert!(
        !create.contains("retry with the same key to repeat the same write"),
        "{create}"
    );
    for sentence in [
        "If the notice's reason is GAVE_UP, or the answer to this call was lost, send the \
         same arguments again under the same idempotency_key.",
        "For any other reason nothing was stored: fix the content and create the page \
         again under a new key.",
        "A DIFFERENT_REQUEST refusal means a different payload holds the key until its \
         claim expires, so use a new key for the new request.",
        "If the notice or answer names a target_urn, read the target by it.",
    ] {
        assert!(create.contains(sentence), "lacks {sentence:?}: {create}");
    }
}

/// On the queued path the key is held only while the job is pending.
#[test]
fn create_wiki_page_key_says_a_settled_job_takes_a_new_job_id() {
    let key = tool("create_wiki_page")["inputSchema"]["properties"]["idempotency_key"]
        ["description"]
        .as_str()
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(!key.contains("returns the first call's answer"), "{key}");
    for sentence in [
        "While the queued job is pending, the same key with the same arguments returns the \
         same job_id, and with different arguments it is refused.",
        "Once the job settles, a resend under the same key is a new job with a new job_id.",
    ] {
        assert!(key.contains(sentence), "lacks {sentence:?}: {key}");
    }
}
