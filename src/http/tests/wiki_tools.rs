//! Wiki W6, through the real router: whether the six wiki tools are offered,
//! and that no page text or tag text reaches a log line (#1247).
//!
//! **ADR-1851 STEP 1.** A deployment with no `WIKI_HOST` has `AppState.wiki`
//! `None`: `tools/list` names none of the six, and a call of one is the
//! unknown-tool protocol error, refused before attestation, the limiter or any
//! dial. With a wiki and a queue, all six are listed and reach it. With a wiki
//! and no queue, `create_wiki_page` is left out the same way (#1296).

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{json, Value};

use super::{a_live_credential, post, send, state_resolving_to};
use crate::http::{AppState, Knobs, Notices};
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};
use crate::pb::yadgar::common::v1::Meta;
use crate::pb::yadgar::wiki::v1::{GetWikiPageSectionResponse, WikiPage};
use crate::pb::yadgar::wikiapi::v1::wiki_service_server::{WikiService, WikiServiceServer};
use crate::pb::yadgar::wikiapi::v1::*;

const WIKI_TOOLS: [&str; 6] = [
    "create_wiki_page",
    "read_wiki_page",
    "find_wiki_pages",
    "find_wiki_page_versions",
    "edit_wiki_page",
    "remove_wiki_page",
];

/// Page text and a tag no log line may carry.
const CONTENT_SENTINEL: &str = "page-body-sentinel-5d1f-never-logged";
const TAG_SENTINEL: &str = "tag-text-sentinel-8a2c-never-logged";

/// A `wiki` that echoes the page text back on a read, and counts calls.
#[derive(Default)]
struct Echo {
    calls: Mutex<u32>,
    /// The `anchor` of every `ReadWikiPage` that reached it (wiki W13).
    anchors: Mutex<Vec<String>>,
}

fn written() -> Meta {
    Meta {
        id: "yadgar:wiki:echo".into(),
        version: 1,
        ..Meta::default()
    }
}

#[tonic::async_trait]
impl WikiService for Arc<Echo> {
    async fn create_wiki_page(
        &self,
        _: tonic::Request<CreateWikiPageRequest>,
    ) -> Result<tonic::Response<CreateWikiPageResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "create_wiki_page calls SubmitWikiPage (queue QU12)",
        ))
    }
    async fn submit_wiki_page(
        &self,
        _: tonic::Request<SubmitWikiPageRequest>,
    ) -> Result<tonic::Response<SubmitWikiPageResponse>, tonic::Status> {
        *self.calls.lock().unwrap() += 1;
        Ok(tonic::Response::new(SubmitWikiPageResponse {
            job_id: "J".into(),
            ..Default::default()
        }))
    }
    async fn read_wiki_page(
        &self,
        request: tonic::Request<ReadWikiPageRequest>,
    ) -> Result<tonic::Response<ReadWikiPageResponse>, tonic::Status> {
        *self.calls.lock().unwrap() += 1;
        let request = request.into_inner();
        self.anchors.lock().unwrap().push(request.anchor.clone());
        if !request.anchor.is_empty() {
            // As wiki W10 answers a section read: `section` alone (wiki#40).
            return Ok(tonic::Response::new(ReadWikiPageResponse {
                section: Some(GetWikiPageSectionResponse {
                    id: request.id,
                    version: 1,
                    anchor: request.anchor,
                    heading_path: vec!["Borrow".into()],
                    content: CONTENT_SENTINEL.into(),
                }),
                ..Default::default()
            }));
        }
        Ok(tonic::Response::new(ReadWikiPageResponse {
            page: Some(WikiPage {
                meta: Some(written()),
                content: CONTENT_SENTINEL.into(),
                tags: vec![TAG_SENTINEL.into()],
                ..Default::default()
            }),
            ..Default::default()
        }))
    }
    async fn batch_read_wiki_pages(
        &self,
        _: tonic::Request<BatchReadWikiPagesRequest>,
    ) -> Result<tonic::Response<BatchReadWikiPagesResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn find_wiki_pages(
        &self,
        _: tonic::Request<FindWikiPagesRequest>,
    ) -> Result<tonic::Response<FindWikiPagesResponse>, tonic::Status> {
        *self.calls.lock().unwrap() += 1;
        Ok(tonic::Response::new(FindWikiPagesResponse::default()))
    }
    async fn list_wiki_page_versions(
        &self,
        _: tonic::Request<ListWikiPageVersionsRequest>,
    ) -> Result<tonic::Response<ListWikiPageVersionsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn edit_wiki_page(
        &self,
        _: tonic::Request<EditWikiPageRequest>,
    ) -> Result<tonic::Response<EditWikiPageResponse>, tonic::Status> {
        *self.calls.lock().unwrap() += 1;
        // A refusal on the way back, so a failure path is in the log check too.
        Err(tonic::Status::invalid_argument(
            "SECRET_DETECTED: field content matches secret rule generic at bytes 0..4",
        ))
    }
    async fn remove_wiki_page(
        &self,
        _: tonic::Request<RemoveWikiPageRequest>,
    ) -> Result<tonic::Response<RemoveWikiPageResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
}

async fn echo() -> (crate::upstream::WikiUpstream, Arc<Echo>) {
    let echo = Arc::new(Echo::default());
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    let served = Arc::clone(&echo);
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(WikiServiceServer::new(served))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    (
        crate::upstream::WikiUpstream::new(channel, std::time::Duration::from_secs(16)),
        echo,
    )
}

/// A gateway attesting against a stub `iam`, with `wiki` as given, a queue
/// when `queued`, and the stub's resolve counter.
async fn gateway(
    wiki: Option<crate::upstream::WikiUpstream>,
    queued: bool,
) -> (Arc<AppState>, Arc<std::sync::atomic::AtomicUsize>) {
    let (mut state, resolves) =
        state_resolving_to(a_live_credential(), std::time::Duration::from_secs(30)).await;
    let s = Arc::get_mut(&mut state).expect("the only reference to a state just built");
    s.wiki = wiki;
    s.queue = queued.then(no_notices);
    (state, resolves)
}

/// A notice hop whose `queue` never answers: the fetch fails open, so every
/// answer is the base's (queue QU8). Enough to configure a queue.
fn no_notices() -> Notices {
    let channel = tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy();
    Notices::new(
        crate::upstream::QueueUpstream::new(channel, std::time::Duration::from_secs(16)),
        Knobs {
            timeout: std::time::Duration::from_millis(50),
            failures: 100,
            open_for: std::time::Duration::from_secs(1),
        },
    )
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
async fn with_no_wiki_tools_list_names_none_of_the_six() {
    let (state, _) = gateway(None, true).await;
    let names = list(state).await;
    for name in WIKI_TOOLS {
        assert!(
            !names.iter().any(|n| n == name),
            "{name} is listed: {names:?}"
        );
    }
    assert!(names.iter().any(|n| n == "read_memory"), "{names:?}");
}

#[tokio::test]
async fn with_a_wiki_and_a_queue_tools_list_names_all_six() {
    let (wiki, _) = echo().await;
    let (state, _) = gateway(Some(wiki), true).await;
    let names = list(state).await;
    for name in WIKI_TOOLS {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is missing: {names:?}"
        );
    }
}

/// The unknown-tool protocol error, refused before attestation: `iam` is never
/// asked to resolve the token.
#[tokio::test]
async fn with_no_wiki_a_wiki_tool_is_unknown_before_attestation() {
    let (state, resolves) = gateway(None, true).await;
    for name in WIKI_TOOLS {
        let (status, body) = call(Arc::clone(&state), name, json!({ "id": "yadgar:wiki:x" })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["error"]["message"],
            format!("unknown tool: {name}"),
            "{body}"
        );
    }
    assert_eq!(
        resolves.load(Ordering::SeqCst),
        0,
        "no wiki call reached iam"
    );
}

/// #1296: with a wiki and no queue, `create_wiki_page` is not listed (its
/// refusal could never reach the caller as a notice); the five others are.
#[tokio::test]
async fn with_a_wiki_and_no_queue_tools_list_names_five_and_not_create() {
    let (wiki, _) = echo().await;
    let (state, _) = gateway(Some(wiki), false).await;
    let names = list(state).await;
    assert!(
        !names.iter().any(|n| n == "create_wiki_page"),
        "create_wiki_page is listed: {names:?}"
    );
    for name in WIKI_TOOLS.iter().filter(|n| **n != "create_wiki_page") {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is missing: {names:?}"
        );
    }
}

/// #1296: with a wiki and no queue, `create_wiki_page` is the unknown-tool
/// error before attestation and reaches no wiki; a read still reaches wiki.
#[tokio::test]
async fn with_a_wiki_and_no_queue_create_wiki_page_is_unknown_and_reads_still_work() {
    let (wiki, echo) = echo().await;
    let (state, resolves) = gateway(Some(wiki), false).await;
    let page = json!({ "title": "T", "content": "c" });
    let (status, body) = call(Arc::clone(&state), "create_wiki_page", page).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["error"]["message"], "unknown tool: create_wiki_page",
        "{body}"
    );
    assert_eq!(resolves.load(Ordering::SeqCst), 0, "the create reached iam");
    assert_eq!(*echo.calls.lock().unwrap(), 0, "the create reached wiki");
    let (status, body) = call(state, "read_wiki_page", json!({ "id": "yadgar:wiki:echo" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["result"]["isError"] != true, "{body}");
    assert_eq!(*echo.calls.lock().unwrap(), 1, "the read reached wiki");
}

/// Wiki W13, criterion 1, through the real router: a search hit's `anchor`
/// reaches `ReadWikiPage`, and the answer is that section.
#[tokio::test]
async fn read_wiki_page_with_an_anchor_answers_the_section() {
    let (wiki, echo) = echo().await;
    let (state, _) = gateway(Some(wiki), true).await;
    let (status, body) = call(
        state,
        "read_wiki_page",
        json!({ "id": "yadgar:wiki:echo", "anchor": "b" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["result"]["isError"] != true, "{body}");
    assert_eq!(*echo.anchors.lock().unwrap(), ["b"]);
    let answer = &body["result"]["structuredContent"];
    assert_eq!(answer["id"], "yadgar:wiki:echo", "{body}");
    assert_eq!(answer["version"], 1, "{body}");
    assert_eq!(answer["anchor"], "b", "{body}");
    assert_eq!(answer["heading_path"], json!(["Borrow"]), "{body}");
    assert_eq!(answer["content"], CONTENT_SENTINEL, "{body}");
}

/// A `MakeWriter` that keeps every formatted log line for the test to read.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Every D67 record this thread emits, one line each.
#[derive(Clone, Default)]
struct Records(Arc<Mutex<Vec<String>>>);

impl yadgar_telemetry::record::Sink for Records {
    fn write_record(&self, line: &str) -> std::io::Result<()> {
        self.0.lock().expect("record buffer").push(line.to_string());
        Ok(())
    }
}

/// #1247: no page text and no tag text in any log line or D67 record, on
/// success, on a refusal and on a transport failure. Every log level is
/// captured, and the records through `record::set_sink`; the test is
/// current-thread, so both thread-local captures see every call.
#[tokio::test(flavor = "current_thread")]
async fn no_page_text_or_tag_text_reaches_a_log_line() {
    crate::test_logs::listen_for_logs();
    let records = Records::default();
    let _sink = yadgar_telemetry::record::set_sink(Arc::new(records.clone()));
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(captured.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // `listen_for_logs` keeps another thread from caching "never"; the rebuild
    // makes this subscriber's interest count at once.
    tracing::callsite::rebuild_interest_cache();

    let (wiki, echo) = echo().await;
    let (state, _) = gateway(Some(wiki), true).await;
    let page = json!({ "title": "T", "content": CONTENT_SENTINEL, "tags": [TAG_SENTINEL] });
    for (tool, args) in [
        ("create_wiki_page", page.clone()),
        ("read_wiki_page", json!({ "id": "yadgar:wiki:echo" })),
        ("find_wiki_pages", json!({ "tags": [TAG_SENTINEL] })),
        (
            "edit_wiki_page",
            json!({ "id": "yadgar:wiki:echo", "expect_version": 1,
                    "content": CONTENT_SENTINEL, "tags": [TAG_SENTINEL] }),
        ),
    ] {
        let (status, body) = call(Arc::clone(&state), tool, args).await;
        assert_eq!(status, StatusCode::OK, "{tool}: {body}");
    }
    assert_eq!(*echo.calls.lock().unwrap(), 4, "every call reached wiki");

    // A transport failure: the one path that logs an upstream error.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        l.local_addr().expect("its address").port()
    };
    let closed =
        crate::upstream::connect_wiki("127.0.0.1", port, None, std::time::Duration::from_secs(2))
            .await
            .expect("a lazy channel");
    let (state, _) = gateway(
        Some(crate::upstream::WikiUpstream::new(
            closed,
            std::time::Duration::from_secs(2),
        )),
        true,
    )
    .await;
    let (_, body) = call(state, "create_wiki_page", page).await;
    assert_eq!(body["result"]["isError"], true, "{body}");

    let logs = String::from_utf8(captured.0.lock().expect("log buffer").clone()).expect("utf8");
    assert!(
        logs.contains("failed below gRPC"),
        "the transport failure was logged, so the check saw a real line: {logs}"
    );
    for sentinel in [CONTENT_SENTINEL, TAG_SENTINEL] {
        assert!(
            !logs.contains(sentinel),
            "{sentinel} reached a log line: {logs}"
        );
    }
    let records = records.0.lock().expect("record buffer").join("\n");
    for tool in ["create_wiki_page", "read_wiki_page", "edit_wiki_page"] {
        assert!(
            records.contains(&format!("\"tool\":\"{tool}\"")),
            "the {tool} record was captured, so the check saw it: {records}"
        );
    }
    for sentinel in [CONTENT_SENTINEL, TAG_SENTINEL] {
        assert!(
            !records.contains(sentinel),
            "{sentinel} reached a D67 record: {records}"
        );
    }
}
