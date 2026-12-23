//! Tag S8 through the real router: `/admin/list-tags`, `/admin/promote-tag`,
//! `/admin/alias-tag` and `/admin/retire-tag` against a `tag` that answers.
//!
//! `iam` is this file's stub resolving every bearer to one administrator (or
//! to one non-administrator); `tag` is a recording fake that answers what each
//! case tells it to. The cases assert what reached `tag` on the wire, what the
//! caller got back, and how each `tag` refusal is rendered (ADR-1645).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request as HttpRequest, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::{
    admin_post, state_bootstrapped, state_with_upstreams, stub_iam, BOOTSTRAP_HEADER_NAME,
    BOOTSTRAP_SECRET,
};
use crate::http::{router, AppState};
use crate::pb::yadgar::common::v1::{Idempotency, Meta, Scope};
use crate::pb::yadgar::tag::v1::{Tag, TagStatus};
use crate::pb::yadgar::tagapi::v1::{
    tag_service_server::{TagService, TagServiceServer},
    AliasTagRequest, AliasTagResponse, BatchGetTagsRequest, BatchGetTagsResponse,
    ExpandTagsRequest, ExpandTagsResponse, ListTagsRequest, ListTagsResponse, PromoteTagRequest,
    PromoteTagResponse, ResolveTagsRequest, ResolveTagsResponse, RetireTagRequest,
    RetireTagResponse,
};

/// The administrator every bearer resolves to.
const ADMIN_ID: &str = "yadgar:user:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
const TAG_ID: &str = "yadgar:tag:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
const TARGET_ID: &str = "yadgar:tag:0192f3c1-8a4e-7c2d-9b11-000000000002";
const NEXT_PAGE: &str = "page-2";

const LIST: &str = "/admin/list-tags";
const PROMOTE: &str = "/admin/promote-tag";
const ALIAS: &str = "/admin/alias-tag";
const RETIRE: &str = "/admin/retire-tag";

/// One RPC as it ARRIVED at the fake, with the `grpc-timeout` it carried.
#[derive(Debug, Clone, PartialEq)]
enum Received {
    List(ListTagsRequest),
    Promote(PromoteTagRequest),
    Alias(AliasTagRequest),
    Retire(RetireTagRequest),
}

/// How the fake answers after recording the request.
#[derive(Clone)]
enum Answer {
    Serve,
    Refuse(tonic::Code, &'static str),
    /// Answer only after this long: a `tag` that has stopped answering.
    Stall(Duration),
}

#[derive(Default)]
struct Log {
    received: Vec<Received>,
    timeouts: Vec<Option<Duration>>,
}

type Shared = Arc<Mutex<Log>>;

struct FakeTag {
    answer: Answer,
    log: Shared,
}

impl FakeTag {
    async fn record<M>(
        &self,
        req: &tonic::Request<M>,
        received: Received,
    ) -> Result<(), tonic::Status> {
        {
            let mut log = self.log.lock().expect("not poisoned");
            log.timeouts
                .push(yadgar_dial::Deadline::from_metadata(req.metadata()).remaining());
            log.received.push(received);
        }
        match self.answer {
            Answer::Serve => Ok(()),
            Answer::Refuse(code, message) => Err(tonic::Status::new(code, message)),
            Answer::Stall(pause) => {
                tokio::time::sleep(pause).await;
                Ok(())
            }
        }
    }
}

/// The `meta` every curation answer carries.
fn meta(version: u64) -> Option<Meta> {
    Some(Meta {
        id: TAG_ID.to_string(),
        version,
        ..Default::default()
    })
}

#[tonic::async_trait]
impl TagService for FakeTag {
    async fn resolve_tags(
        &self,
        _: tonic::Request<ResolveTagsRequest>,
    ) -> Result<tonic::Response<ResolveTagsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("no /admin route resolves"))
    }

    async fn batch_get_tags(
        &self,
        _: tonic::Request<BatchGetTagsRequest>,
    ) -> Result<tonic::Response<BatchGetTagsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("no /admin route reads by id"))
    }

    async fn expand_tags(
        &self,
        _: tonic::Request<ExpandTagsRequest>,
    ) -> Result<tonic::Response<ExpandTagsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("no /admin route expands"))
    }

    async fn list_tags(
        &self,
        req: tonic::Request<ListTagsRequest>,
    ) -> Result<tonic::Response<ListTagsResponse>, tonic::Status> {
        let inner = req.get_ref().clone();
        self.record(&req, Received::List(inner)).await?;
        Ok(tonic::Response::new(ListTagsResponse {
            tags: vec![Tag {
                meta: meta(3),
                name: "new-thing".to_string(),
                status: TagStatus::Proposed as i32,
                usage_count: 7,
                ..Default::default()
            }],
            next_page_token: NEXT_PAGE.to_string(),
        }))
    }

    async fn promote_tag(
        &self,
        req: tonic::Request<PromoteTagRequest>,
    ) -> Result<tonic::Response<PromoteTagResponse>, tonic::Status> {
        let inner = req.get_ref().clone();
        self.record(&req, Received::Promote(inner)).await?;
        Ok(tonic::Response::new(PromoteTagResponse { meta: meta(2) }))
    }

    async fn alias_tag(
        &self,
        req: tonic::Request<AliasTagRequest>,
    ) -> Result<tonic::Response<AliasTagResponse>, tonic::Status> {
        let inner = req.get_ref().clone();
        self.record(&req, Received::Alias(inner)).await?;
        Ok(tonic::Response::new(AliasTagResponse { meta: meta(5) }))
    }

    async fn retire_tag(
        &self,
        req: tonic::Request<RetireTagRequest>,
    ) -> Result<tonic::Response<RetireTagResponse>, tonic::Status> {
        let inner = req.get_ref().clone();
        self.record(&req, Received::Retire(inner)).await?;
        Ok(tonic::Response::new(RetireTagResponse { meta: meta(5) }))
    }
}

/// Serve the fake `tag` on an ephemeral port and return a channel to it.
fn serve_tag(answer: Answer, log: Shared) -> tonic::transport::Channel {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the fake binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(TagServiceServer::new(FakeTag { answer, log }))
            .serve_with_incoming(incoming)
            .await
    });
    tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy()
}

/// `iam`'s answer for this file's bearer.
fn credential(is_admin: bool) -> crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
    crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
        user_id: ADMIN_ID.to_string(),
        valid_for_seconds: 300,
        is_admin,
        ..Default::default()
    }
}

/// A gateway whose bearer resolves to an administrator (or not), whose `tag`
/// is the fake answering `answer`, and whose tag ceiling is `ceiling`.
async fn gateway_with(
    is_admin: bool,
    answer: Answer,
    ceiling: Duration,
) -> (Arc<AppState>, Shared) {
    let log = Shared::default();
    let tag = serve_tag(answer, Arc::clone(&log));
    let (iam, _) = stub_iam(credential(is_admin)).await;
    let task = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let mut state = state_with_upstreams(iam, task, Duration::from_secs(30));
    Arc::get_mut(&mut state)
        .expect("the state is not shared yet")
        .tag = crate::upstream::Upstream::new(tag, ceiling);
    (state, log)
}

async fn gateway(is_admin: bool, answer: Answer) -> (Arc<AppState>, Shared) {
    gateway_with(is_admin, answer, Duration::from_secs(30)).await
}

fn as_admin() -> Vec<(&'static str, &'static str)> {
    vec![("authorization", "Bearer a-real-token")]
}

fn received(log: &Shared) -> Vec<Received> {
    log.lock().expect("not poisoned").received.clone()
}

/// The scope every curation call carries: the attested administrator, and
/// nothing a caller could name.
fn admin_scope(scope: &Option<Scope>) -> Scope {
    let scope = scope.clone().expect("every curation call carries a scope");
    assert_eq!(
        scope.user_id, ADMIN_ID,
        "Scope.user_id is the administrator"
    );
    assert!(
        scope.project_id.is_empty(),
        "a curation call names no project"
    );
    assert!(
        scope.team_ids.is_empty(),
        "the caller's teams are not an input"
    );
    assert!(!scope.request_id.is_empty(), "the D67 join key is minted");
    scope
}

fn promote_body() -> String {
    json!({ "id": TAG_ID, "expect_version": 1, "idempotency_key": "k" }).to_string()
}

fn alias_body() -> String {
    json!({
        "id": TAG_ID, "canonical_urn": TARGET_ID, "expect_version": 4, "idempotency_key": "k",
    })
    .to_string()
}

fn retire_body() -> String {
    json!({ "id": TAG_ID, "expect_version": 4, "idempotency_key": "k" }).to_string()
}

/// Every route with a body it accepts.
fn routes() -> [(&'static str, String); 4] {
    [
        (LIST, json!({ "status": "PROPOSED" }).to_string()),
        (PROMOTE, promote_body()),
        (ALIAS, alias_body()),
        (RETIRE, retire_body()),
    ]
}

// ---------------------------------------------------------------------------
// Criterion 1: promote-tag relays the administrator and answers the meta.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn promote_tag_relays_the_administrator_and_answers_the_meta() {
    let (state, log) = gateway(true, Answer::Serve).await;
    let (status, answer) = admin_post(state, PROMOTE, &promote_body(), &as_admin()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an administrator is served: {answer}"
    );
    let arrived = received(&log);
    let [Received::Promote(req)] = arrived.as_slice() else {
        panic!("exactly one PromoteTag must reach tag: {arrived:?}");
    };
    admin_scope(&req.scope);
    assert_eq!(req.id, TAG_ID);
    assert_eq!(req.expect_version, 1);
    assert_eq!(
        req.idempotency,
        Some(Idempotency {
            key: "k".to_string()
        }),
        "the caller's key is relayed, so a retried curation is one curation"
    );
    assert_eq!(answer["meta"]["id"], TAG_ID);
    assert_eq!(answer["meta"]["version"], 2, "the version tag returned");
}

#[tokio::test]
async fn alias_and_retire_relay_their_fields() {
    let (state, log) = gateway(true, Answer::Serve).await;
    let (status, answer) = admin_post(Arc::clone(&state), ALIAS, &alias_body(), &as_admin()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["meta"]["version"], 5);
    let (status, answer) = admin_post(state, RETIRE, &retire_body(), &as_admin()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let arrived = received(&log);
    let [Received::Alias(alias), Received::Retire(retire)] = arrived.as_slice() else {
        panic!("one AliasTag then one RetireTag: {arrived:?}");
    };
    admin_scope(&alias.scope);
    admin_scope(&retire.scope);
    assert_eq!(
        (
            alias.id.as_str(),
            alias.canonical_urn.as_str(),
            alias.expect_version
        ),
        (TAG_ID, TARGET_ID, 4)
    );
    assert_eq!((retire.id.as_str(), retire.expect_version), (TAG_ID, 4));
}

// ---------------------------------------------------------------------------
// Criteria 2 and 3: a non-administrator and the bootstrap token are 403,
// and `tag` receives no call.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_non_administrator_is_refused_every_tag_route_before_tag() {
    let (state, log) = gateway(false, Answer::Serve).await;
    for (path, body) in routes() {
        let (status, _) = admin_post(Arc::clone(&state), path, &body, &as_admin()).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{path} refuses a non-administrator"
        );
    }
    assert!(received(&log).is_empty(), "tag receives no call");
}

/// The right token and a wrong one get the same 403: the token is refused
/// before it is compared, so no tag route is an oracle for it.
#[tokio::test]
async fn the_bootstrap_token_is_refused_every_tag_route() {
    for (path, body) in routes() {
        let right = admin_post(
            state_bootstrapped(BOOTSTRAP_SECRET),
            path,
            &body,
            &[(BOOTSTRAP_HEADER_NAME, BOOTSTRAP_SECRET)],
        )
        .await;
        let wrong = admin_post(
            state_bootstrapped(BOOTSTRAP_SECRET),
            path,
            &body,
            &[(BOOTSTRAP_HEADER_NAME, "not-the-token")],
        )
        .await;
        assert_eq!(
            right.0,
            StatusCode::FORBIDDEN,
            "the bootstrap token never reaches {path}"
        );
        assert_eq!(
            right, wrong,
            "{path}: one answer for the right and the wrong token"
        );
    }
}

// ---------------------------------------------------------------------------
// Criterion 4: strict bodies.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_unknown_key_is_a_400_on_every_tag_route_before_tag() {
    let (state, log) = gateway(true, Answer::Serve).await;
    for (path, body) in routes() {
        let mut parsed: Value = serde_json::from_str(&body).expect("json");
        parsed["expect_versoin"] = json!(1);
        let (status, answer) =
            admin_post(Arc::clone(&state), path, &parsed.to_string(), &as_admin()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {answer}");
    }
    assert!(received(&log).is_empty(), "tag receives no call");
}

#[tokio::test]
async fn a_malformed_field_is_a_400_before_tag() {
    let (state, log) = gateway(true, Answer::Serve).await;
    for (path, body) in [
        (LIST, json!({ "status": "proposed" })),
        (LIST, json!({ "status": "TAG_STATUS_PROPOSED" })),
        (LIST, json!({ "page_token": 3 })),
        (PROMOTE, json!({ "id": TAG_ID, "expect_version": 1 })),
        (
            PROMOTE,
            json!({ "id": TAG_ID, "expect_version": -1, "idempotency_key": "k" }),
        ),
        (
            PROMOTE,
            json!({ "id": TAG_ID, "expect_version": "1", "idempotency_key": "k" }),
        ),
        (
            PROMOTE,
            json!({ "id": "", "expect_version": 1, "idempotency_key": "k" }),
        ),
        (
            PROMOTE,
            json!({ "id": TAG_ID, "expect_version": 1, "idempotency_key": "" }),
        ),
        (
            ALIAS,
            json!({ "id": TAG_ID, "expect_version": 1, "idempotency_key": "k" }),
        ),
        (RETIRE, json!([TAG_ID])),
    ] {
        let (status, answer) =
            admin_post(Arc::clone(&state), path, &body.to_string(), &as_admin()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {body}: {answer}");
    }
    assert!(received(&log).is_empty(), "tag receives no call");
}

// ---------------------------------------------------------------------------
// Criterion 5: SERVED gains no tag tool.
// ---------------------------------------------------------------------------

/// D73, ADR-0492: the curation verbs are routes, never MCP tools. The check
/// does not depend on how many names `SERVED` holds (#727 item 4).
#[test]
fn served_gains_no_tag_tool() {
    for name in crate::tools::SERVED {
        assert!(!name.contains("tag"), "{name} must not be a tag tool");
    }
    for verb in [
        "list_tags",
        "promote_tag",
        "alias_tag",
        "retire_tag",
        "resolve_tags",
    ] {
        assert!(
            !crate::tools::SERVED.contains(&verb),
            "{verb} must not be served over MCP"
        );
    }
}

// ---------------------------------------------------------------------------
// Criterion 6: list-tags.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_tags_relays_the_status_and_answers_rows_and_the_next_page() {
    let (state, log) = gateway(true, Answer::Serve).await;
    let body = json!({ "status": "PROPOSED" }).to_string();
    let (status, answer) = admin_post(state, LIST, &body, &as_admin()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let arrived = received(&log);
    let [Received::List(req)] = arrived.as_slice() else {
        panic!("exactly one ListTags: {arrived:?}");
    };
    admin_scope(&req.scope);
    assert_eq!(req.status, Some(TagStatus::Proposed as i32));
    assert_eq!(req.page_token, "");
    let row = &answer["tags"][0];
    assert_eq!(row["id"], TAG_ID);
    assert_eq!(row["name"], "new-thing");
    assert_eq!(row["status"], "PROPOSED");
    assert_eq!(row["version"], 3);
    assert_eq!(row["usage_count"], 7);
    assert_eq!(answer["next_page_token"], NEXT_PAGE);
}

#[tokio::test]
async fn list_tags_with_no_status_asks_for_every_status_and_relays_the_page() {
    let (state, log) = gateway(true, Answer::Serve).await;
    let body = json!({ "page_token": NEXT_PAGE }).to_string();
    let (status, _) = admin_post(state, LIST, &body, &as_admin()).await;
    assert_eq!(status, StatusCode::OK);
    let arrived = received(&log);
    let [Received::List(req)] = arrived.as_slice() else {
        panic!("exactly one ListTags: {arrived:?}");
    };
    assert_eq!(req.status, None, "no filter is no status, not UNSPECIFIED");
    assert_eq!(req.page_token, NEXT_PAGE);
}

// ---------------------------------------------------------------------------
// Criterion 9: a `tag` nothing answers.
// ---------------------------------------------------------------------------

/// `tag` at a port where nothing listens: whoami still answers 200 (the hop is
/// not on its path), and list-tags is the opaque 503.
#[tokio::test]
async fn a_tag_nothing_answers_costs_the_tag_routes_a_503_and_nothing_else() {
    let (iam, _) = stub_iam(credential(true)).await;
    let task = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    // `state_with_upstreams` points `tag` at port 1, where nothing listens.
    let state = state_with_upstreams(iam, task, Duration::from_secs(30));

    let req = HttpRequest::builder()
        .method(Method::GET)
        .uri("/auth/whoami")
        .header("authorization", "Bearer a-real-token")
        .body(Body::empty())
        .expect("the request builds");
    let resp = router(Arc::clone(&state))
        .oneshot(req)
        .await
        .expect("the router answers");
    assert_eq!(resp.status(), StatusCode::OK, "whoami does not touch tag");
    let _ = to_bytes(resp.into_body(), 64 * 1024).await;

    let body = json!({ "status": "PROPOSED" }).to_string();
    let (status, answer) = admin_post(state, LIST, &body, &as_admin()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
}

// ---------------------------------------------------------------------------
// Criteria 10 to 12: the refusal mapping (ADR-1645).
// ---------------------------------------------------------------------------

const MISMATCH: &str = "VERSION_MISMATCH: expect_version 1, current 2";
const UNKNOWN: &str = "UNKNOWN_TAG: yadgar:tag:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";

#[tokio::test]
async fn a_version_mismatch_is_409_with_its_token_on_either_code() {
    for code in [tonic::Code::FailedPrecondition, tonic::Code::Aborted] {
        let (state, _) = gateway(true, Answer::Refuse(code, MISMATCH)).await;
        let (status, answer) = admin_post(state, PROMOTE, &promote_body(), &as_admin()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{code:?}: {answer}");
        assert_eq!(answer["reason"], "VERSION_MISMATCH", "{code:?}: {answer}");
        assert_eq!(answer["error"], MISMATCH, "the tokened message, verbatim");
    }
}

#[tokio::test]
async fn a_version_mismatch_is_409_on_alias_and_retire_too() {
    for (path, body) in [(ALIAS, alias_body()), (RETIRE, retire_body())] {
        let (state, _) = gateway(
            true,
            Answer::Refuse(tonic::Code::FailedPrecondition, MISMATCH),
        )
        .await;
        let (status, answer) = admin_post(state, path, &body, &as_admin()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {answer}");
    }
}

#[tokio::test]
async fn an_aborted_without_the_token_keeps_the_503() {
    let (state, _) = gateway(true, Answer::Refuse(tonic::Code::Aborted, "lock wait")).await;
    let (status, answer) = admin_post(state, PROMOTE, &promote_body(), &as_admin()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(
        !answer.to_string().contains("lock wait"),
        "opaque: {answer}"
    );
}

#[tokio::test]
async fn an_unknown_tag_is_404_with_its_token() {
    let (state, _) = gateway(true, Answer::Refuse(tonic::Code::NotFound, UNKNOWN)).await;
    let (status, answer) = admin_post(state, ALIAS, &alias_body(), &as_admin()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert_eq!(answer["reason"], "UNKNOWN_TAG", "{answer}");
    assert_eq!(answer["error"], UNKNOWN);
}

/// A token on the wrong code is not the refusal ADR-1645 maps: a NOT_FOUND
/// without `UNKNOWN_TAG:`, and `UNKNOWN_TAG:` on FAILED_PRECONDITION, both
/// keep the opaque 503.
#[tokio::test]
async fn a_token_on_the_wrong_code_or_a_bare_not_found_keeps_the_503() {
    for (code, message) in [
        (tonic::Code::NotFound, "no such row"),
        (tonic::Code::FailedPrecondition, UNKNOWN),
        (tonic::Code::NotFound, MISMATCH),
    ] {
        let (state, _) = gateway(true, Answer::Refuse(code, message)).await;
        let (status, answer) = admin_post(state, ALIAS, &alias_body(), &as_admin()).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{code:?} {message}: {answer}"
        );
    }
}

#[tokio::test]
async fn a_tokenless_failed_precondition_keeps_the_503() {
    let refusal = Answer::Refuse(tonic::Code::FailedPrecondition, "reserved tag");
    let (state, _) = gateway(true, refusal).await;
    let (status, answer) = admin_post(state, RETIRE, &retire_body(), &as_admin()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(!answer.to_string().contains("reserved"), "opaque: {answer}");
}

// ---------------------------------------------------------------------------
// Criterion 13: grpc-timeout (ADR-1019).
// ---------------------------------------------------------------------------

/// `TAG_REQUEST_TIMEOUT_SECONDS=20` is the ceiling the call runs under, read
/// through the binary's own reader, and `tag` is told at most 20 s.
#[tokio::test]
async fn list_tags_states_a_grpc_timeout_of_at_most_the_tag_ceiling() {
    let ceiling = crate::upstream::request_timeout(crate::upstream::TAG, |n| {
        (n == "TAG_REQUEST_TIMEOUT_SECONDS").then(|| "20".to_string())
    })
    .expect("20 is in range");
    let (state, log) = gateway_with(true, Answer::Serve, ceiling).await;
    let body = json!({ "status": "PROPOSED" }).to_string();
    let (status, _) = admin_post(state, LIST, &body, &as_admin()).await;
    assert_eq!(status, StatusCode::OK);
    let timeouts = log.lock().expect("not poisoned").timeouts.clone();
    let [Some(stated)] = timeouts.as_slice() else {
        panic!("ListTags must carry grpc-timeout (ADR-1019): {timeouts:?}");
    };
    assert!(*stated <= Duration::from_secs(20), "stated {stated:?}");
    assert!(
        *stated >= Duration::from_secs(18),
        "stated {stated:?}, far below 20 s"
    );
}

/// `list-tags` with no filter is `{}`, not an empty body: every curation body
/// is a JSON object (the README states this for S9's caller).
#[tokio::test]
async fn list_tags_takes_an_empty_object_and_refuses_an_empty_body() {
    for refused in ["", "null"] {
        let (state, log) = gateway(true, Answer::Serve).await;
        let (status, answer) = admin_post(state, LIST, refused, &as_admin()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused:?}: {answer}");
        assert_eq!(answer, json!({ "error": "the body must be a JSON object" }));
        assert!(log.lock().expect("not poisoned").received.is_empty());
    }
    let (state, _) = gateway(true, Answer::Serve).await;
    let (status, answer) = admin_post(state, LIST, "{}", &as_admin()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// ADR-0927's mapping is kept, not replaced (ADR-1645: other failures keep
/// the existing mapping): `UNAUTHENTICATED` from `tag` is `401 refused`, with
/// `tag`'s message withheld, on every route.
#[tokio::test]
async fn an_unauthenticated_tag_answers_401_refused_on_every_route() {
    for (path, body) in routes() {
        let refusal = Answer::Refuse(tonic::Code::Unauthenticated, "no scope");
        let (state, _) = gateway(true, refusal).await;
        let (status, answer) = admin_post(state, path, &body, &as_admin()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {answer}");
        assert_eq!(answer, json!({ "error": "refused" }), "{path}");
    }
}

/// A `tag` that stops answering costs the caller the ceiling and no more, and
/// the answer is ADR-0927's opaque 503: no `reason`, nothing from `tag`.
#[tokio::test]
async fn a_tag_that_stalls_past_the_ceiling_answers_the_opaque_503_on_every_route() {
    for (path, body) in routes() {
        let stall = Answer::Stall(Duration::from_secs(30));
        let (state, _) = gateway_with(true, stall, Duration::from_millis(300)).await;
        let started = std::time::Instant::now();
        let (status, answer) = admin_post(state, path, &body, &as_admin()).await;
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{path} waited {:?}, past the 300 ms ceiling",
            started.elapsed()
        );
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {answer}");
        assert_eq!(
            answer,
            json!({ "error": "the administrative service is unavailable" }),
            "{path}: opaque, with no reason token"
        );
    }
}

// ---------------------------------------------------------------------------
// The two router properties every `/admin` route holds.
// ---------------------------------------------------------------------------

/// Registered above the body-limit layer, like every other `/admin` route.
#[tokio::test]
async fn the_body_limit_covers_the_tag_routes() {
    let huge = format!(r#"{{"id":"{}"}}"#, "t".repeat(2_000_000));
    for (path, _) in routes() {
        let (status, _) = admin_post(super::state(Vec::new()), path, &huge, &[]).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
    }
}

#[tokio::test]
async fn the_tag_routes_are_post_only() {
    for (path, _) in routes() {
        let req = HttpRequest::builder()
            .method(Method::GET)
            .uri(path)
            .body(Body::empty())
            .expect("the request builds");
        let status = router(super::state(Vec::new()))
            .oneshot(req)
            .await
            .expect("the router answers")
            .status();
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "GET on {path} is 405"
        );
    }
}
