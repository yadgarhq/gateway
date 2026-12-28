//! Audit AU10 through the real router: `POST /admin/auth-events` against an
//! `audit` that answers, one that is unreachable, and none at all.
//!
//! Mounted from `src/http/tests.rs` (by path, so it can reach that file's
//! harness: `stub_iam`, `admin_post`, `state_with_upstreams`). `iam` is the
//! stub resolving every bearer to one user, an administrator or not; `audit`
//! is a recording fake that answers what each case tells it to. The cases
//! assert what reached `audit` on the wire and what the caller got back.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request as HttpRequest, StatusCode};
use prost_types::Timestamp;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::{
    admin_call, admin_post, state_bootstrapped, state_with_upstreams, stub_iam,
    BOOTSTRAP_HEADER_NAME, BOOTSTRAP_SECRET,
};
use crate::http::authority::admin_failure;
use crate::http::{router, AppState};
use crate::pb::yadgar::audit::v1::{AuthEvent, AuthKind, AuthOutcome};
use crate::pb::yadgar::auditapi::v1::{
    audit_service_server::{AuditService, AuditServiceServer},
    ListAuthEventsRequest, ListAuthEventsResponse,
};

const PATH: &str = "/admin/auth-events";
const ADMIN_ID: &str = "yadgar:user:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
const FIRST: &str = "yadgar:auth-event:0192f3c1-8a4e-7c2d-9b11-000000000002";
const SECOND: &str = "yadgar:auth-event:0192f3c1-8a4e-7c2d-9b11-000000000001";
const OPAQUE: &str = r#"{"error":"the administrative service is unavailable"}"#;

/// How the fake answers after recording the request.
#[derive(Clone)]
enum Answer {
    Serve,
    Refuse(tonic::Code),
}

#[derive(Default)]
struct Log {
    received: Vec<ListAuthEventsRequest>,
    timeouts: Vec<Option<Duration>>,
}

type Shared = Arc<Mutex<Log>>;

struct FakeAudit {
    answer: Answer,
    log: Shared,
}

/// The two events the fake answers, newest first: a failure with neither a
/// user nor an address, then a success with both.
fn events() -> Vec<AuthEvent> {
    vec![
        AuthEvent {
            id: FIRST.to_string(),
            occurred_at: Some(Timestamp {
                seconds: 1_798_761_600, // 2027-01-01T00:00:00Z
                nanos: 0,
            }),
            kind: AuthKind::Login as i32,
            outcome: AuthOutcome::Failure as i32,
            self_asserted_user_id: None,
            source_addr: None,
        },
        AuthEvent {
            id: SECOND.to_string(),
            occurred_at: Some(Timestamp {
                seconds: 1_798_675_200, // 2026-12-31T00:00:00Z
                nanos: 0,
            }),
            kind: AuthKind::Enrol as i32,
            outcome: AuthOutcome::Success as i32,
            self_asserted_user_id: Some(ADMIN_ID.to_string()),
            source_addr: Some("198.51.100.7".to_string()),
        },
    ]
}

#[tonic::async_trait]
impl AuditService for FakeAudit {
    async fn list_auth_events(
        &self,
        req: tonic::Request<ListAuthEventsRequest>,
    ) -> Result<tonic::Response<ListAuthEventsResponse>, tonic::Status> {
        {
            let mut log = self.log.lock().expect("not poisoned");
            log.timeouts
                .push(yadgar_dial::Deadline::from_metadata(req.metadata()).remaining());
            log.received.push(req.get_ref().clone());
        }
        match self.answer {
            Answer::Serve => Ok(tonic::Response::new(ListAuthEventsResponse {
                events: events(),
                next_page_token: String::new(),
            })),
            Answer::Refuse(code) => Err(tonic::Status::new(code, "an audit message")),
        }
    }
}

/// Serve the fake `audit` on an ephemeral port and return a channel to it.
fn serve_audit(answer: Answer, log: Shared) -> tonic::transport::Channel {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the fake binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(AuditServiceServer::new(FakeAudit { answer, log }))
            .serve_with_incoming(incoming)
            .await
    });
    tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy()
}

fn credential(is_admin: bool) -> crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
    crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
        user_id: ADMIN_ID.to_string(),
        valid_for_seconds: 300,
        is_admin,
        ..Default::default()
    }
}

/// A gateway whose bearer resolves to an administrator (or not), whose
/// `audit` is the fake answering `answer` under `ceiling`.
async fn gateway_with(
    is_admin: bool,
    answer: Answer,
    ceiling: Duration,
) -> (Arc<AppState>, Shared) {
    let log = Shared::default();
    let audit = serve_audit(answer, Arc::clone(&log));
    let (iam, _) = stub_iam(credential(is_admin)).await;
    let task = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let mut state = state_with_upstreams(iam, task, Duration::from_secs(30));
    Arc::get_mut(&mut state)
        .expect("the state is not shared yet")
        .audit = Some(crate::upstream::Upstream::new(audit, ceiling));
    (state, log)
}

async fn gateway(is_admin: bool, answer: Answer) -> (Arc<AppState>, Shared) {
    gateway_with(is_admin, answer, Duration::from_secs(16)).await
}

fn as_admin() -> Vec<(&'static str, &'static str)> {
    vec![("authorization", "Bearer a-real-token")]
}

fn received(log: &Shared) -> Vec<ListAuthEventsRequest> {
    log.lock().expect("not poisoned").received.clone()
}

// ---------------------------------------------------------------------------
// Criterion 1: no MCP tool (ADR-0492).
// ---------------------------------------------------------------------------

/// `tools::SERVED` names no audit verb, and `tools::definitions` advertises
/// none. The set itself is pinned byte for byte by
/// `src/tools/tests.rs::the_served_set_is_the_task_tools_list_projects_and_the_module_tools`
/// and `src/http/tests/tools_list.rs`, which this stage leaves unchanged.
#[test]
fn served_and_definitions_name_no_audit_tool() {
    for name in crate::tools::SERVED {
        assert!(
            !name.contains("audit") && !name.contains("auth_event"),
            "{name} must not be an audit tool"
        );
    }
    let advertised = serde_json::to_string(&crate::tools::definitions()).expect("serialisable");
    assert!(!advertised.contains("auth_event"), "{advertised}");
    assert!(!advertised.contains("auth-events"), "{advertised}");
}

// ---------------------------------------------------------------------------
// Criterion 2: `{}` sends every filter absent and answers the stub's order.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_empty_body_sends_no_filter_and_answers_the_events_in_order() {
    let (state, log) = gateway(true, Answer::Serve).await;
    let (status, answer) = admin_post(state, PATH, "{}", &as_admin()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        received(&log),
        vec![ListAuthEventsRequest::default()],
        "one ListAuthEvents, every filter absent, page_size 0"
    );
    let ids: Vec<&str> = answer["events"]
        .as_array()
        .expect("an events array")
        .iter()
        .map(|e| e["id"].as_str().expect("an id"))
        .collect();
    assert_eq!(ids, [FIRST, SECOND], "the stub's order: {answer}");
    assert_eq!(answer["events"][0]["occurred_at"], "2027-01-01T00:00:00Z");
    assert_eq!(answer["events"][0]["kind"], "login");
    assert_eq!(answer["events"][0]["outcome"], "failure");
    assert_eq!(answer["events"][1]["kind"], "enrol");
    assert_eq!(answer["events"][1]["outcome"], "success");
    assert!(
        answer.get("next_page_token").is_none(),
        "an empty token is an absent key: {answer}"
    );
}

// ---------------------------------------------------------------------------
// Criterion 3: the filters arrive exactly.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_named_filters_arrive_exactly() {
    let (state, log) = gateway(true, Answer::Serve).await;
    let body = json!({
        "since": "2026-12-01T00:00:00Z",
        "source_addr": "198.51.100.7",
        "outcome": "failure",
        "page_token": "p",
    });
    let (status, answer) = admin_post(state, PATH, &body.to_string(), &as_admin()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        received(&log),
        vec![ListAuthEventsRequest {
            since: Some(Timestamp {
                seconds: 1_796_083_200,
                nanos: 0
            }),
            until: None,
            source_addr: Some("198.51.100.7".to_string()),
            self_asserted_user_id: None,
            outcome: Some(AuthOutcome::Failure as i32),
            page_size: 0,
            page_token: "p".to_string(),
        }]
    );
}

#[tokio::test]
async fn until_user_id_and_success_arrive_on_their_own_fields() {
    let (state, log) = gateway(true, Answer::Serve).await;
    let body = json!({
        "until": "2026-12-02T00:00:00Z",
        "user_id": ADMIN_ID,
        "outcome": "success",
    });
    let (status, answer) = admin_post(state, PATH, &body.to_string(), &as_admin()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let [req] = received(&log).try_into().expect("one call");
    assert_eq!(
        req.until,
        Some(Timestamp {
            seconds: 1_796_169_600,
            nanos: 0
        })
    );
    assert_eq!(req.since, None);
    assert_eq!(req.self_asserted_user_id.as_deref(), Some(ADMIN_ID));
    assert_eq!(req.outcome, Some(AuthOutcome::Success as i32));
    assert_eq!(req.source_addr, None);
}

// ---------------------------------------------------------------------------
// Criterion 4: absent fields are absent keys.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_event_without_a_user_or_address_has_no_such_keys() {
    let (state, _) = gateway(true, Answer::Serve).await;
    let (status, answer) = admin_post(state, PATH, "{}", &as_admin()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let bare = answer["events"][0].as_object().expect("an object");
    assert!(!bare.contains_key("user_id"), "{bare:?}");
    assert!(!bare.contains_key("source_addr"), "{bare:?}");
    let full = &answer["events"][1];
    assert_eq!(full["user_id"], ADMIN_ID);
    assert_eq!(full["source_addr"], "198.51.100.7");
}

// ---------------------------------------------------------------------------
// Criterion 5: a strict body, refused before any call.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_unknown_key_a_bad_outcome_or_a_bad_time_is_400_before_audit() {
    let (state, log) = gateway(true, Answer::Serve).await;
    for body in [
        json!({ "sinse": "2026-12-01T00:00:00Z" }),
        json!({ "page_size": 10 }),
        json!({ "outcome": "maybe" }),
        json!({ "outcome": "FAILURE" }),
        json!({ "since": "yesterday" }),
        json!({ "until": 1_796_083_200 }),
        json!({ "source_addr": "" }),
        json!({ "user_id": 7 }),
        json!({ "page_token": 3 }),
        json!(["since"]),
    ] {
        let (status, answer) =
            admin_post(Arc::clone(&state), PATH, &body.to_string(), &as_admin()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(answer["error"].is_string(), "{body}: {answer}");
    }
    for body in ["", "null", "not json"] {
        let (status, _) = admin_post(Arc::clone(&state), PATH, body, &as_admin()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    }
    assert!(received(&log).is_empty(), "audit receives no call");
}

// ---------------------------------------------------------------------------
// Criterion 6: who may call.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn no_credential_is_401_and_a_non_administrator_is_403_before_audit() {
    let (state, log) = gateway(false, Answer::Serve).await;
    let (status, answer) = admin_post(Arc::clone(&state), PATH, "{}", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    let (status, answer) = admin_post(state, PATH, "{}", &as_admin()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert!(received(&log).is_empty(), "audit receives no call");
}

/// The right token and a wrong one get the same 403: the token is refused
/// before it is compared, and `audit` is never called.
#[tokio::test]
async fn the_bootstrap_token_is_403_and_audit_is_not_called() {
    let log = Shared::default();
    let audit = serve_audit(Answer::Serve, Arc::clone(&log));
    let bootstrapped = |audit: tonic::transport::Channel| {
        let mut state = state_bootstrapped(BOOTSTRAP_SECRET);
        Arc::get_mut(&mut state).expect("not shared").audit = Some(crate::upstream::Upstream::new(
            audit,
            Duration::from_secs(16),
        ));
        state
    };
    let right = admin_post(
        bootstrapped(audit.clone()),
        PATH,
        "{}",
        &[(BOOTSTRAP_HEADER_NAME, BOOTSTRAP_SECRET)],
    )
    .await;
    let wrong = admin_post(
        bootstrapped(audit),
        PATH,
        "{}",
        &[(BOOTSTRAP_HEADER_NAME, "not-the-token")],
    )
    .await;
    assert_eq!(right.0, StatusCode::FORBIDDEN, "{:?}", right.1);
    assert_eq!(right, wrong, "one answer for the right and the wrong token");
    assert!(received(&log).is_empty(), "audit receives no call");
}

// ---------------------------------------------------------------------------
// Criterion 7: POST only.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_is_405() {
    let req = HttpRequest::builder()
        .method(Method::GET)
        .uri(PATH)
        .body(Body::empty())
        .expect("the request builds");
    let status = router(super::state(Vec::new()))
        .oneshot(req)
        .await
        .expect("the router answers")
        .status();
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

/// Registered above the body-limit layer, like every other `/admin` route.
#[tokio::test]
async fn the_body_limit_covers_the_route() {
    let huge = format!(r#"{{"page_token":"{}"}}"#, "p".repeat(2_000_000));
    let (status, _) = admin_post(super::state(Vec::new()), PATH, &huge, &[]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

// ---------------------------------------------------------------------------
// Criterion 8: an `audit` refusal renders through `admin_failure`.
// ---------------------------------------------------------------------------

/// What `admin_failure` renders for `code` on an ordinary administrative
/// endpoint at the base.
async fn rendered_by_admin_failure(code: tonic::Code) -> (StatusCode, Value) {
    let resp = admin_failure(
        admin_call(),
        crate::http::ADMIN_LIST_CREDENTIALS,
        "req",
        tonic::Status::new(code, "an audit message"),
    );
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("a body");
    (status, serde_json::from_slice(&bytes).expect("json"))
}

#[tokio::test]
async fn an_invalid_argument_or_unavailable_audit_answers_what_admin_failure_renders() {
    for code in [tonic::Code::InvalidArgument, tonic::Code::Unavailable] {
        let (state, log) = gateway(true, Answer::Refuse(code)).await;
        let got = admin_post(state, PATH, "{}", &as_admin()).await;
        assert_eq!(got, rendered_by_admin_failure(code).await, "{code:?}");
        assert!(
            !got.1.to_string().contains("audit message"),
            "opaque: {:?}",
            got.1
        );
        assert_eq!(received(&log).len(), 1, "{code:?}: one call reached audit");
    }
}

// ---------------------------------------------------------------------------
// Criterion 9 (ADR-1851 step 1): no audit, and an audit nothing answers.
// ---------------------------------------------------------------------------

/// Both `AUDIT_HOST` and `AUDIT_PORT` unset: `AppState.audit` is `None`, and
/// an administrator gets the opaque 503 with nothing dialled. Who may call
/// is decided first, so the 401 and 403 do not depend on the hop.
#[tokio::test]
async fn with_no_audit_an_administrator_gets_the_opaque_503() {
    let (iam, _) = stub_iam(credential(true)).await;
    let task = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let state = state_with_upstreams(iam, task, Duration::from_secs(30));
    assert!(state.audit.is_none(), "the harness configures no audit");
    let (status, answer) = admin_post(Arc::clone(&state), PATH, "{}", &as_admin()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(answer.to_string(), OPAQUE);
    let (status, _) = admin_post(Arc::clone(&state), PATH, "{}", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "401 before the hop");
    let (status, _) = admin_post(state, PATH, r#"{"x":1}"#, &as_admin()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "400 before the hop");
}

/// `AUDIT_HOST`/`AUDIT_PORT` point where nothing listens: the dial was lazy
/// (ADR-0532), so the boot succeeded, and the route answers the same 503.
#[tokio::test]
async fn an_audit_nothing_answers_is_the_opaque_503() {
    let (iam, _) = stub_iam(credential(true)).await;
    let task = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let mut state = state_with_upstreams(iam, task, Duration::from_secs(30));
    Arc::get_mut(&mut state).expect("not shared").audit = Some(crate::upstream::Upstream::new(
        tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(16),
    ));
    let (status, answer) = admin_post(state, PATH, "{}", &as_admin()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(answer.to_string(), OPAQUE);
}

// ---------------------------------------------------------------------------
// Criterion 10: grpc-timeout (ADR-1019).
// ---------------------------------------------------------------------------

/// `AUDIT_REQUEST_TIMEOUT_SECONDS=14` is the ceiling, read through the
/// binary's own reader, and `audit` is told at most 14 s.
#[tokio::test]
async fn the_call_states_a_grpc_timeout_of_at_most_the_audit_ceiling() {
    let ceiling = crate::upstream::request_timeout(crate::upstream::AUDIT, |n| {
        (n == "AUDIT_REQUEST_TIMEOUT_SECONDS").then(|| "14".to_string())
    })
    .expect("14 is in range");
    let (state, log) = gateway_with(true, Answer::Serve, ceiling).await;
    let (status, _) = admin_post(state, PATH, "{}", &as_admin()).await;
    assert_eq!(status, StatusCode::OK);
    let timeouts = log.lock().expect("not poisoned").timeouts.clone();
    let [Some(stated)] = timeouts.as_slice() else {
        panic!("ListAuthEvents must carry grpc-timeout (ADR-1019): {timeouts:?}");
    };
    assert!(*stated <= Duration::from_secs(14), "stated {stated:?}");
    assert!(
        *stated >= Duration::from_secs(12),
        "stated {stated:?}, far below 14 s"
    );
}
