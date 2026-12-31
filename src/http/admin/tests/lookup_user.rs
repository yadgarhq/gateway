//! `POST /admin/lookup-user` (yaadgaar 270) through the real router: an
//! attested administrator names a user by `external_id` and gets the
//! `user_id` back. `iam` is a recording fake that resolves every bearer to
//! one user, an administrator or not, and answers `LookupUser` as each case
//! tells it to.
//!
//! Mounted from `src/http/tests.rs` (by path) so it reaches that file's
//! harness: `admin_post`, `state_with_upstreams`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request as HttpRequest, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::{
    admin_post, state_bootstrapped, state_with_upstreams, BOOTSTRAP_HEADER_NAME, BOOTSTRAP_SECRET,
};
use crate::http::{router, AppState, CredentialLimits};
use crate::limit::{Bucket, Limiter, Limits};
use crate::pb::yadgar::iam::v1::iam_service_server::{IamService, IamServiceServer};
use crate::pb::yadgar::iam::v1::{
    LookupUserRequest, LookupUserResponse, ResolveCredentialRequest, ResolveCredentialResponse,
};

const PATH: &str = "/admin/lookup-user";
const ADMIN_ID: &str = "yadgar:user:0192f3c1-8a4e-7c2d-9b11-5f0e7a3d84c6";
const FOUND_ID: &str = "yadgar:user:0192f3c1-8a4e-7c2d-9b11-000000000042";
const OPAQUE: &str = r#"{"error":"the administrative service is unavailable"}"#;

/// What the fake answers to `LookupUser`.
#[derive(Clone)]
enum Answer {
    Found,
    /// OK with no `user_id`: a contract breach by `iam`.
    Empty,
    Refuse(tonic::Code),
}

struct FakeIam {
    is_admin: bool,
    answer: Answer,
    received: Arc<Mutex<Vec<LookupUserRequest>>>,
}

/// Write the fake's `IamService` impl: `ResolveCredential` and `LookupUser`
/// for real, every other method a refusal. The macro emits the
/// `#[tonic::async_trait]` attribute itself, for the reason `stub_iam_service`
/// in `src/http/tests.rs` gives.
macro_rules! fake_iam_service {
    ($($method:ident($req:ident) -> $resp:ident;)*) => {
        #[tonic::async_trait]
        impl IamService for FakeIam {
            async fn resolve_credential(
                &self,
                _: tonic::Request<ResolveCredentialRequest>,
            ) -> Result<tonic::Response<ResolveCredentialResponse>, tonic::Status> {
                Ok(tonic::Response::new(ResolveCredentialResponse {
                    user_id: ADMIN_ID.to_string(),
                    valid_for_seconds: 300,
                    is_admin: self.is_admin,
                    ..Default::default()
                }))
            }

            async fn lookup_user(
                &self,
                req: tonic::Request<LookupUserRequest>,
            ) -> Result<tonic::Response<LookupUserResponse>, tonic::Status> {
                self.received
                    .lock()
                    .expect("not poisoned")
                    .push(req.get_ref().clone());
                match self.answer {
                    Answer::Found => Ok(tonic::Response::new(LookupUserResponse {
                        user_id: FOUND_ID.to_string(),
                    })),
                    Answer::Empty => Ok(tonic::Response::new(LookupUserResponse::default())),
                    Answer::Refuse(code) => {
                        Err(tonic::Status::new(code, "an iam message naming ada"))
                    }
                }
            }

            $(
                async fn $method(
                    &self,
                    _: tonic::Request<crate::pb::yadgar::iam::v1::$req>,
                ) -> Result<tonic::Response<crate::pb::yadgar::iam::v1::$resp>, tonic::Status> {
                    Err(tonic::Status::unimplemented("the fake answers two RPCs"))
                }
            )*
        }
    };
}

fake_iam_service! {
    login(LoginRequest) -> LoginResponse;
    redeem_enrolment(RedeemEnrolmentRequest) -> RedeemEnrolmentResponse;
    issue_credential(IssueCredentialRequest) -> IssueCredentialResponse;
    revoke_credential(RevokeCredentialRequest) -> RevokeCredentialResponse;
    list_credentials(ListCredentialsRequest) -> ListCredentialsResponse;
    issue_enrolment(IssueEnrolmentRequest) -> IssueEnrolmentResponse;
    create_user(CreateUserRequest) -> CreateUserResponse;
    set_user_admin(SetUserAdminRequest) -> SetUserAdminResponse;
    set_rate_limit_override(SetRateLimitOverrideRequest) -> SetRateLimitOverrideResponse;
    add_team_member(AddTeamMemberRequest) -> AddTeamMemberResponse;
    sync_teams(SyncTeamsRequest) -> SyncTeamsResponse;
    remove_team_member(RemoveTeamMemberRequest) -> RemoveTeamMemberResponse;
    set_inherited_setting(SetInheritedSettingRequest) -> SetInheritedSettingResponse;
    revoke_all_credentials(RevokeAllCredentialsRequest) -> RevokeAllCredentialsResponse;
}

type Received = Arc<Mutex<Vec<LookupUserRequest>>>;

/// A gateway whose `iam` is the fake.
async fn gateway(is_admin: bool, answer: Answer) -> (Arc<AppState>, Received) {
    let received = Received::default();
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the fake binds");
    let addr = incoming.local_addr().expect("a bound port");
    let fake = FakeIam {
        is_admin,
        answer,
        received: Arc::clone(&received),
    };
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(IamServiceServer::new(fake))
            .serve_with_incoming(incoming)
            .await
    });
    let iam = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    let task = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let state = state_with_upstreams(iam, task, std::time::Duration::from_secs(30));
    (state, received)
}

fn as_bearer() -> Vec<(&'static str, &'static str)> {
    vec![("authorization", "Bearer a-real-token")]
}

fn count(received: &Received) -> usize {
    received.lock().expect("not poisoned").len()
}

// ---------------------------------------------------------------------------
// Authority: an attested administrator only.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_administrator_gets_the_user_id_and_iam_gets_the_name_and_the_actor() {
    let (state, received) = gateway(true, Answer::Found).await;
    let (status, body) = admin_post(state, PATH, r#"{"external_id":"Ada"}"#, &as_bearer()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "user_id": FOUND_ID }), "only the user_id");
    let got = received.lock().expect("not poisoned").clone();
    assert_eq!(got.len(), 1, "one LookupUser");
    assert_eq!(got[0].external_id, "Ada", "the name is relayed verbatim");
    assert_eq!(
        got[0].unverified_actor.as_ref().map(|a| a.user_id.as_str()),
        Some(ADMIN_ID),
        "the audit relay names the attested administrator"
    );
}

#[tokio::test]
async fn a_non_administrator_is_refused_and_iam_is_not_asked() {
    let (state, received) = gateway(false, Answer::Found).await;
    let (status, body) = admin_post(state, PATH, r#"{"external_id":"ada"}"#, &as_bearer()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(count(&received), 0, "LookupUser is not reached");
}

#[tokio::test]
async fn an_unattested_caller_is_refused_and_iam_is_not_asked() {
    let (state, received) = gateway(true, Answer::Found).await;
    // No credential at all.
    let (status, _) = admin_post(state.clone(), PATH, r#"{"external_id":"ada"}"#, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A trusted-header identity is not an attestation.
    let (status, _) = admin_post(
        state,
        PATH,
        r#"{"external_id":"ada"}"#,
        &[("x-yadgar-user", "ada")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(count(&received), 0, "LookupUser is not reached");
}

/// The bootstrap token never reaches this verb, and the right and the wrong
/// token get one answer, so the route is no oracle for the secret.
#[tokio::test]
async fn the_bootstrap_token_is_refused_before_it_is_compared() {
    let right = admin_post(
        state_bootstrapped(BOOTSTRAP_SECRET),
        PATH,
        r#"{"external_id":"ada"}"#,
        &[(BOOTSTRAP_HEADER_NAME, BOOTSTRAP_SECRET)],
    )
    .await;
    let wrong = admin_post(
        state_bootstrapped(BOOTSTRAP_SECRET),
        PATH,
        r#"{"external_id":"ada"}"#,
        &[(BOOTSTRAP_HEADER_NAME, "not-the-token")],
    )
    .await;
    assert_eq!(right.0, StatusCode::FORBIDDEN);
    assert_eq!(right, wrong);
}

// ---------------------------------------------------------------------------
// The body.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_malformed_body_is_a_400_and_iam_is_not_asked() {
    for body in [
        "{}",
        r#"{"external_id":1}"#,
        r#"{"external_id":null}"#,
        r#"{"external_id":"ada","user_id":"x"}"#,
        r#"["ada"]"#,
        "not json",
    ] {
        let (state, received) = gateway(true, Answer::Found).await;
        let (status, answer) = admin_post(state, PATH, body, &as_bearer()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert_eq!(count(&received), 0, "{body}: LookupUser is not reached");
    }
}

#[tokio::test]
async fn the_route_is_post_only_and_under_the_body_limit() {
    let (state, _) = gateway(true, Answer::Found).await;
    let req = HttpRequest::builder()
        .method(Method::GET)
        .uri(PATH)
        .body(Body::empty())
        .expect("the request builds");
    let status = router(state)
        .oneshot(req)
        .await
        .expect("the router answers")
        .status();
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    let huge = format!(r#"{{"external_id":"{}"}}"#, "a".repeat(2_000_000));
    let (state, _) = gateway(true, Answer::Found).await;
    let (status, _) = admin_post(state, PATH, &huge, &[]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

// ---------------------------------------------------------------------------
// iam's refusals.
// ---------------------------------------------------------------------------

/// An unknown name is `NOT_FOUND` at `iam`, and a 404 here. The body does not
/// say the name is free: a soft-deleted user still holds it (iam.proto).
#[tokio::test]
async fn an_unknown_external_id_is_a_404_that_does_not_call_the_name_free() {
    let (state, received) = gateway(true, Answer::Refuse(tonic::Code::NotFound)).await;
    let (status, body) = admin_post(state, PATH, r#"{"external_id":"ghost"}"#, &as_bearer()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body, json!({ "error": "no such user" }));
    assert_eq!(count(&received), 1);
}

/// Every other `iam` refusal is `admin_failure`'s opaque answer (ADR-0927):
/// the message, which may name the user, never reaches the caller.
#[tokio::test]
async fn every_other_iam_refusal_is_the_opaque_answer() {
    for code in [
        tonic::Code::InvalidArgument,
        tonic::Code::Unavailable,
        tonic::Code::Internal,
        tonic::Code::PermissionDenied,
        tonic::Code::FailedPrecondition,
    ] {
        let (state, _) = gateway(true, Answer::Refuse(code)).await;
        let (status, body) =
            admin_post(state, PATH, r#"{"external_id":"ada"}"#, &as_bearer()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{code:?}: {body}");
        assert_eq!(body.to_string(), OPAQUE, "{code:?}");
    }
    // `UNAUTHENTICATED` is the one other opaque status (`opaque_status`).
    let (state, _) = gateway(true, Answer::Refuse(tonic::Code::Unauthenticated)).await;
    let (status, body) = admin_post(state, PATH, r#"{"external_id":"ada"}"#, &as_bearer()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body, json!({ "error": "refused" }));
}

/// `iam` promises a `user_id` on OK. An empty one is a failure here, never a
/// 200 with nothing to act on.
#[tokio::test]
async fn an_ok_without_a_user_id_is_not_relayed_as_success() {
    let (state, received) = gateway(true, Answer::Empty).await;
    let (status, body) = admin_post(state, PATH, r#"{"external_id":"ada"}"#, &as_bearer()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body.to_string(), OPAQUE);
    assert_eq!(count(&received), 1);
}

// ---------------------------------------------------------------------------
// The throttle.
// ---------------------------------------------------------------------------

/// One token in `admin_limits` and one replica: the second request from one
/// address is a 429 with `Retry-After`, and `iam` saw only the first. A
/// DIFFERENT admin route's bucket is separate (one key per verb).
#[tokio::test]
async fn the_route_is_throttled_past_its_bound() {
    let (mut state, received) = gateway(true, Answer::Found).await;
    let one = Bucket {
        rate: 0.05,
        burst: 1.0,
    };
    let inner = Arc::get_mut(&mut state).expect("not shared yet");
    inner.admin_limits = CredentialLimits {
        attributed: one,
        unattributed: one,
    };
    inner.limiter = Limiter::new(
        "127.0.0.1:1",
        None,
        Limits::parse("task.write=600:600", "600:600").expect("the limits parse"),
        std::time::Duration::from_millis(200),
        1,
        None,
    )
    .expect("the limiter opens");
    let peer: SocketAddr = "192.0.2.44:41000".parse().expect("a socket address");
    let send = |state: Arc<AppState>| async move {
        let mut req = HttpRequest::builder()
            .method(Method::POST)
            .uri(PATH)
            .header("content-type", "application/json")
            .header("authorization", "Bearer a-real-token")
            .body(Body::from(r#"{"external_id":"ada"}"#))
            .expect("the request builds");
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = router(state).oneshot(req).await.expect("answers");
        let status = resp.status();
        let retry = resp.headers().contains_key("retry-after");
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("a body");
        (status, retry, serde_json::from_slice::<Value>(&bytes).ok())
    };

    let first = send(Arc::clone(&state)).await;
    assert_eq!(first.0, StatusCode::OK, "{:?}", first.2);
    let second = send(Arc::clone(&state)).await;
    assert_eq!(second.0, StatusCode::TOO_MANY_REQUESTS, "{:?}", second.2);
    assert!(second.1, "a 429 carries Retry-After");
    assert_eq!(count(&received), 1, "the throttled call never reached iam");
}
