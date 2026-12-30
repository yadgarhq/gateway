//! Audit AU9: the attributed source address on `/auth/login` and `/auth/enrol`,
//! as the `iam` stub receives it (D72, ADR-0520; `plans/the-audit-module.md`).
//!
//! **EVERY REQUEST HERE CARRIES A PEER.** `oneshot` supplies no `ConnectInfo`,
//! so a request without one resolves to `Source::Unknown` and every
//! `source_addr` is `None` for the wrong reason. [`request`] inserts the peer.
//!
//! The values are the plan's: one trusted hop from `10.0.0.0/24`, the real
//! client `198.51.100.7`, the forged entry `203.0.113.9`, and the direct caller
//! `192.0.2.44`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request as HttpRequest, StatusCode};
use tower::ServiceExt;

use super::state_with_upstreams;
use crate::http::{router, AppState, CredentialLimits};
use crate::limit::{Bucket, Limiter, Limits};
use crate::pb::yadgar::iam::v1::iam_service_server::{IamService, IamServiceServer};
use crate::pb::yadgar::iam::v1::{
    LoginRequest, LoginResponse, RedeemEnrolmentRequest, RedeemEnrolmentResponse,
};
use crate::source::TrustBoundary;

/// The client the one trusted proxy appends.
pub(super) const CLIENT: &str = "198.51.100.7";
/// What a caller wrote to the left of the trusted entry.
const FORGED: &str = "203.0.113.9";
/// The trusted proxy, inside `10.0.0.0/24`.
pub(super) const PROXY: &str = "10.0.0.5:41000";
/// A caller outside every trusted range.
const DIRECT: &str = "192.0.2.44:41000";

/// What the stub received, per RPC, and whether it refuses.
#[derive(Default)]
pub(super) struct Seen {
    pub(super) logins: Mutex<Vec<Option<String>>>,
    pub(super) enrols: Mutex<Vec<Option<String>>>,
    /// Answer `UNAUTHENTICATED` instead of minting.
    pub(super) refuse: std::sync::atomic::AtomicBool,
}

/// An `iam` that records each `source_addr` it is sent.
pub(super) struct RecordingIam(pub(super) Arc<Seen>);

impl RecordingIam {
    fn refusal(&self) -> Option<tonic::Status> {
        self.0
            .refuse
            .load(std::sync::atomic::Ordering::SeqCst)
            .then(|| tonic::Status::unauthenticated("refused by the stub"))
    }
}

macro_rules! recording_iam_service {
    ($($method:ident($req:ident) -> $resp:ident;)*) => {
        #[tonic::async_trait]
        impl IamService for RecordingIam {
            async fn login(
                &self,
                req: tonic::Request<LoginRequest>,
            ) -> Result<tonic::Response<LoginResponse>, tonic::Status> {
                self.0.logins.lock().unwrap().push(req.into_inner().source_addr);
                if let Some(status) = self.refusal() {
                    return Err(status);
                }
                Ok(tonic::Response::new(LoginResponse {
                    token: "the-stub-bearer".into(),
                    credential_id: "yadgar:credential:1".into(),
                    expires_at: None,
                }))
            }

            async fn redeem_enrolment(
                &self,
                req: tonic::Request<RedeemEnrolmentRequest>,
            ) -> Result<tonic::Response<RedeemEnrolmentResponse>, tonic::Status> {
                self.0.enrols.lock().unwrap().push(req.into_inner().source_addr);
                if let Some(status) = self.refusal() {
                    return Err(status);
                }
                Ok(tonic::Response::new(RedeemEnrolmentResponse {
                    token: "the-stub-bearer".into(),
                    credential_id: "yadgar:credential:1".into(),
                    username: "ada".into(),
                    expires_at: None,
                }))
            }

            $(
                async fn $method(
                    &self,
                    _: tonic::Request<crate::pb::yadgar::iam::v1::$req>,
                ) -> Result<tonic::Response<crate::pb::yadgar::iam::v1::$resp>, tonic::Status> {
                    Err(tonic::Status::unimplemented("not served by this stub"))
                }
            )*
        }
    };
}

recording_iam_service! {
    resolve_credential(ResolveCredentialRequest) -> ResolveCredentialResponse;
    issue_credential(IssueCredentialRequest) -> IssueCredentialResponse;
    revoke_credential(RevokeCredentialRequest) -> RevokeCredentialResponse;
    revoke_all_credentials(RevokeAllCredentialsRequest) -> RevokeAllCredentialsResponse;
    list_credentials(ListCredentialsRequest) -> ListCredentialsResponse;
    create_user(CreateUserRequest) -> CreateUserResponse;
    issue_enrolment(IssueEnrolmentRequest) -> IssueEnrolmentResponse;
    set_user_admin(SetUserAdminRequest) -> SetUserAdminResponse;
    set_rate_limit_override(SetRateLimitOverrideRequest) -> SetRateLimitOverrideResponse;
    add_team_member(AddTeamMemberRequest) -> AddTeamMemberResponse;
    sync_teams(SyncTeamsRequest) -> SyncTeamsResponse;
    remove_team_member(RemoveTeamMemberRequest) -> RemoveTeamMemberResponse;
    set_inherited_setting(SetInheritedSettingRequest) -> SetInheritedSettingResponse;
    lookup_user(LookupUserRequest) -> LookupUserResponse;
}

/// A gateway with `trust`, whose `iam` is a [`RecordingIam`].
pub(super) async fn gateway(trust: TrustBoundary) -> (Arc<AppState>, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    let served = Arc::clone(&seen);
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(IamServiceServer::new(RecordingIam(served)))
            .serve_with_incoming(incoming)
            .await
    });
    let iam = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    let mut state = state_with_upstreams(
        iam,
        tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
        std::time::Duration::from_secs(30),
    );
    Arc::get_mut(&mut state).expect("not shared yet").trust = trust;
    (state, seen)
}

/// AU1's values: one hop, trusted from `10.0.0.0/24` (and `fd00::/64`).
pub(super) fn au1() -> TrustBoundary {
    TrustBoundary::parse("1", "10.0.0.0/24,fd00::/64").expect("AU1's values parse")
}

/// A POST of `body` to `path` from `peer`, with `X-Forwarded-For: xff`.
pub(super) fn request(path: &str, peer: &str, xff: &str, body: &str) -> HttpRequest<Body> {
    let peer: SocketAddr = peer.parse().expect("a socket address");
    let mut req = HttpRequest::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json")
        .header("x-forwarded-for", xff)
        .body(Body::from(body.to_string()))
        .expect("request");
    req.extensions_mut().insert(ConnectInfo(peer));
    req
}

pub(super) const LOGIN: &str = r#"{"username":"ada","password":"p"}"#;
pub(super) const ENROL: &str = r#"{"secret":"s","password":"p"}"#;

/// Send `req` through the real router and return its status.
pub(super) async fn send(state: &Arc<AppState>, req: HttpRequest<Body>) -> StatusCode {
    router(Arc::clone(state))
        .oneshot(req)
        .await
        .expect("the router answers")
        .status()
}

/// The one `source_addr` the stub's login saw for `peer` and `xff`.
async fn login_source(trust: TrustBoundary, peer: &str, xff: &str) -> Option<String> {
    let (state, seen) = gateway(trust).await;
    let status = send(&state, request("/auth/login", peer, xff, LOGIN)).await;
    assert_eq!(status, StatusCode::OK, "the stub mints");
    let logins = seen.logins.lock().unwrap().clone();
    assert_eq!(logins.len(), 1, "iam is called once: {logins:?}");
    logins.into_iter().next().expect("one login")
}

/// Named test a, gateway to iam: the trusted entry, never the forged one.
#[tokio::test]
async fn a_login_through_the_trusted_proxy_sends_the_client() {
    let got = login_source(au1(), PROXY, &format!("{FORGED}, {CLIENT}")).await;
    assert_eq!(got, Some(CLIENT.to_string()));
}

/// A peer outside every trusted range: the header is not believed.
#[tokio::test]
async fn a_login_from_outside_the_ranges_sends_no_address() {
    assert_eq!(login_source(au1(), DIRECT, FORGED).await, None);
}

/// Named test b, gateway to iam: undeclared sends nothing, never `""`, never
/// the forged entry, never the peer.
#[tokio::test]
async fn an_undeclared_boundary_sends_no_address() {
    let undeclared = TrustBoundary::parse("", "").expect("both empty parse");
    assert_eq!(login_source(undeclared, PROXY, FORGED).await, None);
}

/// The IPv6 peer `fd00::5` in `fd00::/64`.
#[tokio::test]
async fn an_ipv6_login_through_the_trusted_proxy_sends_the_client() {
    let got = login_source(au1(), "[fd00::5]:41000", "2001:db8::7").await;
    assert_eq!(got, Some("2001:db8::7".to_string()));
}

/// `/auth/enrol` sends the same attributed address.
#[tokio::test]
async fn an_enrolment_through_the_trusted_proxy_sends_the_client() {
    let (state, seen) = gateway(au1()).await;
    let xff = format!("{FORGED}, {CLIENT}");
    let status = send(&state, request("/auth/enrol", PROXY, &xff, ENROL)).await;
    assert_eq!(status, StatusCode::OK, "the stub mints");
    assert_eq!(*seen.enrols.lock().unwrap(), vec![Some(CLIENT.to_string())]);
}

/// `/auth/enrol` from outside the ranges sends nothing.
#[tokio::test]
async fn an_enrolment_from_outside_the_ranges_sends_no_address() {
    let (state, seen) = gateway(au1()).await;
    let status = send(&state, request("/auth/enrol", DIRECT, FORGED, ENROL)).await;
    assert_eq!(status, StatusCode::OK, "the stub mints");
    assert_eq!(*seen.enrols.lock().unwrap(), vec![None]);
}

/// AQ6 = (a), ADR-1699: a login the gateway refuses itself never reaches iam.
#[tokio::test]
async fn a_login_the_gateway_refuses_itself_does_not_call_iam() {
    let (mut state, seen) = gateway(au1()).await;
    let one = Bucket {
        rate: 0.05,
        burst: 1.0,
    };
    let state_mut = Arc::get_mut(&mut state).expect("not shared yet");
    state_mut.credential_limits = CredentialLimits {
        attributed: one,
        unattributed: one,
    };
    // ONE replica, so the degraded floor is the bucket and not a fraction of it.
    state_mut.limiter = Limiter::new(
        "127.0.0.1:1",
        None,
        Limits::parse("task.write=600:600", "600:600").expect("the limits parse"),
        std::time::Duration::from_millis(200),
        1,
        None,
    )
    .expect("the limiter opens");
    let xff = format!("{FORGED}, {CLIENT}");
    for (body, want) in [
        ("{not json", StatusCode::BAD_REQUEST),
        (r#"{"username":"ada"}"#, StatusCode::BAD_REQUEST),
    ] {
        let fresh = gateway(au1()).await;
        let status = send(&fresh.0, request("/auth/login", PROXY, &xff, body)).await;
        assert_eq!(status, want, "{body}");
        assert!(fresh.1.logins.lock().unwrap().is_empty(), "{body}");
    }
    assert_eq!(
        send(&state, request("/auth/login", PROXY, &xff, LOGIN)).await,
        StatusCode::OK,
        "the first login spends the one token"
    );
    assert_eq!(
        send(&state, request("/auth/login", PROXY, &xff, LOGIN)).await,
        StatusCode::TOO_MANY_REQUESTS,
    );
    assert_eq!(seen.logins.lock().unwrap().len(), 1, "the 429 reached iam");
}
