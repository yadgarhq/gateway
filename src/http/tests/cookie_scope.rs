//! Web W2 (ADR-1716 (2), (3) and (4); ADR-1713 UQ6 and UQ8): the one cookie
//! reader, and the closed route set `COOKIE_ROUTES` it answers on, through the
//! real router against an `iam` stub that RECORDS every token it is asked to
//! resolve.
//!
//! **A FRESH STATE PER REQUEST WHERE TWO ANSWERS ARE COMPARED.** The credential
//! cache (D72) would answer the second request with the same token without
//! asking `iam`, and the comparison would then hide the call it is about.

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request as HttpRequest, StatusCode};
use tower::ServiceExt;

use super::state_with_upstreams;
use crate::http::session::{credential, COOKIE_ROUTES};
use crate::http::{router, AppState};
use crate::mcp;
use crate::pb::yadgar::iam::v1::iam_service_server::{IamService, IamServiceServer};
use crate::pb::yadgar::iam::v1::{
    Credential, ListCredentialsRequest, ListCredentialsResponse, ResolveCredentialRequest,
    ResolveCredentialResponse,
};

/// The cookie's token. Distinctive, so a search of every log line and record
/// for it cannot match anything else.
pub(super) const T: &str = "w2-cookie-token-7d3f0b";
/// The bearer's token, a different one.
const U: &str = "w2-bearer-token-91ac2e";
const ADMIN: &str = "yadgar:user:0192f0a0-0000-7000-8000-00000000ad31";
pub(super) const LIST: &str = "/admin/list-credentials";
pub(super) const LIST_BODY: &str =
    r#"{"user_id":"yadgar:user:0192f0a0-0000-7000-8000-00000000ad31"}"#;
const BOOTSTRAP_HEADER: &str = "x-yadgar-bootstrap-token";
const BOOTSTRAP_SECRET: &str = "w2-bootstrap-secret";

/// Every token `iam` was asked to resolve, in order.
#[derive(Default)]
pub(super) struct Seen(pub(super) Mutex<Vec<String>>);

struct RecordingIam(Arc<Seen>);

macro_rules! recording_iam_service {
    ($($method:ident($req:ident) -> $resp:ident;)*) => {
        #[tonic::async_trait]
        impl IamService for RecordingIam {
            async fn resolve_credential(
                &self,
                req: tonic::Request<ResolveCredentialRequest>,
            ) -> Result<tonic::Response<ResolveCredentialResponse>, tonic::Status> {
                self.0 .0.lock().unwrap().push(req.into_inner().token);
                Ok(tonic::Response::new(ResolveCredentialResponse {
                    user_id: ADMIN.into(),
                    is_admin: true,
                    valid_for_seconds: 300,
                    ..Default::default()
                }))
            }

            async fn list_credentials(
                &self,
                _: tonic::Request<ListCredentialsRequest>,
            ) -> Result<tonic::Response<ListCredentialsResponse>, tonic::Status> {
                Ok(tonic::Response::new(ListCredentialsResponse {
                    credentials: vec![Credential {
                        id: "yadgar:credential:1".into(),
                        label: "laptop".into(),
                        ..Default::default()
                    }],
                    next_page_token: String::new(),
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
    login(LoginRequest) -> LoginResponse;
    redeem_enrolment(RedeemEnrolmentRequest) -> RedeemEnrolmentResponse;
    issue_credential(IssueCredentialRequest) -> IssueCredentialResponse;
    revoke_credential(RevokeCredentialRequest) -> RevokeCredentialResponse;
    revoke_all_credentials(RevokeAllCredentialsRequest) -> RevokeAllCredentialsResponse;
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

/// A fresh gateway attesting through a [`RecordingIam`], with the bootstrap
/// token configured when `bootstrap` is set.
pub(super) async fn gateway(bootstrap: bool) -> (Arc<AppState>, Arc<Seen>) {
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
    if bootstrap {
        Arc::get_mut(&mut state).expect("not shared yet").bootstrap =
            crate::admin::BootstrapToken::from_secret(BOOTSTRAP_SECRET);
    }
    (state, seen)
}

/// One request. On `/` it carries the MCP headers a `tools/call` of
/// `find_tasks` needs, and an empty body there is replaced by [`mcp_body`].
pub(super) fn request(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> HttpRequest<Body> {
    let mut req = HttpRequest::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    let mut body = body.to_string();
    if path == "/" {
        req = req
            .header(mcp::headers::PROTOCOL_VERSION, mcp::PROTOCOL_VERSION)
            .header(mcp::headers::METHOD, "tools/call")
            .header(mcp::headers::NAME, "find_tasks")
            .header("x-yadgar-project", "acme/demo");
        if body.is_empty() {
            body = mcp_body();
        }
    }
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    req.body(Body::from(body)).expect("request")
}

/// A `tools/call` of `find_tasks` the base accepts far enough to attest.
fn mcp_body() -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                mcp::meta_keys::PROTOCOL_VERSION: mcp::PROTOCOL_VERSION,
                mcp::meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": "find_tasks",
            "arguments": {},
        }
    })
    .to_string()
}

/// Status and raw body, which is the answer a caller can compare.
pub(super) async fn send(state: &Arc<AppState>, req: HttpRequest<Body>) -> (StatusCode, String) {
    let resp = router(Arc::clone(state))
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    (status, String::from_utf8(bytes.to_vec()).expect("UTF-8"))
}

/// `request`'s answer on a fresh gateway, and the tokens `iam` was asked for.
async fn fresh(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> ((StatusCode, String), Vec<String>) {
    let (state, seen) = gateway(false).await;
    let got = send(&state, request(method, path, headers, body)).await;
    let asked = seen.0.lock().unwrap().clone();
    (got, asked)
}

pub(super) fn cookie(token: &str) -> String {
    format!("__Host-yadgar-session={token}")
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

pub(super) const SESSION: (&str, &str) = ("x-yadgar-session", "1");

/// Criteria 1 and 8: the cookie, in one field or in the second of two, gets
/// the bearer's answer, and `iam` resolves the cookie's token.
#[tokio::test]
async fn the_cookie_on_an_admin_route_gets_the_bearer_answer() {
    let b = bearer(T);
    let (base, asked) = fresh(Method::POST, LIST, &[("authorization", &b)], LIST_BODY).await;
    assert_eq!(base.0, StatusCode::OK, "{base:?}");
    assert_eq!(asked, vec![T.to_string()]);

    let c = cookie(T);
    let one = [("cookie", c.as_str()), SESSION];
    let split = [("cookie", "theme=dark"), ("cookie", c.as_str()), SESSION];
    let mixed = format!("theme=dark; {c}; lang=en");
    let inline = [("cookie", mixed.as_str()), SESSION];
    for headers in [&one[..], &split[..], &inline[..]] {
        let (got, asked) = fresh(Method::POST, LIST, headers, LIST_BODY).await;
        assert_eq!(got, base, "{headers:?}");
        assert_eq!(asked, vec![T.to_string()], "{headers:?}");
    }
}

/// Criteria 2 and 6: no header, a wrong header, two headers, the name without
/// its prefix, or two values of the cookie: 401, and no `iam` call.
#[tokio::test]
async fn a_cookie_without_the_header_or_with_a_bad_shape_is_401_before_iam() {
    let c = cookie(T);
    let other = cookie("w2-another-token");
    let twice = format!("{c}; {c}");
    let bare = format!("yadgar-session={T}");
    let lower = format!("__host-yadgar-session={T}");
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![("cookie", &c)],
        vec![("cookie", &c), ("x-yadgar-session", "0")],
        vec![("cookie", &c), SESSION, SESSION],
        vec![("cookie", &bare), SESSION],
        vec![("cookie", &lower), SESSION],
        vec![("cookie", &twice), SESSION],
        vec![("cookie", &c), ("cookie", &other), SESSION],
        vec![("cookie", "__Host-yadgar-session="), SESSION],
        vec![("cookie", "__Host-yadgar-session=a,b"), SESSION],
        vec![("cookie", "__Host-yadgar-session=\"w2\""), SESSION],
    ];
    for headers in cases {
        let (got, asked) = fresh(Method::POST, LIST, &headers, LIST_BODY).await;
        assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{headers:?}: {got:?}");
        assert!(asked.is_empty(), "{headers:?}: iam was asked {asked:?}");
    }
}

/// Criterion 3: an `Authorization` header wins, even a malformed one.
#[tokio::test]
async fn a_bearer_beats_the_cookie() {
    let c = cookie(T);
    let b = bearer(U);
    let (got, asked) = fresh(
        Method::POST,
        LIST,
        &[("authorization", &b), ("cookie", &c), SESSION],
        LIST_BODY,
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{got:?}");
    assert_eq!(asked, vec![U.to_string()]);

    let (got, asked) = fresh(
        Method::POST,
        LIST,
        &[("authorization", "Basic abc"), ("cookie", &c), SESSION],
        LIST_BODY,
    )
    .await;
    assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{got:?}");
    assert!(asked.is_empty(), "the cookie stood in for a bad bearer");
}

/// Criterion 4: `/` answers the cookie as it answers no credential.
#[tokio::test]
async fn mcp_refuses_the_cookie() {
    let c = cookie(T);
    let b = bearer(T);
    let (base, none) = fresh(Method::POST, "/", &[], "").await;
    let (got, asked) = fresh(Method::POST, "/", &[("cookie", &c), SESSION], "").await;
    assert_eq!(got, base);
    assert!(none.is_empty() && asked.is_empty(), "{asked:?}");
    let (served, asked) = fresh(Method::POST, "/", &[("authorization", &b)], "").await;
    assert_ne!(served, base, "the control request never attested");
    assert_eq!(asked, vec![T.to_string()]);
}

/// Criterion 5: whoami answers the cookie with the stub user's id.
#[tokio::test]
async fn whoami_answers_the_cookie() {
    let c = cookie(T);
    let (got, asked) = fresh(Method::GET, "/auth/whoami", &[("cookie", &c), SESSION], "").await;
    assert_eq!(got.0, StatusCode::OK, "{got:?}");
    let body: serde_json::Value = serde_json::from_str(&got.1).expect("JSON");
    assert_eq!(body["user_id"], ADMIN);
    assert_eq!(asked, vec![T.to_string()]);
}

/// Every path the router serves at the base, plus `/auth/logout`, with its
/// method and a body the route accepts far enough to attest. axum 0.8.9 lists
/// no routes, so the list is written out from `src/http.rs`'s `router` and the
/// `routes()` of every module it merges.
const PATHS: [(&str, &str); 19] = [
    ("/", ""),
    (
        "/auth/login",
        r#"{"username":"ada","password":"p","label":"l"}"#,
    ),
    ("/auth/enrol", r#"{"enrolment":"e","password":"p"}"#),
    ("/auth/whoami", ""),
    ("/auth/logout", ""),
    (
        "/admin/create-user",
        r#"{"external_id":"e","display_name":"d"}"#,
    ),
    ("/admin/issue-enrolment", LIST_BODY),
    ("/admin/revoke-credentials", LIST_BODY),
    ("/admin/list-credentials", LIST_BODY),
    (
        "/admin/revoke-credential",
        r#"{"user_id":"yadgar:user:0192f0a0-0000-7000-8000-00000000ad31","credential_id":"yadgar:credential:0192f0a0-0000-7000-8000-000000000001"}"#,
    ),
    ("/admin/list-tags", "{}"),
    ("/admin/promote-tag", r#"{"tag":"t"}"#),
    ("/admin/alias-tag", r#"{"tag":"t","to":"u"}"#),
    ("/admin/retire-tag", r#"{"tag":"t"}"#),
    ("/admin/auth-events", "{}"),
    ("/project/create", r#"{"name":"local/p"}"#),
    ("/project/rename", r#"{"name":"local/p","to":"local/q"}"#),
    ("/project/archive", r#"{"name":"local/p"}"#),
    ("/project/unarchive", r#"{"name":"local/p"}"#),
];

fn method(path: &str) -> Method {
    if path == "/auth/whoami" {
        Method::GET
    } else {
        Method::POST
    }
}

/// Criterion 7, the router half: `iam` is asked to resolve the cookie on
/// exactly the `COOKIE_ROUTES` members. The bearer control shows each refused
/// route reaches attestation, so its zero is the reader's and not a 400's.
#[tokio::test]
async fn iam_resolves_the_cookie_on_exactly_the_cookie_routes() {
    let c = cookie(T);
    let b = bearer(T);
    let mut resolved = Vec::new();
    for (path, body) in PATHS {
        let (_, asked) = fresh(method(path), path, &[("cookie", &c), SESSION], body).await;
        if !asked.is_empty() {
            assert_eq!(asked, vec![T.to_string()], "{path}");
            resolved.push(path);
        }
        if !path.starts_with("/auth/") || path == "/auth/whoami" {
            let (got, asked) = fresh(method(path), path, &[("authorization", &b)], body).await;
            assert_eq!(asked, vec![T.to_string()], "{path} never attests: {got:?}");
        }
    }
    let want: Vec<&str> = PATHS
        .iter()
        .map(|(p, _)| *p)
        .filter(|p| *p == "/auth/whoami" || p.starts_with("/admin/"))
        .collect();
    assert_eq!(resolved, want);
}

/// Criterion 7, the unit half: the reader answers nothing outside the set,
/// with a well-formed cookie and the header.
#[test]
fn the_reader_answers_nothing_outside_the_cookie_routes() {
    assert_eq!(COOKIE_ROUTES, ["/auth/whoami", "/admin/"]);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", cookie(T).parse().unwrap());
    headers.insert("x-yadgar-session", "1".parse().unwrap());
    for path in [
        "/",
        "/auth/login",
        "/auth/logout",
        "/auth/enrol",
        "/admin",
        "/project/create",
        "/auth/whoami/x",
        "/x/admin/y",
    ] {
        assert_eq!(credential(&headers, path), None, "{path}");
    }
    for path in ["/auth/whoami", "/admin/list-credentials"] {
        assert_eq!(
            credential(&headers, path).as_deref(),
            Some(bearer(T).as_str()),
            "{path}"
        );
    }
}

/// Criterion 7, the source half: only `session.rs` and the tests name the
/// cookie or its header.
#[test]
fn only_the_session_module_and_the_tests_name_the_cookie() {
    fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("read src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, hits);
            } else if std::fs::read_to_string(&path).is_ok_and(|s| s.contains("yadgar-session")) {
                hits.push(path.display().to_string());
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    walk(&src, &mut hits);
    assert!(!hits.is_empty());
    for hit in hits {
        let rel = hit.strip_prefix(src.to_str().unwrap()).unwrap();
        assert!(
            rel == "/http/session.rs" || rel.contains("/tests/") || rel.ends_with("/tests.rs"),
            "{rel} names the cookie or its header"
        );
    }
}

/// Criterion 9: the bootstrap header with a cookie is the bootstrap header
/// alone, on every `/admin/*` route, and `iam` resolves nothing.
#[tokio::test]
async fn the_bootstrap_path_ignores_the_cookie() {
    let c = cookie(T);
    for (path, body) in PATHS.iter().filter(|(p, _)| p.starts_with("/admin/")) {
        let alone = [(BOOTSTRAP_HEADER, BOOTSTRAP_SECRET)];
        let with = [
            (BOOTSTRAP_HEADER, BOOTSTRAP_SECRET),
            ("cookie", &c),
            SESSION,
        ];
        let (state, seen) = gateway(true).await;
        let base = send(&state, request(Method::POST, path, &alone, body)).await;
        let (state, seen_with) = gateway(true).await;
        let got = send(&state, request(Method::POST, path, &with, body)).await;
        assert_eq!(got, base, "{path}");
        assert!(seen.0.lock().unwrap().is_empty(), "{path}");
        assert!(seen_with.0.lock().unwrap().is_empty(), "{path}");
    }
}
