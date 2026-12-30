//! Web W1 (ADR-1716 (1) and (5); ADR-1713 UQ5, UQ7 and UQ8): the session
//! opt-in on `POST /auth/login` and `POST /auth/logout`, through the real
//! router, against an `iam` stub that answers `Login`.
//!
//! **BASE-RELATIVE.** Every "as the base" criterion is checked by sending the
//! same request without the opt-in to the same router and comparing the two
//! answers, so a change to the base path that both share cannot pass as a W1
//! property.
//!
//! **A PEER ONLY WHERE A BUCKET IS THE SUBJECT.** `oneshot` supplies no
//! `ConnectInfo`, so `guard` finds no key and spends nothing. The throttle
//! test inserts one; the rest do not need it.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request as HttpRequest, StatusCode};
use axum::response::IntoResponse;
use serde_json::Value;
use tower::ServiceExt;

use super::state_with_upstreams;
use crate::http::{router, AppState, CredentialLimits};
use crate::limit::{Bucket, Limiter, Limits};
use crate::pb::yadgar::iam::v1::iam_service_server::{IamService, IamServiceServer};
use crate::pb::yadgar::iam::v1::{LoginRequest, LoginResponse};

/// What the stub mints. Distinctive, so a search of every log line and record
/// for it cannot match anything else.
const TOKEN: &str = "w1-stub-token-5c1e9a";

/// The exact cookie a session login sets (plan, Security; ADR-1716 (1)).
const SET: &str =
    "__Host-yadgar-session=w1-stub-token-5c1e9a; HttpOnly; Secure; SameSite=Strict; Path=/";

/// The exact cookie logout sets (plan, the HTTP contract).
const CLEAR: &str = "__Host-yadgar-session=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/";

/// The browser origin the state allows.
const OURS: &str = "https://yadgar.example";

/// What the stub received, and how it answers.
#[derive(Default)]
struct Seen {
    logins: Mutex<Vec<LoginRequest>>,
    /// Every RPC that is not `Login`. Logout must make none.
    others: AtomicUsize,
    refuse: AtomicBool,
    expires_at: Mutex<Option<prost_types::Timestamp>>,
}

struct SessionIam(Arc<Seen>);

macro_rules! session_iam_service {
    ($($method:ident($req:ident) -> $resp:ident;)*) => {
        #[tonic::async_trait]
        impl IamService for SessionIam {
            async fn login(
                &self,
                req: tonic::Request<LoginRequest>,
            ) -> Result<tonic::Response<LoginResponse>, tonic::Status> {
                self.0.logins.lock().unwrap().push(req.into_inner());
                if self.0.refuse.load(Ordering::SeqCst) {
                    return Err(tonic::Status::unauthenticated("refused by the stub"));
                }
                Ok(tonic::Response::new(LoginResponse {
                    token: TOKEN.into(),
                    credential_id: "yadgar:credential:1".into(),
                    expires_at: *self.0.expires_at.lock().unwrap(),
                }))
            }

            $(
                async fn $method(
                    &self,
                    _: tonic::Request<crate::pb::yadgar::iam::v1::$req>,
                ) -> Result<tonic::Response<crate::pb::yadgar::iam::v1::$resp>, tonic::Status> {
                    self.0.others.fetch_add(1, Ordering::SeqCst);
                    Err(tonic::Status::unimplemented("not served by this stub"))
                }
            )*
        }
    };
}

session_iam_service! {
    resolve_credential(ResolveCredentialRequest) -> ResolveCredentialResponse;
    redeem_enrolment(RedeemEnrolmentRequest) -> RedeemEnrolmentResponse;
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

/// A gateway whose `iam` is a [`SessionIam`], allowing the origin [`OURS`].
async fn gateway() -> (Arc<AppState>, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    let served = Arc::clone(&seen);
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(IamServiceServer::new(SessionIam(served)))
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
    Arc::get_mut(&mut state)
        .expect("not shared yet")
        .allowed_origins = vec![OURS.to_string()];
    (state, seen)
}

/// One request. `headers` are added as given, in order.
fn request(method: Method, path: &str, headers: &[(&str, &str)], body: &str) -> HttpRequest<Body> {
    let mut req = HttpRequest::builder().method(method).uri(path);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    req.body(Body::from(body.to_string())).expect("request")
}

/// A login POST, with `X-Yadgar-Session: 1` when `header` is set.
fn login(body: &str, header: bool) -> HttpRequest<Body> {
    let mut headers = vec![("content-type", "application/json")];
    if header {
        headers.push(("x-yadgar-session", "1"));
    }
    request(Method::POST, "/auth/login", &headers, body)
}

/// One answer: status, headers and the body as text.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Answer {
    /// Every `Set-Cookie` field, as text.
    fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().expect("a readable Set-Cookie").to_string())
            .collect()
    }
}

async fn send(state: &Arc<AppState>, req: HttpRequest<Body>) -> Answer {
    let resp = router(Arc::clone(state))
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    Answer {
        status,
        headers,
        body: String::from_utf8(bytes.to_vec()).expect("a UTF-8 body"),
    }
}

const PLAIN: &str = r#"{"username":"ada","password":"p","label":"web session"}"#;
const SESSION: &str = r#"{"username":"ada","password":"p","label":"web session","session":true}"#;

fn an_expiry() -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: 1_798_675_200,
        nanos: 0,
    }
}

/// Criterion 1: no `session` key is the base's answer byte for byte, and no
/// cookie, with or without the header.
#[tokio::test]
async fn a_login_without_the_key_is_the_base_answer_and_sets_no_cookie() {
    let (state, _) = gateway().await;
    for header in [false, true] {
        let got = send(&state, login(PLAIN, header)).await;
        assert_eq!(got.status, StatusCode::OK, "header {header}");
        assert_eq!(got.body, format!(r#"{{"token":"{TOKEN}"}}"#));
        assert!(
            got.cookies().is_empty(),
            "header {header}: {:?}",
            got.headers
        );
        assert_eq!(
            got.headers.get(axum::http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
    }
}

/// Criteria 2 and 9: the opt-in sets exactly the cookie, and the body keeps
/// `expires_at` exactly when the stub set it and never carries `token`.
#[tokio::test]
async fn a_session_login_sets_exactly_the_cookie_and_keeps_the_token_out_of_the_body() {
    for expiry in [Some(an_expiry()), None] {
        let (state, seen) = gateway().await;
        *seen.expires_at.lock().unwrap() = expiry;
        let base = send(&state, login(PLAIN, false)).await;
        let got = send(&state, login(SESSION, true)).await;

        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.cookies(), vec![SET.to_string()], "{expiry:?}");
        let attributes: Vec<&str> = SET.split("; ").skip(1).collect();
        assert_eq!(
            attributes,
            ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"]
        );

        let body: Value = serde_json::from_str(&got.body).expect("a JSON body");
        let fields = body.as_object().expect("an object");
        assert!(!fields.contains_key("token"), "{}", got.body);
        assert!(!got.body.contains(TOKEN), "{}", got.body);
        let base: Value = serde_json::from_str(&base.body).expect("the base parses");
        match expiry {
            Some(_) => {
                assert_eq!(fields.len(), 1, "{}", got.body);
                assert!(base.get("expires_at").is_some(), "the base carries it");
                assert_eq!(body.get("expires_at"), base.get("expires_at"));
            }
            // Criterion 9: no expiry is `{}`.
            None => assert_eq!(got.body, "{}"),
        }
    }
}

/// Criterion 3: any other value of the key, or `true` without the header,
/// is a 400 and `iam` sees no `Login`.
#[tokio::test]
async fn a_bad_session_value_or_a_missing_header_is_a_400_before_iam() {
    let base = r#""username":"ada","password":"p""#;
    let mut cases: Vec<(String, Vec<(&str, &str)>)> = ["false", r#""true""#, "1", "null", "{}"]
        .into_iter()
        .map(|v| {
            (
                format!("{{{base},\"session\":{v}}}"),
                vec![("x-yadgar-session", "1")],
            )
        })
        .collect();
    let session = format!("{{{base},\"session\":true}}");
    for header in [
        vec![],
        vec![("x-yadgar-session", "0")],
        vec![("x-yadgar-session", "true")],
    ] {
        cases.push((session.clone(), header));
    }
    for (body, extra) in cases {
        let (state, seen) = gateway().await;
        let mut headers = vec![("content-type", "application/json")];
        headers.extend(extra.iter().copied());
        let got = send(
            &state,
            request(Method::POST, "/auth/login", &headers, &body),
        )
        .await;
        assert_eq!(got.status, StatusCode::BAD_REQUEST, "{body} {extra:?}");
        assert!(got.cookies().is_empty(), "{body} {extra:?}");
        assert!(seen.logins.lock().unwrap().is_empty(), "{body} {extra:?}");
    }
}

/// Criterion 4: wrong credentials under the opt-in are the base's refusal,
/// byte for byte, and set no cookie.
#[tokio::test]
async fn a_refused_session_login_is_the_base_refusal_and_sets_no_cookie() {
    let (state, seen) = gateway().await;
    seen.refuse.store(true, Ordering::SeqCst);
    let base = send(&state, login(PLAIN, false)).await;
    let got = send(&state, login(SESSION, true)).await;
    assert_eq!(got.status, StatusCode::UNAUTHORIZED);
    assert_eq!(got.status, base.status);
    assert_eq!(got.body, base.body);
    assert_eq!(got.headers, base.headers);
    assert!(got.cookies().is_empty());
    assert_eq!(seen.logins.lock().unwrap().len(), 2, "both reached iam");
}

/// Criterion 5, first half: the request's `label` reaches `iam` unchanged.
#[tokio::test]
async fn a_session_login_sends_the_requests_label() {
    let (state, seen) = gateway().await;
    let got = send(&state, login(SESSION, true)).await;
    assert_eq!(got.status, StatusCode::OK);
    let logins = seen.logins.lock().unwrap();
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].label, "web session");
    assert_eq!(logins[0].username, "ada");
}

/// Criterion 6: logout with the header answers 204 and clears the cookie,
/// with or without one, and calls `iam` for nothing.
#[tokio::test]
async fn logout_clears_the_cookie_with_or_without_one_and_calls_no_iam() {
    let cookie = format!("__Host-yadgar-session={TOKEN}");
    for (headers, body) in [
        (vec![("x-yadgar-session", "1")], ""),
        (
            vec![("x-yadgar-session", "1"), ("cookie", cookie.as_str())],
            "",
        ),
        (
            vec![
                ("x-yadgar-session", "1"),
                ("content-type", "application/json"),
            ],
            "{}",
        ),
    ] {
        let (state, seen) = gateway().await;
        let got = send(
            &state,
            request(Method::POST, "/auth/logout", &headers, body),
        )
        .await;
        assert_eq!(got.status, StatusCode::NO_CONTENT, "{headers:?}");
        assert_eq!(got.cookies(), vec![CLEAR.to_string()], "{headers:?}");
        assert!(got.body.is_empty(), "{headers:?}: {}", got.body);
        assert!(seen.logins.lock().unwrap().is_empty());
        assert_eq!(seen.others.load(Ordering::SeqCst), 0, "{headers:?}");
    }
}

/// Criterion 7: no header is a 400 that clears nothing; a foreign origin is
/// what `guard` answers at the base; `GET` is a 405.
#[tokio::test]
async fn logout_refuses_no_header_a_foreign_origin_and_get() {
    let (state, _) = gateway().await;
    for headers in [vec![], vec![("x-yadgar-session", "0")]] {
        let got = send(&state, request(Method::POST, "/auth/logout", &headers, "")).await;
        assert_eq!(got.status, StatusCode::BAD_REQUEST, "{headers:?}");
        assert!(got.cookies().is_empty(), "{headers:?}");
    }

    let foreign = [
        ("x-yadgar-session", "1"),
        ("origin", "https://elsewhere.example"),
    ];
    let got = send(&state, request(Method::POST, "/auth/logout", &foreign, "")).await;
    // `guard`'s refusal at the base, read from a route that already had it.
    let base = send(
        &state,
        request(Method::POST, "/auth/login", &foreign, PLAIN),
    )
    .await;
    assert_eq!(got.status, StatusCode::FORBIDDEN);
    assert_eq!((got.status, &got.body), (base.status, &base.body));
    assert!(got.cookies().is_empty());

    let ours = [("x-yadgar-session", "1"), ("origin", OURS)];
    let got = send(&state, request(Method::POST, "/auth/logout", &ours, "")).await;
    assert_eq!(
        got.status,
        StatusCode::NO_CONTENT,
        "the allowed origin passes"
    );

    let got = send(&state, request(Method::GET, "/auth/logout", &ours, "")).await;
    assert_eq!(got.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(got.cookies().is_empty());
}

/// Criterion 8: logout spends `credential_limits` under its own label. One
/// token in `credential_limits` and a generous `admin_limits`: the second
/// logout is a 429, and a login from the same address still passes.
#[tokio::test]
async fn logout_spends_its_own_credential_bucket() {
    let (mut state, _) = gateway().await;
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
    let peer: SocketAddr = "192.0.2.44:41000".parse().expect("a socket address");
    let from_peer = |mut req: HttpRequest<Body>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        req
    };
    let logout = || {
        from_peer(request(
            Method::POST,
            "/auth/logout",
            &[("x-yadgar-session", "1")],
            "",
        ))
    };

    assert_eq!(send(&state, logout()).await.status, StatusCode::NO_CONTENT);
    let throttled = send(&state, logout()).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.cookies().is_empty());
    assert_eq!(
        send(&state, from_peer(login(PLAIN, false))).await.status,
        StatusCode::OK,
        "logout spent login's bucket"
    );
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

/// Criterion 5, second half, and the telemetry boundary for the token: a
/// session login's record carries no payload, as the base's does not, and
/// the token reaches the cookie and no log line or record. Logout writes its
/// own record. Current-thread, so the thread-local captures see every call.
#[tokio::test(flavor = "current_thread")]
async fn the_session_token_reaches_the_cookie_and_no_event_or_record() {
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
    tracing::callsite::rebuild_interest_cache();

    let (state, seen) = gateway().await;
    *seen.expires_at.lock().unwrap() = Some(an_expiry());
    let got = send(&state, login(SESSION, true)).await;
    assert_eq!(got.cookies(), vec![SET.to_string()]);
    let cookie = format!("__Host-yadgar-session={TOKEN}");
    let out = request(
        Method::POST,
        "/auth/logout",
        &[("x-yadgar-session", "1"), ("cookie", cookie.as_str())],
        "",
    );
    assert_eq!(send(&state, out).await.status, StatusCode::NO_CONTENT);

    let logs = String::from_utf8(captured.0.lock().expect("log buffer").clone()).expect("utf8");
    assert!(
        !logs.contains(TOKEN),
        "the token reached a log line: {logs}"
    );
    let records = records.0.lock().expect("record buffer").clone();
    let joined = records.join("\n");
    assert!(
        !joined.contains(TOKEN),
        "the token reached a record: {joined}"
    );
    let of = |tool: &str| -> Vec<Value> {
        records
            .iter()
            .map(|r| serde_json::from_str::<Value>(r).expect("a JSON record"))
            .filter(|r| r["tool"] == tool)
            .collect()
    };
    let logins = of("auth/login");
    assert_eq!(logins.len(), 1, "{joined}");
    assert_eq!(logins[0]["outcome"], "OK");
    assert_eq!(logins[0]["words_returned"], 0, "a payload was recorded");
    assert!(logins[0].get("tokens_estimated").is_none(), "{joined}");
    let logouts = of("auth/logout");
    assert_eq!(logouts.len(), 1, "{joined}");
    assert_eq!(logouts[0]["outcome"], "OK");
}

/// A token that cannot be a cookie value is refused, never set: a `;` in it
/// would end the value and start an attribute. The refusal is the opaque
/// login failure and carries no cookie.
#[test]
fn a_token_that_cannot_be_a_cookie_value_is_refused_and_never_set() {
    use crate::http::session::{answer, cookie_octets};
    assert!(cookie_octets(TOKEN));
    for bad in ["", "a;Domain=evil", "a b", "a\"b", "a,b", "a\\b", "a\u{e9}"] {
        assert!(!cookie_octets(bad), "{bad:?}");
    }
    let asked = serde_json::json!({ "session": true });
    let ok = || (StatusCode::OK, "{}").into_response();
    let (refused, status) = answer(&asked, "a;Domain=evil", ok());
    assert_eq!(status, "INTERNAL");
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .is_none());
    let (set, status) = answer(&asked, TOKEN, ok());
    assert_eq!((set.status(), status), (StatusCode::OK, "OK"));
    assert_eq!(
        set.headers().get(axum::http::header::SET_COOKIE).unwrap(),
        SET
    );
}
