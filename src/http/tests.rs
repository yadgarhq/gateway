//! Tests for [`super`], driving the real [`router`] in process.
//!
//! **`http.rs` had no tests at all**, so every status code this file decides —
//! 405 on the wrong method, 202 on a notification, 400 on malformed JSON, 403 on
//! a bad Origin, 401 on a failed attestation — was asserted nowhere. `oneshot`
//! against `router()` exercises the routing, the body limit layer and the
//! handler together, which is the seam a caller actually meets.

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request as HttpRequest, StatusCode};
use serde_json::json;
use tonic::transport::Channel;
use tower::ServiceExt;

// `http.rs` is a directory module now, so the items these tests drive live in
// its submodules. The GLOBS are what keep every test body below unchanged: this
// is the only edit the split made to this file.
use super::answer::*;
use super::authority::*;
use super::dispatch::*;
use super::*;
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};

/// State whose upstream is never reachable, and never reached.
///
/// `connect_lazy` builds a `Channel` without a server behind it: none of the
/// paths asserted here gets as far as an RPC, and one that did would fail loudly
/// rather than quietly passing.
///
/// **The limiter points at nothing either, and that is deliberate rather than
/// convenient.** Every `tools/call` in this file therefore takes D74's degraded
/// path, so these tests assert the property that path exists for: an unreachable
/// shared cache must not change any status code this file decides. A limiter that
/// failed closed would turn most of them into 429 and this suite would say so.
///
/// **A FRESH limiter per call, which the degraded floor makes load-bearing.**
/// While the cache is unreachable each replica holds callers to
/// `rate / maxReplicas` in process, so a shared limiter would let the second
/// `tools/call` in this file be refused by the first one's spending — and the
/// status codes asserted here would depend on test order. One limiter per state
/// is one floor per test.
/// The org rows every harness call may claim, loaded.
pub(super) fn harness_registry() -> crate::project::Registry {
    crate::project::Registry::loaded_with(HARNESS_PROJECTS.iter().map(|p| (*p).to_string()))
}

/// The names this file's calls send in `x-yadgar-project`.
pub(super) const HARNESS_PROJECTS: [&str; 4] = [
    "acme",
    "acme/demo",
    "acme/sentinel-project",
    "yadgarhq/docs",
];

fn state(allowed_origins: Vec<String>) -> Arc<AppState> {
    state_with(Attestation::TrustedHeaders, allowed_origins)
}

/// The same state, under a chosen identity source.
///
/// A SEAM, because the two sources answer the same request differently and the
/// difference is the property worth asserting. `state` is the development one and
/// every test above it uses that; the tests that compare the two reach for this.
fn state_with(attestation: Attestation, allowed_origins: Vec<String>) -> Arc<AppState> {
    Arc::new(AppState {
        attestation,
        task: crate::upstream::TaskUpstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(1),
        ),
        iam: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        tag: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        memory: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        wiki: None,
        agent_prompt: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        audit: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        adr: None,
        recall: None,
        queue: None,
        block: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        // ONE CACHE PER STATE, for the same reason there is one limiter per state:
        // a shared one would make what a test observes depend on which test ran
        // first, which is the failure the comment above describes.
        credentials: crate::attest::Credentials::new(std::time::Duration::from_secs(30)),
        limiter: crate::limit::Limiter::new(
            // Nothing listens on port 1, and the refusal is immediate.
            "127.0.0.1:1",
            None,
            crate::limit::Limits::parse("task.write=1:1", "1:1").expect("the limits parse"),
            std::time::Duration::from_millis(200),
            6,
            None,
        )
        .expect("the limiter opens"),
        allowed_origins,
        // UNDECLARED, which is the shipped default and therefore the state these
        // tests should exercise. It refuses to attribute an address; combined
        // with `oneshot` supplying no `ConnectInfo` at all, every request here
        // resolves to `Source::Unknown` and spends no credential token — so the
        // status codes below stay the ones these tests were written to assert.
        // The throttle has its own state, in `credential_throttle.rs`.
        trust: crate::source::TrustBoundary::Undeclared,
        credential_limits: unlimited_credentials(),
        admin_limits: unlimited_credentials(),
        // DISABLED, which is the state the route ships in until the chart mounts
        // the Secret — and therefore the state most of this file should exercise.
        // `state_bootstrapped` is what the tests about a CONFIGURED token reach
        // for.
        bootstrap: crate::admin::BootstrapToken::disabled(),
        pre_minted_ids: crate::admin::PreMintedIds::Admitted,
        // THE SHIPPED VALUE, and not the one the poll-interval test asserts
        // against — `tools_list_reports_the_gateways_chosen_poll_interval`
        // overrides this field on its own state rather than reusing this
        // default, precisely so this number is never the thing that test
        // proves.
        tools_poll_interval: std::time::Duration::from_secs(600),
        // NAME RESOLUTION IS ALWAYS ENFORCED (OQ2), so the harness loads the
        // org rows its calls claim. Each resolves to the id
        // `yadgar:project:<name>` (`Loaded::from_paths`).
        projects: std::sync::Arc::new(crate::project::Validator::new(
            harness_registry(),
            crate::upstream::Upstream::new(
                tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
                std::time::Duration::from_secs(30),
            ),
        )),
        broadcast: crate::registry_broadcast::Broadcast::disabled(),
    })
}

/// The same state, holding a configured bootstrap token.
///
/// **A SEPARATE CONSTRUCTOR RATHER THAN A PARAMETER ON `state_with`**, so that
/// every test written before this one keeps the DISABLED token and none of them
/// silently acquires a configured one. The absent-secret rule (§7.2) is asserted
/// against the default; the exclusions are asserted against this.
fn state_bootstrapped(token: &str) -> Arc<AppState> {
    let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
    Arc::get_mut(&mut state)
        .expect("the state is not shared yet")
        .bootstrap = crate::admin::BootstrapToken::from_secret(token);
    state
}

/// Credential buckets wide enough not to interfere.
///
/// Every test in this file drives `router` through `oneshot`, which supplies no
/// peer address, so the guard finds no key and spends nothing regardless. These
/// values exist so a future test that DOES supply one is not silently throttled
/// by a number nobody chose for it.
fn unlimited_credentials() -> CredentialLimits {
    CredentialLimits {
        attributed: crate::limit::Bucket {
            rate: 600.0,
            burst: 600.0,
        },
        unattributed: crate::limit::Bucket {
            rate: 600.0,
            burst: 600.0,
        },
    }
}

fn envelope(method: &str, id: Option<i64>) -> Value {
    let mut v = json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            }
        }
    });
    if let Some(id) = id {
        v["id"] = json!(id);
    }
    v
}

/// A POST carrying the protocol-version header the cross-check requires.
fn post() -> axum::http::request::Builder {
    HttpRequest::builder()
        .method(Method::POST)
        .uri("/")
        .header("content-type", "application/json")
        .header(headers::PROTOCOL_VERSION, PROTOCOL_VERSION)
}

async fn send(state: Arc<AppState>, req: HttpRequest<Body>) -> (StatusCode, Value) {
    let resp = router(state)
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

/// POST one MCP envelope and read the answer.
async fn rpc(method: &str, id: Option<i64>) -> (StatusCode, Value) {
    let req = post()
        .body(Body::from(envelope(method, id).to_string()))
        .expect("request");
    send(state(Vec::new()), req).await
}

// ---------------------------------------------------------------------------
// The method surface.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn only_post_is_answered() {
    // There is no GET stream in this revision, so there is nothing for a GET to
    // do. MUTATION THIS CATCHES: dropping `.fallback(method_not_allowed)`, which
    // turns these into 404 — a status that says the endpoint is not there, when
    // it is.
    for method in [Method::GET, Method::DELETE, Method::PUT] {
        let req = HttpRequest::builder()
            .method(method.clone())
            .uri("/")
            .body(Body::empty())
            .expect("request");
        let (status, _) = send(state(Vec::new()), req).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} must be 405"
        );
    }
}

#[tokio::test]
async fn a_notification_is_accepted_with_no_body() {
    // A notification has no `id`, and JSON-RPC says it takes no response.
    // MUTATION THIS CATCHES: answering one with a result — a client that sent a
    // notification is not reading, so the reply is at best ignored and at worst
    // correlated against an id that was never issued.
    let req = post()
        .body(Body::from(envelope("tools/list", None).to_string()))
        .expect("request");
    let resp = router(state(Vec::new()))
        .oneshot(req)
        .await
        .expect("the router answers");
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    assert!(bytes.is_empty(), "a notification takes no response body");
}

#[tokio::test]
async fn an_unknown_method_is_a_json_rpc_error_and_not_an_http_one() {
    // 200 with `-32601` in the body, deliberately. The HTTP request succeeded;
    // it is the JSON-RPC method that does not exist, and returning 404 would tell
    // a client its transport was wrong.
    let (status, body) = rpc("tools/summon", Some(7)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], codes::METHOD_NOT_FOUND);
    assert_eq!(body["id"], 7);
}

#[tokio::test]
async fn malformed_json_is_a_parse_error_and_400() {
    // The other direction: the body never became a request, so there is no id to
    // answer under and the HTTP status must say the request was bad.
    let req = post()
        .body(Body::from("{not json at all"))
        .expect("request");
    let (status, body) = send(state(Vec::new()), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], codes::PARSE_ERROR);
    assert_eq!(body["id"], Value::Null);
}

#[tokio::test]
async fn the_two_measured_methods_answer_two_hundred() {
    for method in ["tools/list", "server/discover"] {
        let (status, body) = rpc(method, Some(1)).await;
        assert_eq!(status, StatusCode::OK, "{method}");
        assert_eq!(body["result"]["resultType"], "complete", "{method}");
    }
}

// ---------------------------------------------------------------------------
// Attestation, at the HTTP boundary.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_call_without_an_identity_header_is_refused_with_401() {
    // Under TrustedHeaders the identity IS the header, so an absent one is a
    // missing credential rather than an empty user — the distinction
    // `AttestError::MissingIdentity` exists to keep.
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": "find_tasks",
            "arguments": {},
        }
    });
    let req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, "find_tasks")
        .body(Body::from(body.to_string()))
        .expect("request");

    let (status, answer) = send(state(Vec::new()), req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer["error"]["code"], codes::INVALID_REQUEST);
}

// ---------------------------------------------------------------------------
// Origin (DNS rebinding).
// ---------------------------------------------------------------------------

async fn origin_status(allowed: Vec<String>, origin: Option<&[u8]>) -> StatusCode {
    let mut req = post();
    if let Some(bytes) = origin {
        req = req.header(
            axum::http::header::ORIGIN,
            axum::http::HeaderValue::from_bytes(bytes).expect("a header value"),
        );
    }
    let req = req
        .body(Body::from(envelope("tools/list", Some(1)).to_string()))
        .expect("request");
    send(state(allowed), req).await.0
}

#[tokio::test]
async fn an_origin_that_cannot_be_read_is_forbidden() {
    // MUTATION THIS CATCHES — and the bug this test was written for:
    // `.and_then(|v| v.to_str().ok())`, which turned a header of non-ASCII bytes
    // into `None` and took the ABSENT arm. So the one Origin the server could not
    // check was the one it waved through, while the spec says a present-and-
    // invalid Origin MUST get 403.
    let weird: &[u8] = &[b'h', b't', b't', b'p', b':', b'/', b'/', 0xC3, 0x28];
    assert_eq!(
        origin_status(vec!["http://localhost".into()], Some(weird)).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn an_absent_origin_is_allowed_and_a_listed_one_passes() {
    // Absence is allowed because a non-browser client sends none — which is
    // exactly why this check cannot substitute for attestation.
    assert_eq!(origin_status(Vec::new(), None).await, StatusCode::OK);
    assert_eq!(
        origin_status(
            vec!["http://localhost:3000".into()],
            Some(b"http://localhost:3000")
        )
        .await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_empty_allowlist_denies_every_origin() {
    // MUTATION THIS CATCHES: `allowed_origins.is_empty() || any(...)`, the
    // plausible-looking "fix" that accepts EVERY browser origin in the DEFAULT
    // configuration — and that passes a suite which only ever tests a populated
    // list. Empty means no browser origin is accepted at all, which is right for
    // a server whose clients are agents.
    assert_eq!(
        origin_status(Vec::new(), Some(b"http://evil.example")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        origin_status(
            vec!["http://localhost".into()],
            Some(b"http://evil.example")
        )
        .await,
        StatusCode::FORBIDDEN
    );
}

/// The request-side mutation table for the Origin allowlist (yaadgaar #294).
///
/// The comparison is EXACT, and every variant below is one a lenient compare
/// would admit. A browser serializes an origin in lowercase, with no path and
/// no default port, so exactness costs a real browser nothing.
#[tokio::test]
async fn the_allowlist_matches_one_origin_exactly() {
    let listed = || vec!["https://gateway.example.com".to_string()];
    let status = |origin: &'static [u8]| origin_status(listed(), Some(origin));
    assert_eq!(status(b"https://gateway.example.com").await, StatusCode::OK);
    // MUTANT: compare the host only. A different scheme is a different origin.
    assert_eq!(
        status(b"http://gateway.example.com").await,
        StatusCode::FORBIDDEN
    );
    // MUTANT: `starts_with`. A different port is a different origin.
    assert_eq!(
        status(b"https://gateway.example.com:8443").await,
        StatusCode::FORBIDDEN
    );
    // MUTANT: `ends_with` or a suffix match on the host.
    assert_eq!(
        status(b"https://evilgateway.example.com").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(b"https://gateway.example.com.evil.example").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(b"https://other.example.com").await,
        StatusCode::FORBIDDEN
    );
    // MUTANT: `eq_ignore_ascii_case`.
    assert_eq!(
        status(b"HTTPS://GATEWAY.EXAMPLE.COM").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(b"https://Gateway.example.com").await,
        StatusCode::FORBIDDEN
    );
    // MUTANT: `trim_end_matches('/')` on the header.
    assert_eq!(
        status(b"https://gateway.example.com/").await,
        StatusCode::FORBIDDEN
    );
    // The opaque origin a sandboxed frame or a `file://` page sends.
    assert_eq!(status(b"null").await, StatusCode::FORBIDDEN);
    // MUTANT: an absent Origin refused. A non-browser client (every agent)
    // sends none, and the spec's MUST covers a PRESENT invalid Origin only.
    assert_eq!(origin_status(listed(), None).await, StatusCode::OK);
}

/// TWO `Origin` headers are refused, even when the FIRST is listed.
///
/// A request carries one origin. `HeaderMap::get` reads only the first value,
/// so a second header the check never saw would ride along to whatever reads
/// the header next.
#[tokio::test]
async fn a_request_with_two_origin_headers_is_forbidden() {
    let listed = "https://gateway.example.com";
    for second in [listed, "https://evil.example"] {
        let req = post()
            .header(axum::http::header::ORIGIN, listed)
            .header(axum::http::header::ORIGIN, second)
            .body(Body::from(envelope("tools/list", Some(1)).to_string()))
            .expect("request");
        assert_eq!(
            send(state(vec![listed.to_string()]), req).await.0,
            StatusCode::FORBIDDEN,
            "a second Origin {second:?} must not pass on the first one's listing"
        );
    }
}

/// The `outcome` this route writes is a value the SHARED MAPPING can produce.
///
/// **`yadgar_calls_total` has ONE `outcome` label space, and this binary writes
/// into it from two seams.** `telemetry::grpc::status_name` exists to be the one
/// place a gRPC status becomes a label, and a literal written here bypasses it —
/// so the set an operator has to know is the mapping's range PLUS whatever any
/// handler happened to type. This route typed `FORBIDDEN`, which no arm of that
/// mapping produces, and it was the only such value in `gateway`, `iam` or
/// `task`: every other literal on either side (`INVALID_ARGUMENT`, `UNAVAILABLE`,
/// `RESOURCE_EXHAUSTED`, `INTERNAL`, `UNAUTHENTICATED`, `UNIMPLEMENTED`,
/// `FAILED_PRECONDITION`, `OK`) already spells a name `status_name` returns.
///
/// **IT MATTERS BEYOND TIDINESS.** ADR-0556 names the `outcome` label space open
/// and cites this exact value as the reason a KEDA query must count `OK` as a
/// closed POSITIVE set rather than exclude a list of failures. It is also the
/// label an alert on "Ready but failing everything" would key on.
///
/// **THE ASSERTION IS MEMBERSHIP IN THE MAPPING'S RANGE, computed from the
/// mapping**, not a second spelling of one name. A test that only compared the
/// label with `"PERMISSION_DENIED"` would go green for any invented value
/// somebody also typed into the test; this one cannot, because the set is
/// derived. The literal is asserted as well, so a change of WHICH status this
/// refusal reports is a decision somebody makes rather than a drift.
#[test]
fn the_outcome_of_an_origin_refusal_is_one_the_shared_mapping_produces() {
    // A LOCAL recorder rather than `metrics::set_global_recorder`: a global one
    // is process-wide and this binary runs its tests in parallel.
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&recorder, || {
        rt.block_on(async {
            let req = HttpRequest::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header("content-type", "application/json")
                .header(axum::http::header::ORIGIN, "http://evil.example")
                .body(Body::from(r#"{"username":"u","password":"p"}"#.to_string()))
                .expect("request");
            let resp = router(state(vec!["http://localhost".into()]))
                .oneshot(req)
                .await
                .expect("the router answers");
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "the HTTP status is unchanged: this is about the metric label"
            );
        });
    });

    let emitted = snapshotter.snapshot().into_vec();
    // LENGTH FIRST. A `metrics-util` resolving against another `metrics` major
    // links a SECOND facade; then this snapshot is empty and every assertion
    // built on it passes vacuously.
    assert!(
        !emitted.is_empty(),
        "the recorder saw no metric at all, which is what a second metrics \
         facade in the tree looks like"
    );
    let outcomes: Vec<String> = emitted
        .iter()
        .filter(|(key, _, _, _)| key.key().name() == yadgar_telemetry::metrics::CALLS)
        .flat_map(|(key, _, _, _)| {
            key.key()
                .labels()
                .filter(|l| l.key() == "outcome")
                .map(|l| l.value().to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        outcomes.len(),
        1,
        "one refused call, one series: {emitted:?}"
    );

    // The mapping's whole range, derived rather than retyped. `Code::from_i32`
    // saturates to `Unknown` above the enum, so the sweep covers every code
    // tonic defines and the catch-all arm besides.
    let mapped: std::collections::BTreeSet<&'static str> = (0..32)
        .map(|i| {
            yadgar_telemetry::grpc::status_name(&tonic::Status::new(tonic::Code::from_i32(i), ""))
        })
        .collect();
    assert!(
        mapped.contains(outcomes[0].as_str()),
        "the outcome {:?} is not a value telemetry::grpc::status_name can \
         produce; its range is {mapped:?}",
        outcomes[0]
    );
    assert_eq!(
        outcomes[0], "PERMISSION_DENIED",
        "a refusal on identity is PermissionDenied, not a locally invented name"
    );
}

// ---------------------------------------------------------------------------
// The MCP header cross-check, when a header cannot be read.
// ---------------------------------------------------------------------------

/// Bytes that `HeaderValue` accepts and `to_str` refuses.
///
/// `HeaderValue::is_valid` is `b >= 32 && b != 127 || b == b'\t'`, so every byte
/// of a UTF-8 multibyte sequence is >= 0x80 and PASSES — the value travels as
/// obs-text and arrives intact. `\r`, `\n`, `\0` and `\x7F` are rejected
/// outright, so this is not request splitting; it is a header the server holds
/// and cannot decode.
///
/// **INVALID UTF-8 THAT SPELLS NOTHING, deliberately.** A fixture built out of
/// `tools/list` or a real tool name with a stray byte on the end would be a value
/// the implementation plausibly contains, and a test asserting on one would be
/// asserting the code's own output back at itself. Nothing in this repository
/// produces these four bytes.
const UNREADABLE: &[u8] = &[0xC3, 0x28, 0xA0, 0xA1];

/// POST `body`, with one extra header carrying raw bytes.
async fn with_raw_header(name: &str, value: &[u8], body: Value) -> (StatusCode, Value) {
    let req = post()
        .header(
            name,
            axum::http::HeaderValue::from_bytes(value).expect("a header value"),
        )
        .body(Body::from(body.to_string()))
        .expect("request");
    send(state(Vec::new()), req).await
}

#[tokio::test]
async fn an_mcp_method_header_that_cannot_be_read_is_refused() {
    // MUTATION THIS CATCHES — and the bug this test was written for:
    // `h.get(name).and_then(|v| v.to_str().ok())`, which collapses a header of
    // non-ASCII bytes into `None`. `None` at the cross-check means "the header is
    // absent, so there is nothing to compare" — so the ONE `Mcp-Method` the
    // server could not read was the one it never checked, and a validation that
    // does not validate answers 200. The same shape `origin_ok` carried until
    // `an_origin_that_cannot_be_read_is_forbidden` pinned it shut.
    let (status, answer) =
        with_raw_header(headers::METHOD, UNREADABLE, envelope("tools/list", Some(1))).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an unreadable Mcp-Method must be refused, not skipped"
    );
    // THE ASSERTION THAT CARRIES THIS TEST. A lossy implementation that decoded
    // the bytes rather than refusing them would ALSO answer 400 — via
    // HEADER_MISMATCH, because the mangled string cannot equal `tools/list`. Only
    // the code tells a refusal apart from a mismatch.
    assert_eq!(answer["error"]["code"], codes::INVALID_PARAMS);

    // THE CONTROL: the same header, readable and agreeing, still passes. Without
    // it this test would also pass for "refuse every request carrying an
    // Mcp-Method header at all".
    let (ok_status, _) = send(
        state(Vec::new()),
        post()
            .header(headers::METHOD, "tools/list")
            .body(Body::from(envelope("tools/list", Some(1)).to_string()))
            .expect("request"),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
}

#[tokio::test]
async fn an_mcp_name_header_that_cannot_be_read_is_refused() {
    // The `Mcp-Name` arm is the one that was newly reachable: it is cross-checked
    // only when BOTH sides are present, so an undecodable header took the
    // absent arm and the check evaporated silently.
    //
    // MUTATION THIS CATCHES, beyond the skip itself: answering the 401 this
    // request would otherwise reach. The cross-check runs BEFORE attestation, so
    // a refusal here preempts the missing-credential answer — asserting
    // UNAUTHORIZED/INVALID_REQUEST is what an unfixed server does.
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": "find_tasks",
            "arguments": {},
        }
    });
    let (status, answer) = with_raw_header(headers::NAME, UNREADABLE, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(answer["error"]["code"], codes::INVALID_PARAMS);
}

/// The five codes `iam.Login` can actually return, from `iam/src/service.rs`.
///
/// `UNAUTHENTICATED` is the refusal it raises itself. The other four arrive from
/// two places, and **that is the reason they are collapsed rather than mapped**:
/// `get_password_hash` runs BEFORE the password is checked and `create_credential`
/// runs after it, `upstream_failed` preserves the upstream code in both cases, and
/// `INTERNAL` comes from minting the token after verification. So the same
/// `UNAVAILABLE` can mean "the store is down and nothing was checked" or "your
/// password was right and then the store failed", and nothing in the code says
/// which.
const REACHABLE: [tonic::Code; 5] = [
    tonic::Code::Unauthenticated,
    tonic::Code::Internal,
    tonic::Code::Unavailable,
    tonic::Code::NotFound,
    tonic::Code::InvalidArgument,
];

/// EXACTLY ONE code says "wrong password", and the rest say nothing at all.
///
/// **This test is the security property, not a mapping table.** Some of the
/// non-`UNAUTHENTICATED` codes are raised only after the password has verified,
/// and a caller able to pick one out would learn from the status line alone that
/// its password was right. The gateway cannot tell those from the same codes
/// raised before the check (see `REACHABLE`), so any mapping that distinguishes
/// two of them risks handing out that oracle. Asserting that the four non-refusal
/// codes collapse to ONE value is what pins that; asserting each one individually
/// against a constant would pass for a mapping that leaked.
///
/// It also pins the rejected alternative shut. Mapping everything to 401 closes
/// the leak too, and would fail here — deliberately, because it lies to a
/// legitimate user whenever `iam-db` is down.
#[test]
fn login_status_leaks_nothing_beyond_the_refusal() {
    assert_eq!(
        login_status(&tonic::Status::new(tonic::Code::Unauthenticated, "no")),
        StatusCode::UNAUTHORIZED,
        "a refused password is the one thing the caller is told"
    );

    let others: std::collections::BTreeSet<u16> = REACHABLE
        .iter()
        .filter(|c| **c != tonic::Code::Unauthenticated)
        .map(|c| login_status(&tonic::Status::new(*c, "no")).as_u16())
        .collect();
    assert_eq!(
        others.len(),
        1,
        "every non-refusal code must be one indistinguishable status; got {others:?}"
    );
    let opaque = *others.iter().next().expect("one status");
    assert_ne!(
        opaque,
        StatusCode::UNAUTHORIZED.as_u16(),
        "collapsing everything onto 401 tells a user with the right password \
         that it is wrong whenever iam-db is down"
    );
    assert_eq!(opaque, StatusCode::SERVICE_UNAVAILABLE.as_u16());
}

/// The same property over EVERY `tonic::Code`, not just today's five.
///
/// `iam` gains RPCs and `iam-db` gains failure modes; a code that becomes
/// reachable later must not arrive with its own status code and reopen the
/// oracle. The five-code test above says what is true today, this says the rule
/// holds for whatever `iam` returns tomorrow.
#[test]
fn every_other_grpc_code_is_the_same_opaque_status() {
    let statuses: std::collections::BTreeSet<u16> = ALL_CODES
        .iter()
        .filter(|c| **c != tonic::Code::Unauthenticated)
        .map(|c| login_status(&tonic::Status::new(*c, "no")).as_u16())
        .collect();
    assert_eq!(
        statuses,
        std::collections::BTreeSet::from([StatusCode::SERVICE_UNAVAILABLE.as_u16()]),
        "no gRPC code other than UNAUTHENTICATED may get a status of its own"
    );
}

/// Every `tonic::Code` there is.
///
/// Written out rather than derived: `tonic::Code` implements no iterator, and a
/// list that silently lost an entry would narrow every test below it without
/// failing one.
const ALL_CODES: [tonic::Code; 17] = [
    tonic::Code::Ok,
    tonic::Code::Cancelled,
    tonic::Code::Unknown,
    tonic::Code::InvalidArgument,
    tonic::Code::DeadlineExceeded,
    tonic::Code::NotFound,
    tonic::Code::AlreadyExists,
    tonic::Code::PermissionDenied,
    tonic::Code::ResourceExhausted,
    tonic::Code::FailedPrecondition,
    tonic::Code::Aborted,
    tonic::Code::OutOfRange,
    tonic::Code::Unimplemented,
    tonic::Code::Internal,
    tonic::Code::Unavailable,
    tonic::Code::DataLoss,
    tonic::Code::Unauthenticated,
];

/// The whole failing response — status, body AND headers — over every code.
///
/// **This closes the gap the status-only tests above left open.** Every handler
/// test in this file points `iam` at `127.0.0.1:1`, so every one of them lands on
/// a transport `UNAVAILABLE` and the 401 branch was reached by nothing: adding
/// `WWW-Authenticate` to the refusal, or interpolating the upstream message into
/// its body, passed the entire suite. `login_failure` takes a bare `tonic::Code`,
/// so both branches are reachable here with no server stub and no `iam` at all.
///
/// Three properties, and each is a leak if it fails:
///
/// - exactly one code answers 401, and every other answers one identical
///   `(status, body)` pair — a body that varied would leak what the status line
///   was made opaque to hide, and the client never reads it, so nothing on the
///   client side could catch that;
/// - NO response carries `WWW-Authenticate`, which D72 forbids because it
///   advertises a discovery flow this deployment does not implement;
/// - every response is `application/json`, including the refusal.
#[tokio::test]
async fn every_login_failure_is_opaque_in_body_and_headers() {
    let mut answers = std::collections::BTreeSet::new();
    let mut refusals = 0;

    for code in ALL_CODES {
        let resp = login_failure(code);
        let status = resp.status();

        assert!(
            resp.headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .is_none(),
            "D72: {code:?} must not advertise an authentication scheme"
        );
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "{code:?} must answer JSON"
        );

        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read the body");
        let body = String::from_utf8_lossy(&bytes).into_owned();

        // THE BODY MUST NOT CARRY THE UPSTREAM'S WORDS. `login_failure` takes a
        // `Code` and cannot see a message, so this asserts the signature is doing
        // its job rather than that the author was careful.
        assert!(
            !body.contains("no") || !body.contains(&format!("{code:?}")),
            "{code:?} leaked its own name into the body: {body}"
        );

        if code == tonic::Code::Unauthenticated {
            refusals += 1;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(body, r#"{"error":"invalid username or password"}"#);
        } else {
            answers.insert((status.as_u16(), body));
        }
    }

    assert_eq!(refusals, 1, "exactly one code is a refusal");
    assert_eq!(
        answers.len(),
        1,
        "every non-refusal code must answer one identical status AND body; got {answers:?}"
    );
    assert_eq!(
        answers.into_iter().next().expect("one answer"),
        (
            StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            r#"{"error":"login is unavailable"}"#.to_string()
        )
    );
}

/// A fresh [`Call`], cheap enough to build on every iteration below.
///
/// **Not refactored into a pure `code -> Response` shape the way
/// [`login_failure`] was (ledger 781).** `login_failure` moved to that shape
/// because its `Call` had nowhere cheap to come from in a test that does not
/// drive a full request through [`router`]. `Call::start` takes no network and
/// no server — real telemetry machinery, backed by nothing but a clock and a
/// `tracing::Span` — so building one here costs nothing a pure signature would
/// have saved, and `admin_failure` keeps its call site's `call.fail(status)` at
/// the exact point it decides the status, which a split into "caller fails,
/// then builds a body" would move apart for no gain. `admin_failure` consumes
/// its `Call`, so each code below needs its own.
fn admin_call() -> Call {
    Call::start(
        SERVICE,
        ADMIN_CREATE_USER,
        Kind::Write,
        tel(crate::request_id()),
    )
}

/// `admin_failure`'s `FAILED_PRECONDITION` body is DISTINCT from every other
/// code's, and nothing pinned that before this test (ledger 781).
///
/// [`login_failure`] was refactored into a pure `code -> Response` shape and
/// covered by `every_login_failure_is_opaque_in_body_and_headers` above;
/// `admin_failure` still takes a [`Call`], so the refactor never reached it and
/// its FAILED_PRECONDITION arm — the one `admin_failure`'s own doc comment
/// spends a paragraph justifying — shipped with no test asserting the body it
/// argues for.
///
/// Three properties, mirroring the login test above:
///
/// - `FAILED_PRECONDITION` alone gets the enrolment-specific body, at the
///   SAME 503 [`opaque_status`] gives every other non-`UNAUTHENTICATED` code —
///   the distinction the doc comment makes is in the BODY, not the status;
/// - every other non-`UNAUTHENTICATED` code answers ONE identical
///   `(status, body)` pair, the generic "administrative service unavailable";
/// - `UNAUTHENTICATED` alone answers 401 with the generic "refused" body.
///
/// **EXTENDED BY TEAM ACCESS STAGE 3b, red 5, AND BY MAX'S RULING (a) OF
/// 2026-10-24.** On `create-user`, `PERMISSION_DENIED` (the bootstrap
/// create-user predicate), `ALREADY_EXISTS` and `INVALID_ARGUMENT` are all in
/// the generic 503 bucket, asserted by name below: ADR-0927 rules that no
/// caller-visible status may say whether an identifier exists or is well
/// formed, and the ruling that a taken id answers as every other refusal does.
#[tokio::test]
async fn admin_failure_failed_precondition_gets_a_distinct_body() {
    let mut generic_answers = std::collections::BTreeSet::new();
    let mut generic_codes = std::collections::BTreeSet::new();
    let mut refusals = 0;

    for code in ALL_CODES {
        let status = tonic::Status::new(code, "an upstream message that must not leak");
        let resp = admin_failure(admin_call(), ADMIN_CREATE_USER, "req", status);
        let resp_status = resp.status();

        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "{code:?} must answer JSON"
        );

        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read the body");
        let body = String::from_utf8_lossy(&bytes).into_owned();

        // THE BODY MUST NOT CARRY THE UPSTREAM'S WORDS. `admin_failure` logs
        // `e.message()` and never returns it — this asserts the signature is
        // doing its job rather than that the author was careful.
        assert!(
            !body.contains("upstream message"),
            "{code:?} leaked the upstream message into the body: {body}"
        );

        if code == tonic::Code::Unauthenticated {
            refusals += 1;
            assert_eq!(resp_status, StatusCode::UNAUTHORIZED);
            assert_eq!(body, r#"{"error":"refused"}"#);
        } else {
            generic_codes.insert(code as i32);
            generic_answers.insert((resp_status.as_u16(), body));
        }
    }

    assert_eq!(refusals, 1, "exactly one code is a refusal");
    for code in [
        tonic::Code::AlreadyExists,
        tonic::Code::InvalidArgument,
        tonic::Code::PermissionDenied,
        tonic::Code::FailedPrecondition,
    ] {
        assert!(
            generic_codes.contains(&(code as i32)),
            "red 5, ruling (a): {code:?} on create-user must be in the opaque 503 bucket (ADR-0927)"
        );
    }
    assert_eq!(
        generic_answers.len(),
        1,
        "every non-refusal code must answer one identical status AND body on create-user; got \
         {generic_answers:?}"
    );
    assert_eq!(
        generic_answers.into_iter().next().expect("one answer"),
        (
            StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            r#"{"error":"the administrative service is unavailable"}"#.to_string()
        )
    );
}

/// What `admin_failure` answers `FAILED_PRECONDITION` with on `endpoint`
/// (yaadgaar #202, ledger 1738).
async fn failed_precondition_on(endpoint: &'static str) -> (u16, String) {
    let status = tonic::Status::failed_precondition("an upstream message that must not leak");
    let resp = admin_failure(admin_call(), endpoint, "req", status);
    let code = resp.status().as_u16();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    (code, String::from_utf8_lossy(&bytes).into_owned())
}

/// A `MakeWriter` that keeps every formatted log line for a test to read.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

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

impl Captured {
    /// The `fields` of the one JSON log line whose message contains `message`.
    fn fields_of(&self, message: &str) -> serde_json::Value {
        let logs = String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("utf8");
        let line = logs
            .lines()
            .find(|l| l.contains(message))
            .expect("the line is logged");
        let line: serde_json::Value = serde_json::from_str(line).expect("a JSON log line");
        line["fields"].clone()
    }
}

fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
    crate::test_logs::listen_for_logs();
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(captured.clone())
        .finish();
    (captured, tracing::subscriber::set_default(subscriber))
}

/// yaadgaar #436: the warn that keeps an administrative RPC's real code and
/// message carries the request id, so it joins to the CallRecord and to iam's
/// records by id and not by timestamp.
#[tokio::test]
async fn the_administrative_warn_carries_the_request_id() {
    let (captured, _guard) = capture();
    let status = tonic::Status::unavailable("an upstream message");
    let _ = admin_failure(admin_call(), ADMIN_CREATE_USER, "req-436-sentinel", status);
    let fields = captured.fields_of("an administrative RPC was refused or failed");
    assert_eq!(fields["request_id"], "req-436-sentinel");
    assert_eq!(fields["endpoint"], ADMIN_CREATE_USER);
}

/// The sixth change of that kind: revoke-credential's NOT_FOUND answer has its
/// own warn, and it carries the request id too.
#[tokio::test]
async fn the_revoke_credential_not_found_warn_carries_the_request_id() {
    let (captured, _guard) = capture();
    let resp = super::admin::credentials::revoke_refused(
        admin_call(),
        "req-436-notfound",
        tonic::Status::not_found("no such credential"),
    );
    assert_eq!(resp.status().as_u16(), 404);
    let fields = captured.fields_of("revoke-credential named no credential");
    assert_eq!(fields["request_id"], "req-436-notfound");
}

const OPAQUE_ADMIN_BODY: &str = r#"{"error":"the administrative service is unavailable"}"#;

/// yaadgaar #202: the enrolment sentence belongs to `issue-enrolment` alone,
/// where iam's only `FAILED_PRECONDITION` is an unset `ENROLMENT_GATEWAY`.
#[tokio::test]
async fn failed_precondition_on_issue_enrolment_names_enrolment() {
    assert_eq!(
        failed_precondition_on(ADMIN_ISSUE_ENROLMENT).await,
        (
            503,
            r#"{"error":"enrolment is not configured: iam is serving but either has no enrolment gateway or could not read the CA it names, so it cannot mint an enrolment token"}"#.to_string()
        )
    );
}

/// yaadgaar #202 and Max's ruling (a): on `create-user` it is the opaque 503.
/// iam refuses a well-formed pre-minted id `FAILED_PRECONDITION` while
/// `IAM_ADMIN_FROM_TEAM` is false, and a malformed one `INVALID_ARGUMENT`, so a
/// distinct body here would tell the bootstrap token which ids are well formed.
#[tokio::test]
async fn failed_precondition_on_create_user_is_the_opaque_503() {
    assert_eq!(
        failed_precondition_on(ADMIN_CREATE_USER).await,
        (503, OPAQUE_ADMIN_BODY.to_string())
    );
}

/// yaadgaar #202: iam has no `FAILED_PRECONDITION` on these verbs, so no
/// specific sentence is true and the answer is the opaque one.
#[tokio::test]
async fn failed_precondition_on_revoke_credentials_is_the_opaque_503() {
    assert_eq!(
        failed_precondition_on(ADMIN_REVOKE_CREDENTIALS).await,
        (503, OPAQUE_ADMIN_BODY.to_string())
    );
}

#[tokio::test]
async fn failed_precondition_on_list_credentials_is_the_opaque_503() {
    assert_eq!(
        failed_precondition_on(ADMIN_LIST_CREDENTIALS).await,
        (503, OPAQUE_ADMIN_BODY.to_string())
    );
}

#[tokio::test]
async fn failed_precondition_on_revoke_credential_is_the_opaque_503() {
    assert_eq!(
        failed_precondition_on(ADMIN_REVOKE_CREDENTIAL).await,
        (503, OPAQUE_ADMIN_BODY.to_string())
    );
}

// ---------------------------------------------------------------------------
// POST /auth/login (D75). The handler, through the real router.
// ---------------------------------------------------------------------------

/// POST a body to `/auth/login` and read the raw answer.
///
/// The body is returned as TEXT rather than parsed, because what these assert is
/// partly that it is a fixed string.
async fn login_post(body: &str) -> (StatusCode, String) {
    let req = HttpRequest::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = router(state(Vec::new()))
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The route exists at all.
///
/// **This is the whole reason the endpoint was written.** `yaadgaar login` POSTs
/// here and measured a 404 from a VM: nothing in the tree served the path, so the
/// one command that makes the client's setup work could not work. A 404 here
/// again would mean the route was dropped or registered under another path, and
/// the failure would look exactly like the one this replaced.
#[tokio::test]
async fn the_login_route_is_served() {
    let (status, _) = login_post(r#"{"username":"u","password":"p","label":"l"}"#).await;
    assert_ne!(status, StatusCode::NOT_FOUND, "/auth/login must be routed");
}

/// An unreachable `iam` is an opaque 503 with a fixed body.
///
/// The state's `iam` channel is `connect_lazy` at `127.0.0.1:1`, so the RPC fails
/// in the transport and arrives as `UNAVAILABLE`. This is the END-TO-END half of
/// the property `every_login_failure_is_opaque_in_body_and_headers` pins over
/// every code: it proves the handler actually routes a failure through
/// `login_failure` rather than answering some other way, which a test on the pure
/// function alone cannot show. It reaches exactly ONE code, and that is why it is
/// not the test the security property rests on.
#[tokio::test]
async fn an_unreachable_iam_is_an_opaque_503() {
    let (status, body) = login_post(r#"{"username":"u","password":"p","label":"l"}"#).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body, r#"{"error":"login is unavailable"}"#,
        "the body is a constant: the client never reads it, so anything varying \
         in it is a channel its own tests cannot catch"
    );
}

/// Nothing in the ROUTER adds `WWW-Authenticate` on the way out, on EITHER path.
///
/// `every_login_failure_is_opaque_in_body_and_headers` and its enrolment twin
/// prove the two builders set no such header, over every code. Neither can prove a
/// LAYER does not add one afterwards, because neither goes through the router — so
/// this drives the real stack and checks what actually reaches the wire. One code
/// is enough for that question: layers do not vary by gRPC status.
#[tokio::test]
async fn no_layer_adds_an_authentication_challenge() {
    for (path, body) in [
        ("/auth/login", r#"{"username":"u","password":"p"}"#),
        ("/auth/enrol", r#"{"secret":"s","password":"p"}"#),
    ] {
        let req = HttpRequest::builder()
            .method(Method::POST)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let resp = router(state(Vec::new()))
            .oneshot(req)
            .await
            .expect("the router answers");
        assert!(
            resp.headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .is_none(),
            "D72: no WWW-Authenticate on {path}"
        );
    }
}

/// Malformed JSON is the gateway's own 400, not the upstream's problem.
///
/// It is safe to describe, unlike the two constants: nothing has been sent to
/// `iam`, so no password has been checked and there is nothing to leak.
#[tokio::test]
async fn malformed_json_is_a_400() {
    let (status, body) = login_post("{not json").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid JSON"), "got {body}");
}

/// A missing field is refused HERE rather than sent on as an empty string.
///
/// `username: ""` would reach `iam`, fail its password check, and come back as a
/// 401 — telling the caller its credentials were wrong when what was wrong was
/// its request. It also spends an Argon2id verification on a request that could
/// not succeed.
#[tokio::test]
async fn a_missing_field_is_a_400() {
    for body in [
        r#"{"password":"p","label":"l"}"#,
        r#"{"username":"u","label":"l"}"#,
        r#"{}"#,
    ] {
        let (status, _) = login_post(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body} must be refused");
    }
    // `label` is NOT in that list on purpose: it only names the machine, and
    // requiring it would add a rule the proto does not have. Absent, the request
    // goes upstream — which here means the unreachable-iam path, not a 400.
    let (status, _) = login_post(r#"{"username":"u","password":"p"}"#).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// The wrong method on the login path is 405, not 404.
#[tokio::test]
async fn only_post_reaches_login() {
    for method in [Method::GET, Method::DELETE, Method::PUT] {
        let req = HttpRequest::builder()
            .method(method.clone())
            .uri("/auth/login")
            .body(Body::empty())
            .expect("request");
        let (status, _) = send(state(Vec::new()), req).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} must be 405"
        );
    }
}

/// The body limit covers the login route.
///
/// **`Router::layer` applies only to routes registered BEFORE it**, so a
/// `/auth/login` added below the `.layer(...)` call would be the one
/// unauthenticated endpoint on this server accepting a body of any size. The
/// route order in `router()` is load-bearing and nothing else would say so.
#[tokio::test]
async fn the_body_limit_covers_login() {
    let huge = format!(
        r#"{{"username":"{}","password":"p"}}"#,
        "u".repeat(2_000_000)
    );
    let (status, _) = login_post(&huge).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "the 1MiB limit must apply to /auth/login"
    );
}

// ---------------------------------------------------------------------------
// POST /auth/enrol (D73). The second unauthenticated path.
// ---------------------------------------------------------------------------

/// POST a body to `/auth/enrol` and read the raw answer.
async fn enrol_post(body: &str) -> (StatusCode, String) {
    let req = HttpRequest::builder()
        .method(Method::POST)
        .uri("/auth/enrol")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = router(state(Vec::new()))
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The route exists at all.
///
/// The same test `/auth/login` has, for the same reason: `yaadgaar enrol` POSTs
/// here, and a 404 would look exactly like the endpoint never having been written.
#[tokio::test]
async fn the_enrol_route_is_served() {
    let (status, _) = enrol_post(r#"{"secret":"s","password":"p","label":"l"}"#).await;
    assert_ne!(status, StatusCode::NOT_FOUND, "/auth/enrol must be routed");
}

/// ONE FAILURE, NOT THREE — over every code, in body and headers.
///
/// The contract calls `RedeemEnrolment` "UNAUTHENTICATED BY CONSTRUCTION" and
/// requires that an unknown secret, a spent one and an expired one are one
/// indistinguishable answer. The gateway must not undo that, and the way it could
/// is by giving one gRPC code a status or a body of its own.
///
/// `InvalidArgument` is the code this walks over that looks safest to single out —
/// the contract runs VALIDATION BEFORE LOOKUP so a password-policy refusal arrives
/// without the secret having been checked. It is also what a replayed idempotency
/// key with a different password returns, and THAT check runs only once the store
/// has confirmed the secret was good. One code, both sides of the lookup.
#[tokio::test]
async fn every_enrol_failure_is_opaque_in_body_and_headers() {
    let mut answers = std::collections::BTreeSet::new();
    let mut refusals = 0;
    let mut password_set = 0;

    for code in ALL_CODES {
        let resp = enrol_failure(code);
        let status = resp.status();

        assert!(
            resp.headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .is_none(),
            "D72: {code:?} must not advertise an authentication scheme"
        );
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "{code:?} must answer JSON"
        );

        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read the body");
        let body = String::from_utf8_lossy(&bytes).into_owned();

        if code == tonic::Code::Unauthenticated {
            refusals += 1;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        } else if code == tonic::Code::FailedPrecondition {
            // THE ONE CARVE-OUT (ADR-0972 (4), plan §5.1): the redemption
            // committed and only the mint lost the epoch race. Reachable only
            // by a caller who presented a valid secret, so it is no oracle.
            password_set += 1;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(body, ENROL_PASSWORD_SET_BODY);
        } else {
            answers.insert((status.as_u16(), body.clone()));
        }
        // NOTHING IN THE REFUSAL NAMES ONE OF THE THREE. A sentence that fitted
        // only "already spent" or only "expired" would be the hint the contract's
        // one-failure rule exists to withhold, and it would sit inside a body no
        // client-side test ever reads.
        for word in [
            "spent",
            "expired",
            "unknown",
            "redeemed already",
            "not found",
        ] {
            assert!(
                !body.contains(word),
                "{code:?} named one of the three failures: {body}"
            );
        }
    }

    assert_eq!(refusals, 1, "exactly one code is a refusal");
    assert_eq!(
        password_set, 1,
        "exactly one code is the password-set answer"
    );
    assert_eq!(
        answers.len(),
        1,
        "every non-refusal code must answer one identical status AND body; got {answers:?}"
    );
    // **PINNED TO THE ACTUAL PAIR, not merely to its uniqueness.** A mutation
    // returning 401 for all 17 codes passed everything above: `refusals` counts
    // only `Unauthenticated`, and one collapsed answer stays one collapsed answer
    // whatever its value. Only the cross-endpoint test caught it, so this test did
    // not stand on its own. `login`'s twin closes the same gap the same way.
    assert_eq!(
        answers.into_iter().next().expect("one answer"),
        (
            StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            r#"{"error":"enrolment is unavailable"}"#.to_string()
        ),
        "collapsing onto 401 would tell a person with a good secret it is bad \
         whenever iam is down"
    );
    let (status, body) = enrol_answer(tonic::Code::Unauthenticated);
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, r#"{"error":"this enrolment cannot be redeemed"}"#);
}

/// **The two credential endpoints share the STATUS RULE and not the WORDS.**
///
/// This is the assertion that says which of "reuse" and "duplicate" happened, and
/// it relates the two endpoints to each other rather than each to a constant. A
/// second copy of the rule that drifted — a 400 added to one of them for
/// `InvalidArgument`, say — fails the first half. A copy-paste of login's bodies
/// into `enrol_answer` fails the second: telling a person redeeming an enrolment
/// that their "username or password" was invalid sends them looking for an account
/// they do not have yet.
#[test]
fn the_two_credential_endpoints_share_the_status_rule_and_not_the_words() {
    for code in ALL_CODES {
        if code == tonic::Code::FailedPrecondition {
            // ENROL'S ONE CARVE-OUT, and login does not share it: `iam` maps a
            // login that lost the epoch race to the wrong-password refusal, so
            // FAILED_PRECONDITION on login stays opaque.
            assert_eq!(login_answer(code).0, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(enrol_answer(code).0, StatusCode::CONFLICT);
            continue;
        }
        assert_eq!(
            login_answer(code).0,
            enrol_answer(code).0,
            "{code:?} must reach the same status on both paths"
        );
        assert_ne!(
            login_answer(code).1,
            enrol_answer(code).1,
            "{code:?} must not answer an enrolment in login's words"
        );
    }
}

/// The fixed answer to a redemption whose mint lost the epoch race.
const ENROL_PASSWORD_SET_BODY: &str = r#"{"error":"your password is set, but the account changed before a credential could be issued; run `yaadgaar login`"}"#;

/// The rule itself, over every code: 401 for exactly one, one status for the rest.
///
/// `login_status_leaks_nothing_beyond_the_refusal` and
/// `every_other_grpc_code_is_the_same_opaque_status` assert this THROUGH
/// `/auth/login`. This asserts it on the function all three paths now share, so a
/// fourth caller added later inherits a rule that is already pinned.
#[test]
fn the_opaque_rule_admits_exactly_one_distinguishable_code() {
    let statuses: std::collections::BTreeSet<u16> = ALL_CODES
        .iter()
        .filter(|c| **c != tonic::Code::Unauthenticated)
        .map(|c| opaque_status(*c).as_u16())
        .collect();
    assert_eq!(
        statuses.len(),
        1,
        "no gRPC code other than UNAUTHENTICATED may get a status of its own; got {statuses:?}"
    );
    let opaque = *statuses.iter().next().expect("one status");
    assert_ne!(
        opaque,
        StatusCode::UNAUTHORIZED.as_u16(),
        "collapsing everything onto 401 tells a caller whose credential is good \
         that it is not, every time iam is down"
    );
    assert_eq!(
        opaque_status(tonic::Code::Unauthenticated),
        StatusCode::UNAUTHORIZED
    );
}

/// An unreachable `iam` is an opaque 503 with a fixed body, here too.
#[tokio::test]
async fn an_unreachable_iam_is_an_opaque_503_on_enrol() {
    let (status, body) = enrol_post(r#"{"secret":"s","password":"p","label":"l"}"#).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, r#"{"error":"enrolment is unavailable"}"#);
}

/// Malformed JSON is the gateway's own 400, not the upstream's problem.
#[tokio::test]
async fn malformed_json_is_a_400_on_enrol() {
    let (status, body) = enrol_post("{not json").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid JSON"), "got {body}");
}

/// A missing field is refused HERE rather than sent on as an empty string.
///
/// An empty `secret` would reach `iam`, fail to resolve, and come back as a 401 —
/// telling the person their enrolment cannot be redeemed when what was wrong was
/// the request. It also spends the constant Argon2id work the contract requires on
/// an attempt that could not have succeeded.
#[tokio::test]
async fn a_missing_field_is_a_400_on_enrol() {
    for body in [
        r#"{"password":"p","label":"l"}"#,
        r#"{"secret":"s","label":"l"}"#,
        r#"{}"#,
    ] {
        let (status, _) = enrol_post(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body} must be refused");
    }
    // `label` is NOT in that list, for the reason it is not in `login`'s: it only
    // names the machine, and requiring it would add a rule the proto does not
    // have. Absent, the request goes upstream — the unreachable-iam path here.
    let (status, _) = enrol_post(r#"{"secret":"s","password":"p"}"#).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// The wrong method on the enrolment path is 405, not 404.
#[tokio::test]
async fn only_post_reaches_enrol() {
    for method in [Method::GET, Method::DELETE, Method::PUT] {
        let req = HttpRequest::builder()
            .method(method.clone())
            .uri("/auth/enrol")
            .body(Body::empty())
            .expect("request");
        let (status, _) = send(state(Vec::new()), req).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} must be 405"
        );
    }
}

/// The body limit covers the enrolment route.
///
/// **`Router::layer` applies only to routes registered BEFORE it**, so a
/// `/auth/enrol` added below the `.layer(...)` call would be an unauthenticated
/// endpoint accepting a body of any size. The route order in `router()` is
/// load-bearing and nothing else would say so.
#[tokio::test]
async fn the_body_limit_covers_enrol() {
    let huge = format!(r#"{{"secret":"{}","password":"p"}}"#, "s".repeat(2_000_000));
    let (status, _) = enrol_post(&huge).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "the 1MiB limit must apply to /auth/enrol"
    );
}

// ---------------------------------------------------------------------------
// Attestation: which of the two sources a header can reach.
// ---------------------------------------------------------------------------

/// One `tools/call` carrying a FULL set of caller-supplied identity headers, and
/// optionally a bearer token.
async fn tools_call_under(attestation: Attestation, credential: Option<&str>) -> StatusCode {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": "find_tasks",
            "arguments": {},
        }
    });
    let mut req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, "find_tasks")
        // A name nothing in this process could have chosen for itself.
        .header("x-yadgar-user", "forged-by-the-caller")
        .header("x-yadgar-project", "acme/demo")
        .header("x-yadgar-instance", "i-1");
    if let Some(credential) = credential {
        req = req.header(axum::http::header::AUTHORIZATION, credential);
    }
    let req = req.body(Body::from(body.to_string())).expect("request");
    send(state_with(attestation, Vec::new()), req).await.0
}

/// The degradation counter is EMITTED, and nothing asserted that before.
///
/// **Both halves of this series were unproven.** `limit.rs` pins the label set
/// and now the name; no test anywhere reached the code that emits it, so the
/// counter could be deleted outright and every suite would stay green.
///
/// That matters more than an ordinary missing assertion. D74's floor is accepted
/// on the single ground that the degradation IS NOT SILENT — and a counter nobody
/// emits is the D76 shape that argument exists to rule out: a dead mechanism that
/// reads healthy. An operator would see a gateway serving traffic with no
/// rate limiting and no signal saying so.
///
/// **The degraded path is reached for real rather than stubbed.** The limiter in
/// `state` points at nothing, so every `tools/call` in this file already takes
/// it — see that function's own note.
#[test]
fn a_degraded_call_is_counted_rather_than_passing_silently() {
    // A LOCAL recorder rather than a global one: this binary runs its tests in
    // parallel and installing process-wide would race every other emitter.
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&recorder, || {
        rt.block_on(async {
            tools_call_under(Attestation::TrustedHeaders, None).await;
        });
    });

    let emitted = snapshotter.snapshot().into_vec();
    // LENGTH FIRST, for the reason the origin-refusal test above gives: a second
    // `metrics` facade in the tree makes this snapshot empty and everything
    // built on it pass vacuously.
    assert!(
        !emitted.is_empty(),
        "the recorder saw no metric at all, which is what a second metrics \
         facade in the tree looks like"
    );

    let degraded: Vec<_> = emitted
        .iter()
        .filter(|(key, _, _, _)| key.key().name() == crate::limit::DEGRADED)
        .collect();
    assert_eq!(
        degraded.len(),
        1,
        "one degraded call, one series: {emitted:?}"
    );

    // The two labels that make the series answerable, read off what was emitted
    // rather than off the call site. `unreachable` is the shared cache being
    // absent, which is exactly this state's limiter.
    let (key, _, _, value) = degraded[0];
    let label = |want: &str| {
        key.key()
            .labels()
            .find(|l| l.key() == want)
            .map(|l| l.value().to_string())
    };
    assert_eq!(label("reason").as_deref(), Some("unreachable"));
    assert_eq!(label("outcome").as_deref(), Some("allowed"));
    assert!(
        matches!(value, metrics_util::debugging::DebugValue::Counter(n) if *n >= 1),
        "the series exists but was never incremented: {value:?}"
    );
}

/// A self-asserted username attests on the DEVELOPMENT path and nowhere else.
///
/// **The assertion that matters relates the two paths to each other**, not each to
/// a constant: the same bytes, sent twice, must not be attested the same way.
/// Under `TrustedHeaders` the header IS the identity and the call proceeds; under
/// `Iam` the identity comes from the bearer token, this request carries none, and
/// nothing it claims about itself can stand in for one.
///
/// MUTATION THIS CATCHES: reading `x-yadgar-user` on the `iam` path as a fallback
/// when no token is presented. Anyone who can reach the port is then anyone they
/// name, which is the defect this change exists to close — and every other test in
/// this file would still pass.
#[tokio::test]
async fn a_user_header_attests_only_on_the_development_path() {
    let dev = tools_call_under(Attestation::TrustedHeaders, None).await;
    let real = tools_call_under(Attestation::Iam, None).await;
    assert_ne!(
        dev, real,
        "a forged x-yadgar-user must not buy the same answer under both sources"
    );
    assert_eq!(
        dev,
        StatusCode::OK,
        "the development path trusts the header"
    );
    assert_eq!(
        real,
        StatusCode::UNAUTHORIZED,
        "a claim is not a credential, and iam is never asked about one"
    );
}

// ---------------------------------------------------------------------------
// A stub `iam`, so that a credential which RESOLVES is reachable at all.
// ---------------------------------------------------------------------------

/// An `iam` that answers `ResolveCredential` with one canned response.
///
/// **Every other test in this file points `iam` at a closed port**, which makes
/// exactly two outcomes reachable on the attested path: "no credential was
/// presented" and "the transport failed". A credential that RESOLVES was
/// unreachable, and so was the answer that matters most — the one `iam` returns as
/// `Ok` with an empty `user_id` when a token is unknown, revoked or expired. That
/// gap hid an authentication bypass: the gateway read the negative answer as a
/// success and attested `user_id: ""`, so `Bearer <anything>` was a 200 and
/// revocation was inert.
///
/// The other eleven RPCs are refused rather than implemented. A test that reached
/// one would be a test asserting something this stub was never built to say.
struct StubIam {
    answer: crate::pb::yadgar::iam::v1::ResolveCredentialResponse,
    /// **HOW MANY TIMES `ResolveCredential` WAS ACTUALLY CALLED.** Without it the
    /// credential cache (D72) has no test that can fail: every assertion about the
    /// answer passes identically whether the answer came from `iam` or from a
    /// cache, and a cache that never caches would look exactly like this one.
    resolves: Arc<std::sync::atomic::AtomicUsize>,
    /// A gRPC refusal to answer INSTEAD of `answer`, or `None` to answer it.
    ///
    /// `iam` has two ways to say a credential is dead: the empty `Ok` that
    /// `iamdb.proto` names for an unknown, revoked or expired one, and an
    /// `UNAUTHENTICATED` status — the shape `tests/credential_invalidation.rs`'s
    /// fake gives a revoked token. Without this field only the first was
    /// reachable here.
    refusal: Option<tonic::Code>,
}

/// Write the stub's whole `IamService` impl: one real method and thirteen refusals.
///
/// **THE MACRO EMITS THE `#[tonic::async_trait]` ATTRIBUTE TOO, and it has to.**
/// That attribute is a proc macro that rewrites every `async fn` in the block into
/// the boxed future the generated trait actually declares. An attribute applied
/// AROUND a `macro_rules!` call sees an unexpanded token tree where those methods
/// should be, leaves them alone, and every one of them then fails to match the
/// trait's lifetimes. Generating the attribute from inside the macro puts the
/// expansion in the right order.
macro_rules! stub_iam_service {
    ($($method:ident($req:ident) -> $resp:ident;)*) => {
        #[tonic::async_trait]
        impl crate::pb::yadgar::iam::v1::iam_service_server::IamService for StubIam {
            async fn resolve_credential(
                &self,
                _: tonic::Request<crate::pb::yadgar::iam::v1::ResolveCredentialRequest>,
            ) -> Result<
                tonic::Response<crate::pb::yadgar::iam::v1::ResolveCredentialResponse>,
                tonic::Status,
            > {
                self.resolves
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(code) = self.refusal {
                    return Err(tonic::Status::new(code, "refused by the stub"));
                }
                Ok(tonic::Response::new(self.answer.clone()))
            }

            $(
                async fn $method(
                    &self,
                    _: tonic::Request<crate::pb::yadgar::iam::v1::$req>,
                ) -> Result<tonic::Response<crate::pb::yadgar::iam::v1::$resp>, tonic::Status> {
                    Err(tonic::Status::unimplemented(
                        "this stub answers ResolveCredential and nothing else",
                    ))
                }
            )*
        }
    };
}

stub_iam_service! {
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
    lookup_user(LookupUserRequest) -> LookupUserResponse;
}

/// Serve `answer` as `iam`, and return a channel pointed at it plus the counter of
/// how many `ResolveCredential` calls actually arrived.
///
/// `TcpIncoming::bind` on port 0 takes an ephemeral port and keeps the listener,
/// so there is no window between discovering the port and serving on it.
async fn stub_iam(
    answer: crate::pb::yadgar::iam::v1::ResolveCredentialResponse,
) -> (Channel, Arc<std::sync::atomic::AtomicUsize>) {
    stub_iam_refusing(answer, None).await
}

/// [`stub_iam`], with `ResolveCredential` answering `refusal` when it is `Some`.
async fn stub_iam_refusing(
    answer: crate::pb::yadgar::iam::v1::ResolveCredentialResponse,
    refusal: Option<tonic::Code>,
) -> (Channel, Arc<std::sync::atomic::AtomicUsize>) {
    let resolves = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    let counted = Arc::clone(&resolves);
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                crate::pb::yadgar::iam::v1::iam_service_server::IamServiceServer::new(StubIam {
                    answer,
                    resolves: counted,
                    refusal,
                }),
            )
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    (channel, resolves)
}

/// A gateway attesting against a stub `iam`, and that stub's call counter.
async fn state_resolving_to(
    answer: crate::pb::yadgar::iam::v1::ResolveCredentialResponse,
    ttl: std::time::Duration,
) -> (Arc<AppState>, Arc<std::sync::atomic::AtomicUsize>) {
    state_resolving_to_with_task(
        answer,
        ttl,
        tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
    )
    .await
}

/// The same gateway, with `task` pointed at `task` rather than at nothing.
///
/// A SIBLING rather than a new parameter on [`state_resolving_to`], so every
/// test written against an unreachable `task` keeps one. The tools that
/// dispatch are asserted in `src/http/tests/task_tools.rs`, against a fake
/// that records what arrived.
async fn state_resolving_to_with_task(
    answer: crate::pb::yadgar::iam::v1::ResolveCredentialResponse,
    ttl: std::time::Duration,
    task: Channel,
) -> (Arc<AppState>, Arc<std::sync::atomic::AtomicUsize>) {
    let (iam, resolves) = stub_iam(answer).await;
    (state_with_upstreams(iam, task, ttl), resolves)
}

/// The same gateway, with the `task` and `iam` channels supplied by the caller.
/// The `project` channel stays an unreachable lazy endpoint, as above.
///
/// For a test whose subject is what arrives at `iam` as well as at `task` — the
/// request id each hop is handed (D67, ledger 1248) — so `iam` is a recording
/// fake there rather than [`stub_iam`].
fn state_with_upstreams(iam: Channel, task: Channel, ttl: std::time::Duration) -> Arc<AppState> {
    Arc::new(AppState {
        attestation: Attestation::Iam,
        task: crate::upstream::TaskUpstream::new(task, std::time::Duration::from_secs(1)),
        iam: crate::upstream::Upstream::new(iam, std::time::Duration::from_secs(30)),
        tag: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        memory: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        wiki: None,
        agent_prompt: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        audit: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        adr: None,
        recall: None,
        queue: None,
        block: crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        credentials: crate::attest::Credentials::new(ttl),
        // GENEROUS, unlike the shared `state_with` above, and it is load-bearing.
        // Valkey is unreachable here so D74 falls back to its local floor of
        // `rate / maxReplicas`; at `1:1` that floor is one token, and the SECOND
        // `tools/call` in a caching test would be a 429 rather than whatever the
        // credential bought. The limiter is not what these tests are measuring.
        limiter: crate::limit::Limiter::new(
            "127.0.0.1:1",
            None,
            crate::limit::Limits::parse("task.read=600:600", "600:600").expect("the limits parse"),
            std::time::Duration::from_millis(200),
            6,
            None,
        )
        .expect("the limiter opens"),
        allowed_origins: Vec::new(),
        trust: crate::source::TrustBoundary::Undeclared,
        credential_limits: unlimited_credentials(),
        admin_limits: unlimited_credentials(),
        bootstrap: crate::admin::BootstrapToken::disabled(),
        pre_minted_ids: crate::admin::PreMintedIds::Admitted,
        tools_poll_interval: std::time::Duration::from_secs(600),
        // NAME RESOLUTION IS ALWAYS ENFORCED (OQ2), so the harness loads the
        // org rows its calls claim. Each resolves to the id
        // `yadgar:project:<name>` (`Loaded::from_paths`).
        projects: std::sync::Arc::new(crate::project::Validator::new(
            harness_registry(),
            crate::upstream::Upstream::new(
                tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
                std::time::Duration::from_secs(30),
            ),
        )),
        broadcast: crate::registry_broadcast::Broadcast::disabled(),
    })
}

/// One `tools/call` carrying `token`, against `state`.
async fn tools_call_with(state: Arc<AppState>, token: &str) -> StatusCode {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": "find_tasks",
            "arguments": {},
        }
    });
    let req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, "find_tasks")
        .header("x-yadgar-project", "acme/demo")
        .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .expect("request");
    send(state, req).await.0
}

/// One `tools/call` against `state`, with each of the two identity-bearing
/// headers present or absent, returning the STATUS AND THE BODY.
///
/// **`tools_call_with` cannot express the requests below**, because it hardcodes
/// both headers and returns only the status. What ledger 739 is about is which
/// answer each ABSENCE earns, and the reason token that tells them apart lives in
/// the body — so a helper that drops the body can assert the fix only halfway.
async fn tools_call_omitting(
    state: Arc<AppState>,
    token: Option<&str>,
    project: Option<&str>,
) -> (StatusCode, Value) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": "find_tasks",
            "arguments": {},
        }
    });
    let mut req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, "find_tasks");
    if let Some(project) = project {
        req = req.header("x-yadgar-project", project);
    }
    if let Some(token) = token {
        req = req.header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = req.body(Body::from(body.to_string())).expect("request");
    send(state, req).await
}

/// The answer `iam` gives for a credential that IS live.
///
/// Both signals set, because `from_resolved` checks both: an empty `user_id` or a
/// zero lifetime is the negative answer, and a test built on either would be
/// refused before it reached the condition it means to exercise.
fn a_live_credential() -> crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
    crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
        user_id: "u-that-iam-resolved".to_string(),
        valid_for_seconds: 300,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Ledger 739: a missing workspace is a caller error, not a credential failure.
// ---------------------------------------------------------------------------

/// **A GOOD TOKEN AND NO `x-yadgar-project` IS A 400, NOT A 401.**
///
/// The defect this pins: an absent workspace header was refused as
/// `MissingIdentity` and mapped to `401 UNAUTHENTICATED`, so a caller whose
/// credential was perfect was told to re-authenticate against a condition
/// re-authenticating cannot fix. `yadgar/project/v1/project.proto` states the rule
/// on `ResolveProject`: "IT IS A CALLER ERROR AND MUST NOT BE RENDERED AS `401`."
///
/// **THROUGH THE `Iam` ARM, WHICH IS THE ONLY ARM THAT MAKES THE POINT.** Under
/// `TrustedHeaders` there is no credential to be good, so a 400 there would prove
/// nothing about the conflation. Here `iam` resolves the token — the stub answers
/// a live credential and the call reaches `from_resolved` — and the refusal is
/// raised AFTER the credential has been accepted. That is the arm a reader who
/// checked only the trusted-headers body concludes is inert.
///
/// **THE STATUS IS NOT THE WHOLE ASSERTION.** The JSON-RPC code stays
/// `INVALID_REQUEST` on both answers, so a client that could not read `data.reason`
/// would be back to string-matching English to tell a missing workspace from a
/// missing token.
#[tokio::test]
async fn a_resolved_credential_with_no_workspace_header_is_a_caller_error() {
    let (state, resolves) =
        state_resolving_to(a_live_credential(), std::time::Duration::from_secs(30)).await;

    let (status, body) = tools_call_omitting(state, Some("a-token-iam-resolves"), None).await;

    assert_eq!(
        resolves.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the credential must have been RESOLVED for this to be about the workspace \
         rather than about the token"
    );
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a valid credential with no workspace is a caller error; got {status}"
    );
    assert_eq!(
        body["error"]["data"]["reason"], "MISSING_WORKSPACE",
        "the reason must be machine-readable, not a sentence: {body}"
    );
    assert_eq!(body["error"]["data"]["header"], "x-yadgar-project");
    assert_eq!(body["error"]["code"], codes::INVALID_REQUEST);
}

/// **AND A MISSING CREDENTIAL IS STILL A 401.**
///
/// The other half, and the half a fix can quietly break: widening the new 400 to
/// cover the whole arm would turn every unauthenticated request into a caller
/// error and stop telling a client to authenticate at all. Separating the two is
/// the point of ledger 739, so the retained answer is asserted beside the changed
/// one — a suite that pinned only the new status would pass with the distinction
/// destroyed.
///
/// The workspace header IS present here, so the only thing missing is the token.
#[tokio::test]
async fn a_request_with_no_credential_is_still_unauthenticated() {
    let (state, resolves) =
        state_resolving_to(a_live_credential(), std::time::Duration::from_secs(30)).await;

    let (status, body) = tools_call_omitting(state, None, Some("acme/demo")).await;

    assert_eq!(
        resolves.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a credentialless request must be refused here rather than at `iam`"
    );
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a missing token is an authentication failure and owes a 401; got {status}"
    );
    assert_eq!(
        body["error"]["data"],
        Value::Null,
        "the 401 carries no structured reason: it is the answer that was deliberately \
         made opaque"
    );
}

/// One `tools/call` with a bearer token, against an `iam` that answers `answer`.
///
/// A FRESH state each time, so the credential cache built into it is cold — these
/// callers are asserting what `iam`'s answer buys, and a warm cache would make that
/// depend on which test ran first.
async fn tools_call_resolving_to(
    answer: crate::pb::yadgar::iam::v1::ResolveCredentialResponse,
) -> StatusCode {
    let (state, _) = state_resolving_to(answer, std::time::Duration::from_secs(30)).await;
    tools_call_with(state, "some-token").await
}

/// **A CREDENTIAL THAT DOES NOT RESOLVE IS A 401, AND `iam` REPORTS THAT AS `Ok`.**
///
/// This is the test for an authentication bypass that shipped in review: `iam-db`
/// answers an unknown, revoked, expired or soft-deleted credential with an EMPTY
/// response rather than an error — `iamdb.proto` says "Empty user_id means no live
/// credential matched. NOT an error… one is a 401, the other is a 503" — and the
/// gateway is the caller that owes the 401. Reading it as a success attested
/// `user_id: ""` for `Bearer <anything>`, made revocation and expiry inert, and
/// collapsed every bypasser into one D12 namespace.
///
/// **The two answers differ only in the response `iam` gives**, which is what makes
/// this an assertion about the rule rather than about a constant: identical request,
/// identical stub, one field changed.
#[tokio::test]
async fn a_credential_that_iam_does_not_recognise_is_refused() {
    let live = crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
        user_id: "u-that-iam-resolved".to_string(),
        valid_for_seconds: 300,
        ..Default::default()
    };
    // The negative answer, exactly as `iam` builds it: empty user, zero lifetime.
    let dead = crate::pb::yadgar::iam::v1::ResolveCredentialResponse::default();

    let attested = tools_call_resolving_to(live).await;
    let refused = tools_call_resolving_to(dead).await;

    assert_ne!(
        attested, refused,
        "a credential iam did not recognise must not buy what a live one buys"
    );
    assert_eq!(
        refused,
        StatusCode::UNAUTHORIZED,
        "an empty user_id is the negative answer and owes a 401"
    );
    // The live one gets through attestation and on to `task`, which is unreachable
    // here — a tool-level failure, which this server reports as 200 with `isError`.
    // The point is that it passed the boundary the other did not.
    assert_eq!(attested, StatusCode::OK);
}

/// **THE SECOND `tools/call` WITH THE SAME TOKEN REACHES `iam` ZERO TIMES.**
///
/// The end-to-end form of D72's cache, through the real handler, the real
/// `attest`, a real gRPC channel and a real server — so it asserts that the
/// gateway USES the cache, not merely that a cache exists. The unit tests in
/// `attest` drive `resolve_through` directly and could all pass while nothing
/// called it.
///
/// The assertion is the stub's own call counter. Asserting the status code
/// instead would pass identically with no cache at all, which is the check that
/// cannot fail.
#[tokio::test]
async fn a_repeated_token_is_resolved_once_and_a_different_one_is_not() {
    let (state, resolves) = state_resolving_to(
        crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
            user_id: "u-8823-only-iam-knows".to_string(),
            valid_for_seconds: 300,
            ..Default::default()
        },
        std::time::Duration::from_secs(30),
    )
    .await;
    let count = || resolves.load(std::sync::atomic::Ordering::SeqCst);

    assert_eq!(
        tools_call_with(Arc::clone(&state), "tok-repeated").await,
        StatusCode::OK
    );
    assert_eq!(count(), 1, "the first call resolves its credential");

    assert_eq!(
        tools_call_with(Arc::clone(&state), "tok-repeated").await,
        StatusCode::OK
    );
    assert_eq!(
        count(),
        1,
        "the second call must not reach iam — that hop is what this cache removes"
    );

    // AND THE CACHE IS NOT A BLANKET SKIP. A token this replica has not seen is
    // still resolved, which is what separates a cache from an authentication hole.
    assert_eq!(
        tools_call_with(Arc::clone(&state), "tok-never-seen").await,
        StatusCode::OK
    );
    assert_eq!(count(), 2, "an unseen token is resolved");
}

/// A junk token is refused ONCE and then refused from memory.
///
/// Attestation runs before D74's limiter — the bucket keys on the resolved user,
/// so there is nothing to spend until the credential resolves — which makes an
/// unauthenticated caller the only writer nothing throttles. Not caching the
/// refusal would leave a token-guessing run as an unthrottled amplifier onto
/// `iam`, which is the failure this cache exists to stop.
///
/// **AND THE REFUSAL MUST STAY A REFUSAL.** The second 401 is the assertion that a
/// remembered negative answer never becomes an attestation.
#[tokio::test]
async fn a_refused_token_is_refused_from_memory_and_not_from_iam() {
    let (state, resolves) = state_resolving_to(
        // Exactly what `iam` sends for a token it does not recognise.
        crate::pb::yadgar::iam::v1::ResolveCredentialResponse::default(),
        std::time::Duration::from_secs(30),
    )
    .await;
    let count = || resolves.load(std::sync::atomic::Ordering::SeqCst);

    for _ in 0..3 {
        assert_eq!(
            tools_call_with(Arc::clone(&state), "definitely-not-a-real-token").await,
            StatusCode::UNAUTHORIZED,
            "a cached refusal is still a refusal"
        );
    }
    assert_eq!(
        count(),
        1,
        "three attempts with one junk token cost iam one lookup"
    );
}

/// With the cache disabled, every call resolves again.
///
/// The revert path, asserted rather than assumed: `credentialCache.ttlSeconds: 0`
/// is the way back to the pre-cache behaviour without a new image, and a value
/// that quietly kept caching would be a revert that did not revert.
#[tokio::test]
async fn a_zero_ttl_puts_the_round_trip_back_on_every_call() {
    let (state, resolves) = state_resolving_to(
        crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
            user_id: "u-4402-only-iam-knows".to_string(),
            valid_for_seconds: 300,
            ..Default::default()
        },
        std::time::Duration::ZERO,
    )
    .await;

    for _ in 0..3 {
        assert_eq!(
            tools_call_with(Arc::clone(&state), "tok-repeated").await,
            StatusCode::OK
        );
    }
    assert_eq!(
        resolves.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "a zero TTL means the cache is off, not that it never expires"
    );
}

/// A zero lifetime is the same negative answer, from the other direction.
///
/// `iam` sets `valid_for_seconds: if resolved { 300 } else { 0 }`, so the two
/// signals always agree today. Checking both is what keeps an `iam` that later
/// regresses on one of them from being believed.
#[tokio::test]
async fn a_credential_with_no_lifetime_is_refused_even_with_a_user() {
    let inconsistent = crate::pb::yadgar::iam::v1::ResolveCredentialResponse {
        user_id: "u-with-no-lifetime".to_string(),
        valid_for_seconds: 0,
        ..Default::default()
    };
    assert_eq!(
        tools_call_resolving_to(inconsistent).await,
        StatusCode::UNAUTHORIZED
    );
}

/// A credential that cannot be RESOLVED is an upstream failure, not a refusal.
///
/// **This is `login_status`'s argument on the attested path.** `iam` here is
/// `connect_lazy` at a closed port, so the lookup fails in the transport and
/// arrives as `UNAVAILABLE`. Answering 401 would tell a person holding a perfectly
/// good token that it is invalid every time `iam` is down — and `yaadgaar` would
/// then discard a working credential and prompt for a fresh login. That is the
/// same lie `login_answer` rejects mapping-everything-to-401 for.
///
/// It is also the END-TO-END half of the property `opaque_status` pins over every
/// code: it proves the handler routes an upstream failure through that rule rather
/// than answering some other way.
#[tokio::test]
async fn a_credential_that_cannot_be_resolved_is_an_outage_and_not_a_refusal() {
    assert_eq!(
        tools_call_under(
            Attestation::Iam,
            Some("Bearer a-token-iam-cannot-be-asked-about")
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE,
    );
}

// ---------------------------------------------------------------------------
// What the handshake says this server IS.
// ---------------------------------------------------------------------------

/// `server/discover` reports the version the BUILD was stamped with.
///
/// **This handshake is the only thing an MCP client reads to learn what it is
/// talking to**, so a wrong number here is a wrong answer in a protocol response.
/// It served `env!("CARGO_PKG_VERSION")` — the manifest — and nothing has ever
/// written a version into that manifest: it said `0.1.0` while the tags ran to
/// `v0.8.1`. Every client was told `0.1.0` by a `v0.8.0` binary.
///
/// **BOTH ASSERTIONS ARE MUTATIONS THIS CATCHES**, which is the point of writing
/// two:
///
/// * Reverting the call site to `CARGO_PKG_VERSION` makes the first fail — the
///   stamped value and the manifest placeholder are different strings by
///   construction, in a release build and in a local one alike.
/// * Deleting the `cargo:rustc-env` line from `build.rs` makes `crate::VERSION`
///   fail to compile, so this file goes red rather than quietly asserting a
///   tautology. Verified by doing exactly that, not by reasoning about it.
///
/// The second assertion names the placeholder as a LITERAL rather than reading
/// `CARGO_PKG_VERSION`, so it keeps biting if somebody later writes a
/// plausible-looking number back into the manifest.
///
/// **`YADGAR_GATEWAY_VERSION=9.9.9 cargo test` is the end-to-end proof** that the
/// number travels from the environment through `build.rs` into the JSON, and it
/// needs no image build to run.
#[tokio::test]
async fn discover_reports_the_stamped_version_rather_than_the_manifest() {
    let (status, body) = rpc(DISCOVER, Some(1)).await;
    assert_eq!(status, StatusCode::OK);

    let reported = body["result"]["_meta"][meta_keys::SERVER_INFO]["version"]
        .as_str()
        .expect("serverInfo carries a version");

    assert_eq!(
        reported,
        crate::VERSION,
        "the handshake must report the stamped version"
    );
    assert_ne!(
        reported, "0.0.0",
        "the manifest placeholder must never reach a client"
    );
}

/// `tools/list` REPORTS THE INTERVAL THIS DEPLOYMENT WAS CONFIGURED WITH, NOT A
/// NUMBER COMPILED INTO THE BINARY.
///
/// The operator ruled that the GATEWAY names how often `yadgar-client` should
/// poll `tools/list`, rather than the client carrying its own constant — so
/// the value has to travel from `gateway.yaml` (`rotate::GatewayDocument`)
/// through `AppState` into this response, and this test is what proves the
/// wiring rather than the arithmetic. `437` is deliberately not a number this
/// binary could produce by accident: it is neither the real shipped value
/// (600) nor `state`'s test default (also 600, chosen to look production-like
/// specifically so a passing generic test could never be mistaken for this
/// one). A future compiled-in fallback that happened to read 600 would still
/// go red here.
///
/// **MUTATION THIS CATCHES:** deleting the `_meta` object `tools_list` builds
/// turns this red (the key is simply absent). Renaming the literal inside
/// [`meta_keys::TOOLS_POLL_INTERVAL_SECONDS`] independently turns
/// `the_strings_a_client_has_to_spell_exactly_are_pinned_as_literals` red in
/// `mcp/tests.rs` — this test alone cannot see a rename, because it reads
/// through the same constant the production code writes through.
#[tokio::test]
async fn tools_list_reports_the_gateways_chosen_poll_interval() {
    let mut state = state(Vec::new());
    Arc::get_mut(&mut state)
        .expect("the state is not shared yet")
        .tools_poll_interval = std::time::Duration::from_secs(437);

    let req = post()
        .body(Body::from(envelope(TOOLS_LIST, Some(1)).to_string()))
        .expect("request");
    let (status, body) = send(state, req).await;
    assert_eq!(status, StatusCode::OK);

    let reported = body["result"]["_meta"][meta_keys::TOOLS_POLL_INTERVAL_SECONDS]
        .as_u64()
        .expect("_meta carries the poll interval, as a number of seconds");

    assert_eq!(
        reported, 437,
        "the gateway must report the interval THIS deployment was configured with"
    );
}

// ---------------------------------------------------------------------------
// THE REQUEST-ONLY LINE (task 624).
//
// `opaque_status` collapses everything `iam` answers that is not
// `UNAUTHENTICATED` into one 503, and it must keep doing so: the codes coming
// BACK cannot be told apart by which side of a lookup they came from, which is
// the argument written out on `opaque_status` itself. So the only refusals this
// server can state SHARPLY are the ones it decides from the request ALONE,
// before anything is sent. Those disclose nothing, because the answer does not
// depend on any stored state: a 900-byte password is a 900-byte password whether
// or not the account exists.
//
// The tests below pin BOTH halves of that line — what is refused here, and what
// is deliberately NOT.
// ---------------------------------------------------------------------------

/// A label past the column is the gateway's own 400 on BOTH unauthenticated paths.
///
/// **THIS IS THE DEFECT TASK 624 NAMES.** `iam` refuses an over-long label with
/// `INVALID_ARGUMENT`, `opaque_status` collapses that to 503, and the person who
/// typed a long machine name is told login is unavailable. Nothing was
/// unavailable; their request was malformed, and this server could have said so
/// without asking anybody.
///
/// **256 IS A TYPED LITERAL AND NAMES NO CONSTANT** (ADR-0573). Written as
/// `MAX_LABEL_CHARS + 1` this test would agree with the constant whatever the
/// constant said, which is the failure it exists to catch.
#[tokio::test]
async fn a_label_past_the_column_is_a_400_rather_than_an_opaque_503() {
    let past = "l".repeat(256);
    for (path, (status, body)) in [
        (
            "/auth/login",
            login_post(&format!(
                r#"{{"username":"u","password":"p","label":"{past}"}}"#
            ))
            .await,
        ),
        (
            "/auth/enrol",
            enrol_post(&format!(
                r#"{{"secret":"s","password":"p","label":"{past}"}}"#
            ))
            .await,
        ),
    ] {
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{path}: a label this server can measure itself must not be reported \
             as an outage; got {body}"
        );
        assert!(body.contains("label"), "{path}: got {body}");
    }
}

/// The LAST label the column holds is NOT refused, and it is counted in CHARACTERS.
///
/// Pinning both sides, per ADR-0565: 255 is the last granted value and 256 is the
/// first refused one above. A one-sided test passes for a bound set anywhere
/// below it — and a bound set too tight here is worse than the defect, because it
/// turns a working request into a 400 the caller cannot appeal.
///
/// **AND THE UNIT IS CHARACTERS, WHICH IS THE CASE A BYTE COUNT GETS WRONG.**
/// The column is `label VARCHAR(255)` on utf8mb4 and `VARCHAR(n)` there bounds
/// CHARACTERS, so 255 four-byte codepoints is 1020 bytes and stores fine. A
/// `.len()` check here would refuse it — inventing a refusal `iam` does not have,
/// which is the one thing an edge check must never do.
///
/// A 503 is the PASS here: it means the request went upstream to the unreachable
/// `iam` rather than being stopped at the edge.
#[tokio::test]
async fn the_last_label_the_column_holds_reaches_iam_and_is_counted_in_characters() {
    for label in [
        "l".repeat(255),
        "\u{1F600}".repeat(255),
        "\u{1F600}".repeat(100),
    ] {
        for (path, (status, body)) in [
            (
                "/auth/login",
                login_post(&format!(
                    r#"{{"username":"u","password":"p","label":"{label}"}}"#
                ))
                .await,
            ),
            (
                "/auth/enrol",
                enrol_post(&format!(
                    r#"{{"secret":"s","password":"p","label":"{label}"}}"#
                ))
                .await,
            ),
        ] {
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{path}: {} characters is {} bytes and the column stores it, so \
                 this must reach iam rather than being refused here; got {body}",
                label.chars().count(),
                label.len()
            );
        }
    }
}

/// A password past what `iam` will hash is a 400 on `/auth/enrol`, and NOT on login.
///
/// **THE ASYMMETRY IS DELIBERATE AND IT IS NOT AN OVERSIGHT TO TIDY.**
/// `iam::validate_redemption` bounds `RedeemEnrolmentRequest.password` because
/// that path HASHES the password before the secret is looked up, so an unbounded
/// input there is work a stranger can ask for. `Login` has no such bound: it
/// verifies against a stored hash and answers 401. An edge check must refuse only
/// what `iam` would refuse — a bound invented here turns a request `iam` accepts
/// into a 400 no upstream would have given, which is a defect wearing the shape
/// of a fix.
///
/// 1025 and 1024 are typed literals for the reason on the label rows above.
#[tokio::test]
async fn a_password_past_what_iam_will_hash_is_a_400_on_enrol_only() {
    let past = "p".repeat(1025);
    let (status, body) = enrol_post(&format!(r#"{{"secret":"s","password":"{past}"}}"#)).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "enrol hashes before it looks the secret up, so this is refusable from \
         the request alone; got {body}"
    );
    assert!(body.contains("password"), "got {body}");

    // THE LAST ONE `iam` WILL HASH goes upstream.
    let last = "p".repeat(1024);
    let (status, _) = enrol_post(&format!(r#"{{"secret":"s","password":"{last}"}}"#)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // AND LOGIN DOES NOT BORROW THE BOUND. `iam::login` accepts any password and
    // answers 401; refusing here would be a rule the contract does not have.
    let (status, _) = login_post(&format!(r#"{{"username":"u","password":"{past}"}}"#)).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "login has no password bound in iam, so the gateway must not invent one"
    );
}

/// An EMPTY password is a 400 on `/auth/enrol`, and is left alone on login.
///
/// `{"password":""}` is `Some("")`, so it passes the required-fields check and
/// reaches `iam` — which refuses it on enrol ("a password nobody typed is not a
/// password") and does NOT on login, where it is simply a wrong password and a
/// 401. The same asymmetry as the length bound above, from the same rule.
#[tokio::test]
async fn an_empty_password_is_a_400_on_enrol_only() {
    let (status, body) = enrol_post(r#"{"secret":"s","password":""}"#).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");

    let (status, _) = login_post(r#"{"username":"u","password":""}"#).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "an empty password on login is a wrong password, and iam answers it 401 \
         after a full verification — a 400 here would be a second way for this \
         endpoint to answer"
    );
}

/// THE FIELD THE GATEWAY DELIBERATELY DOES NOT CHECK, pinned so nobody adds one.
///
/// **REQUEST-ONLY IS NECESSARY AND NOT SUFFICIENT, and `secret` is the case that
/// proves it.** A length or charset bound on an enrolment secret IS computable
/// from the request alone — so it passes the test every other check on this list
/// passes — and `iam` refuses to check it anyway, in those words: "a shape check
/// on it would be a second way for this endpoint to answer, told apart from the
/// first by its status code."
///
/// The contract requires ONE FAILURE, NOT THREE: an unknown secret, a spent one
/// and an expired one are one answer. A caller holding a REAL secret that
/// happened to fail a shape check would get a 400 where the contract promises a
/// 401 — and the difference between the two statuses is exactly the oracle. So an
/// empty secret, a huge one and a malformed one all go upstream and are refused
/// as unknown, which is what they are.
#[tokio::test]
async fn the_enrolment_secret_is_never_shape_checked_here() {
    for secret in ["", &"s".repeat(4096), "\u{0000}not a ulid"] {
        let body = json!({ "secret": secret, "password": "p" }).to_string();
        let (status, answered) = enrol_post(&body).await;
        assert_ne!(
            status,
            StatusCode::BAD_REQUEST,
            "a shape check on `secret` is a second way for this endpoint to \
             answer, and the status is what tells it from the first: {answered}"
        );
    }
}

/// THE USERNAME IS NEVER BOUNDED HERE EITHER, and for a different reason.
///
/// `iam::login` turns a username into a fixed-width HMAC blind index, so no
/// length of username can trouble any column on that path and `iam` states no
/// bound. A bound invented here would refuse a request `iam` answers.
///
/// It is ALSO the row that would redden `estate`'s C-03 if it were ever added
/// carelessly: that contract sends a deliberately unknown username and requires
/// the answer to be byte-identical to a known username with a wrong password. A
/// gateway that answered 400 for some usernames and 401 for others would be an
/// account-enumeration oracle keyed on whatever the check measured.
#[tokio::test]
async fn a_username_is_never_bounded_here() {
    // AN EMPTY USERNAME IS IN THIS LIST, AND IT IS NOT THE CASE
    // `a_missing_field_is_a_400` COVERS. That row refuses an ABSENT `username`; a
    // present-but-empty one is `Some("")`, passes the required-fields check, and
    // goes upstream, where `iam` blind-indexes it, verifies against the dummy hash
    // and answers 401. Measured rather than assumed — that row's doc comment reads
    // as though the empty string were covered, and it is not.
    for username in ["", &"u".repeat(4096), "\u{1F600}".repeat(600).as_str()] {
        let body = json!({ "username": username, "password": "p" }).to_string();
        let (status, answered) = login_post(&body).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "iam bounds no username, so neither does this: {answered}"
        );
    }
}

// ---------------------------------------------------------------------------
// The administrative surface: POST /admin/* (ADR-0492, D73, ledger 638)
// ---------------------------------------------------------------------------
//
// **Every test below is a REFUSAL**, and that is the shape rather than an
// accident of what was easy to write. Plan §9 states it once for the whole
// surface: "every control in this plan is a per-handler function call in a
// language whose compiler cannot notice one is missing. So for each control, the
// test is not 'does the path work' but 'does the path refuse'." The positive
// halves — an administrator admitted, an actor stamped — need an `iam` that
// answers, and live in `tests/admin_http.rs`.

/// The administrative paths that read their body before authorising, with a
/// body each verb accepts from the bootstrap token. `set-user-admin` was the
/// third until team access stage 10 retired it.
const ADMIN_PATHS: [(&str, &str); 2] = [
    (
        "/admin/create-user",
        r#"{"external_id":"ada","display_name":"Ada","user_id":"u"}"#,
    ),
    ("/admin/issue-enrolment", r#"{"user_id":"yadgar:user:x"}"#),
];

/// POST to an administrative path against `state`, with optional headers.
async fn admin_post(
    state: Arc<AppState>,
    path: &str,
    body: &str,
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut req = HttpRequest::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json");
    for (name, value) in extra {
        req = req.header(*name, *value);
    }
    let req = req
        .body(Body::from(body.to_string()))
        .expect("the request builds");
    let resp = router(state)
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("a body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The body limit covers every administrative route.
///
/// **THE ROW §9 NAMES, AND ITS OWN WORDS ARE "THE COMMENT IS NOT THE CHECK".**
/// `Router::layer` applies only to routes registered above it, so an `/admin`
/// route added below the `.layer(...)` call compiles, serves, passes every other
/// test in this file, and accepts a body of any size — on the surface whose prize
/// is an administrator. `http.rs:203-206` says exactly this in advance and said
/// it before the mistake was available to make.
#[tokio::test]
async fn the_body_limit_covers_every_admin_route() {
    let huge = format!(
        r#"{{"external_id":"{}","display_name":"a","user_id":"u"}}"#,
        "u".repeat(2_000_000)
    );
    for (path, _) in ADMIN_PATHS {
        let (status, _) = admin_post(state(Vec::new()), path, &huge, &[]).await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "the 1MiB limit must apply to {path}: a route registered below the layer would take a \
             body of any size"
        );
    }
}

/// GET is 405 on the administrative paths, as it is on every other.
#[tokio::test]
async fn the_admin_routes_are_post_only() {
    for (path, _) in ADMIN_PATHS {
        let req = HttpRequest::builder()
            .method(Method::GET)
            .uri(path)
            .body(Body::empty())
            .expect("the request builds");
        let status = router(state(Vec::new()))
            .oneshot(req)
            .await
            .expect("the router answers")
            .status();
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
    }
}

/// **THE ROW THAT MAKES STEP 3 LOAD-BEARING, in its cheapest form.**
///
/// §9: "The field is carried into `Attested` and no handler reads it. Every test
/// passes; every admin route is open." A caller who attests successfully and is
/// NOT an administrator must be refused.
///
/// `Attestation::TrustedHeaders` resolves no credential, so `Attested::is_admin`
/// is `false` there by construction — which makes this the non-administrator
/// every administrative route has to refuse. The half this CANNOT prove is that
/// `is_admin: true` is ever read from `iam`'s answer; that is
/// `tests/admin_http.rs`'s, and it is the half a hardcoded `false` would still
/// pass.
///
/// **403 AND NOT 401.** The caller has said who they are and the answer is that
/// they may not do this. A 401 would send them to re-authenticate against a
/// condition re-authenticating cannot fix.
#[tokio::test]
async fn a_non_administrator_is_refused_every_admin_verb() {
    for (path, body) in ADMIN_PATHS {
        let (status, answer) = admin_post(
            state(Vec::new()),
            path,
            body,
            &[
                ("x-yadgar-user", "ada"),
                ("x-yadgar-project", "acme/demo"),
                (axum::http::header::AUTHORIZATION.as_str(), "Bearer a-token"),
            ],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{path} must refuse a caller who is not an administrator; got {answer}"
        );
    }
}

// ---- The bootstrap token's exclusions (§3.3) --------------------------------
//
// §9: "The exclusions are the contract; the inclusions are the feature."

const BOOTSTRAP_HEADER_NAME: &str = "x-yadgar-bootstrap-token";
const BOOTSTRAP_SECRET: &str = "a-bootstrap-token-for-this-file";

/// POST carrying the bootstrap token, against a gateway that holds it.
async fn bootstrap_post(path: &str, body: &str) -> (StatusCode, Value) {
    admin_post(
        state_bootstrapped(BOOTSTRAP_SECRET),
        path,
        body,
        &[(BOOTSTRAP_HEADER_NAME, BOOTSTRAP_SECRET)],
    )
    .await
}

/// A negative test per EXCLUDED verb, which is the §9 row verbatim.
///
/// **RENAMED FROM `..._on_every_verb_outside_its_two`, AND THE ISSUE-ENROLMENT
/// ROW MOVED RATHER THAN DELETED.** ADR-0655 admits the bootstrap token to
/// `IssueEnrolment`, so its row stopped being a refusal — but the row could not
/// stay here even as a positive one: this file points `iam` at a CLOSED PORT, so
/// an admitted enrolment now reaches the upstream, fails to connect, and renders
/// the opaque 503. Asserting that would pin a transport failure rather than a
/// grant. The row's replacement is the pair in `tests/admin_http.rs`, against a
/// stub `iam` that answers — `the_bootstrap_path_demands_a_zero_credential_admin_on_the_wire`
/// and `an_upstream_permission_denied_on_enrolment_is_one_403_with_one_body` —
/// which is strictly stronger, because it asserts the DEMAND that travelled and
/// not merely the status that came back.
///
/// The row below is the must-not-break proof: the token still cannot create an
/// ordinary account. (The demotion row went with `set-user-admin`, retired at
/// team access stage 10.)
#[tokio::test]
async fn the_bootstrap_token_is_refused_an_ordinary_account() {
    let (status, answer) = bootstrap_post(
        "/admin/create-user",
        r#"{"external_id":"ada","display_name":"Ada"}"#,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an ORDINARY account is a power ADR-0492 never granted an unattributable credential. \
         Got {answer}"
    );
}

/// A WRONG token on a granted verb is refused.
#[tokio::test]
async fn a_wrong_bootstrap_token_is_refused_on_a_granted_verb() {
    let (status, _) = admin_post(
        state_bootstrapped(BOOTSTRAP_SECRET),
        "/admin/create-user",
        r#"{"external_id":"ada","display_name":"Ada","user_id":"u"}"#,
        &[(BOOTSTRAP_HEADER_NAME, "not-the-token")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// The acceptance counter is emitted when the token is ACCEPTED, and only then.
///
/// **BOTH DIRECTIONS, because either half alone is worthless.** A test that only
/// watched the accepted case would pass against a counter incremented
/// unconditionally at the top of `bootstrap_authority` — a series that fires on
/// every wrong guess, which is an alert nobody can leave enabled. A test that
/// only watched the refused case would pass against a counter that is never
/// emitted at all, which is the shape `gateway`#59's own review found elsewhere
/// in this estate: a metric that could be DELETED OUTRIGHT with every suite
/// still green.
///
/// That matters more here than an ordinary missing assertion would. ADR-0492's
/// risk acceptance rests on a leak being noticed; the log line that used to be
/// the whole of "noticed" dies with the pod; and `deploy`'s
/// `BootstrapTokenAccepted` rule is written against this series EXISTING. A
/// counter nobody emits renders as a deployment where the bootstrap token has
/// never been accepted — indistinguishable, to an operator, from one where it
/// has.
///
/// MUTATION THIS CATCHES: delete the `metrics::counter!` line at the
/// `Bootstrap::Accepted` arm. Nothing else in this repository reds.
#[test]
fn an_accepted_bootstrap_token_is_counted_and_a_refused_one_is_not() {
    // The accepted half. `create-user` with a pre-minted `user_id` is one of
    // the bootstrap token's two grants, so `authorise` reaches the
    // `Bootstrap::Accepted` arm. This state's `iam` points at nothing, so the call fails AFTER the
    // authorisation decision — which is the point rather than a limitation: the
    // counter records the DECISION, not the outcome of the work it authorised.
    let (accepted, status, answer) = count_bootstrap_acceptances(|| {
        bootstrap_post(
            "/admin/create-user",
            r#"{"external_id":"ada","display_name":"Ada","user_id":"u"}"#,
        )
    });
    assert_ne!(
        status,
        StatusCode::FORBIDDEN,
        "the token matched, so this request must not be refused: {answer}"
    );
    assert_eq!(
        accepted, 1,
        "an accepted bootstrap token must leave a record that outlives the pod"
    );

    // The refused half — the SAME granted verb and the same body, so the only
    // difference between the two runs is whether the presented token matched.
    let (refused, status, answer) = count_bootstrap_acceptances(|| async {
        admin_post(
            state_bootstrapped(BOOTSTRAP_SECRET),
            "/admin/create-user",
            r#"{"external_id":"ada","display_name":"Ada","user_id":"u"}"#,
            &[(BOOTSTRAP_HEADER_NAME, "not-the-token")],
        )
        .await
    });
    // **THE BODY, NOT MERELY THE STATUS**, because a 403 on this path is NOT
    // proof that the secret was ever compared. `bootstrap_authority` refuses an
    // EXCLUDED VERB with a 403 before it looks at the secret at all — the
    // unconfigured refusals are 503 rather than 403, so the excluded verb is the
    // only pre-comparison case that collides here, and one is enough. Asserting
    // the status alone would let the `== 0` below pass against a gateway that
    // never reached the comparison, and then this half would prove nothing about
    // the counter. The two bodies are what separate them: the pre-comparison
    // refusal says "the bootstrap token may only create the declared first
    // administrator or issue an enrolment the enrolment predicate admits"
    // (reworded by ADR-0655, by team access stage 3b, and by stage 10), and
    // this one is the `Bootstrap::Refused` arm's own.
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        answer.get("error"),
        Some(&json!("the bootstrap token is not accepted here")),
        "the request must reach the comparison and be refused BY it"
    );
    assert_eq!(
        refused, 0,
        "a wrong token is a refusal, not an acceptance: a counter that fired on both would page \
         on every guess and could not be left enabled"
    );
}

/// Drive one administrative request under a LOCAL recorder, and report how many
/// times [`crate::admin::ACCEPTED`] was incremented, beside the answer.
///
/// A local recorder rather than `metrics::set_global_recorder`, and a plain
/// `#[test]` driving a current-thread runtime rather than `#[tokio::test]`:
/// `with_local_recorder` is THREAD-LOCAL and this binary runs its tests in
/// parallel, so a global one would race every other emitter.
fn count_bootstrap_acceptances<F, Fut>(request: F) -> (u64, StatusCode, Value)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = (StatusCode, Value)>,
{
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let (status, answer) =
        metrics::with_local_recorder(&recorder, || rt.block_on(async { request().await }));

    // ONE SNAPSHOT. `Snapshotter::snapshot` DRAINS the registry, so a second call
    // would look at nothing.
    let emitted = snapshotter.snapshot().into_vec();
    // LENGTH FIRST, for the reason the origin-refusal test in this file gives: a
    // `metrics-util` resolving against another `metrics` major links a SECOND
    // facade, and then this snapshot is empty and everything built on it passes
    // vacuously — including, and most dangerously, the `== 0` assertion.
    assert!(
        !emitted.is_empty(),
        "the recorder saw no metric at all, which is what a second metrics facade in the tree \
         looks like"
    );

    let counted = emitted
        .iter()
        .filter(|(key, _, _, _)| key.key().name() == crate::admin::ACCEPTED)
        .map(|(_, _, _, value)| match value {
            metrics_util::debugging::DebugValue::Counter(n) => *n,
            other => panic!("{} is a counter, got {other:?}", crate::admin::ACCEPTED),
        })
        .sum();
    (counted, status, answer)
}

/// A bootstrap request NEVER falls back to the attested path.
///
/// If it did, "no actor on the bootstrap path" would stop being structural: a
/// request carrying both credentials could acquire an identity and stamp it, and
/// which mechanism admitted a call would depend on which check happened to run
/// first.
///
/// **THE EXCLUDED REQUEST IS AN ORDINARY ACCOUNT, AND THE BODY IS ASSERTED.**
/// This test used to drive `/admin/issue-enrolment`, which ADR-0655 admits, and
/// then a `set-user-admin` demotion, which team access stage 10 retired with the
/// route. A `create-user` without a `user_id` is still excluded from the
/// bootstrap token and reads its body before authorising, as the demotion did.
///
/// Asserting the STATUS alone would not have proved the property even before:
/// this file attests through `TrustedHeaders`, where `is_admin` is `false` by
/// construction, so a fallback to the attested path answers 403 as well. The two
/// refusals are told apart only by their bodies, and this is the bootstrap verb
/// gate's own.
#[tokio::test]
async fn a_bootstrap_request_never_falls_back_to_the_attested_path() {
    let (status, answer) = admin_post(
        state_bootstrapped(BOOTSTRAP_SECRET),
        "/admin/create-user",
        r#"{"external_id":"ada","display_name":"Ada"}"#,
        &[
            (BOOTSTRAP_HEADER_NAME, BOOTSTRAP_SECRET),
            ("x-yadgar-user", "ada"),
            ("x-yadgar-project", "acme/demo"),
            (axum::http::header::AUTHORIZATION.as_str(), "Bearer a-token"),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the bootstrap header decides the path; presenting a credential beside it must not open \
         the verb the token is excluded from"
    );
    assert_eq!(
        answer.get("error"),
        Some(&json!(
            "the bootstrap token may only create the declared first administrator or issue an \
             enrolment the enrolment predicate admits"
        )),
        "and it must be the BOOTSTRAP verb gate that refused it, not the attested path's \
         non-administrator refusal — the two are both 403 and the body is what separates them"
    );
}

// ---- The absent secret, both halves (§7.2) ----------------------------------

/// §7.2 rule 1: an absent secret DISABLES the path, with a status naming the
/// missing configuration.
///
/// **AND THE BODY IS ASSERTED, not only the status.** "Refused by the disable
/// path rather than by a comparison" is a claim no test can make if both answers
/// are the same 403 — the distinct message is the only thing that discriminates
/// them, which is why the Secret's own manifest requires one.
#[tokio::test]
async fn an_absent_bootstrap_secret_disables_the_path_naming_the_configuration() {
    for (path, body) in ADMIN_PATHS {
        let (status, answer) = admin_post(
            // NO SECRET: the shipped state until the chart mounts one.
            state(Vec::new()),
            path,
            body,
            &[(BOOTSTRAP_HEADER_NAME, BOOTSTRAP_SECRET)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}: an unmounted Secret is an operator problem, not a permission one"
        );
        assert_eq!(
            answer["error"],
            json!("the bootstrap token is not configured"),
            "{path}: the refusal must NAME the missing configuration, or nothing distinguishes it \
             from a comparison that failed"
        );
    }
}

/// §7.2 rule 2, and it is a DIFFERENT bug from rule 1.
///
/// **A constant-time comparator over two empty inputs returns TRUE.** So the
/// request that matters here is the one presenting an EMPTY token against a
/// gateway holding no secret: a comparator reached at all would answer "equal"
/// and hand a stranger an administrator. It must be refused by the disable path,
/// which the body assertion is what proves.
#[tokio::test]
async fn an_empty_bootstrap_token_against_no_secret_is_refused_by_the_disable_path() {
    let (status, answer) = admin_post(
        state(Vec::new()),
        "/admin/create-user",
        r#"{"external_id":"ada","display_name":"Ada","user_id":"u"}"#,
        &[(BOOTSTRAP_HEADER_NAME, "")],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "an empty presented token against an absent secret must be the DISABLED answer"
    );
    assert_eq!(
        answer["error"],
        json!("the bootstrap token is not configured"),
        "and it must arrive by the disable path, never by a comparison that happened to match"
    );
}

/// The fourth cell of the matrix: a secret IS configured and the caller presents
/// an empty token.
#[tokio::test]
async fn an_empty_bootstrap_token_against_a_configured_secret_is_refused() {
    let (status, answer) = admin_post(
        state_bootstrapped(BOOTSTRAP_SECRET),
        "/admin/create-user",
        r#"{"external_id":"ada","display_name":"Ada","user_id":"u"}"#,
        &[(BOOTSTRAP_HEADER_NAME, "")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        answer["error"],
        json!("the bootstrap token is not accepted here"),
        "a configured secret refuses an empty token as a REFUSAL, not as a missing configuration"
    );
}

// ---- Request-only refusals, decided before anything is sent -----------------

#[tokio::test]
async fn an_unparseable_admin_body_is_a_400() {
    for (path, _) in ADMIN_PATHS {
        let (status, _) = admin_post(state(Vec::new()), path, "not json", &[]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
}

// ---------------------------------------------------------------------------
// Ledger 881: the project a caller claims, resolved end to end.
// ---------------------------------------------------------------------------

/// The paths stage 3 will seed a corner of: one namespace ANCHOR and one project
/// beneath it.
///
/// Spelled here rather than shared with `crate::project::tests`, because what
/// this file asserts is the ANSWER a caller reads, and a fixture shared with the
/// classifier's own tests would let one edit move both.
const SEEDED: [&str; 2] = ["yadgarhq", "yadgarhq/docs"];

/// A state whose registry is loaded, under a chosen validation mode.
fn state_validating() -> Arc<AppState> {
    let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
    Arc::get_mut(&mut state)
        .expect("the state is not shared yet")
        .projects = Arc::new(crate::project::Validator::new(
        crate::project::Registry::loaded_with(SEEDED.iter().map(|p| (*p).to_string())),
        crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
    ));
    state
}

/// One `tools/call` naming `project`, against a state whose registry is loaded.
fn call_claiming(project: &str) -> (StatusCode, Value, Snapshot) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": "find_tasks",
            "arguments": {},
        }
    });
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let (status, answer) = metrics::with_local_recorder(&recorder, || {
        rt.block_on(async {
            let req = post()
                .header(headers::METHOD, "tools/call")
                .header(headers::NAME, "find_tasks")
                .header("x-yadgar-user", "max")
                .header("x-yadgar-project", project)
                .header("x-yadgar-instance", "i-1")
                .body(Body::from(body.to_string()))
                .expect("request");
            send(state_validating(), req).await
        })
    });
    (status, answer, reasons(snapshotter))
}

/// Which `{name, label}` pairs the recorder saw for the two project series.
type Snapshot = std::collections::BTreeSet<(String, String)>;

fn reasons(snapshotter: metrics_util::debugging::Snapshotter) -> Snapshot {
    let emitted = snapshotter.snapshot().into_vec();
    // LENGTH FIRST, for the reason every other snapshot in this file gives: a
    // `metrics-util` resolving against another `metrics` major links a SECOND
    // facade, and then the set below is empty and the absence assertions pass
    // vacuously.
    assert!(
        !emitted.is_empty(),
        "the recorder saw no metric at all, which is what a second metrics facade in the tree \
         looks like"
    );
    emitted
        .iter()
        .flat_map(|(key, _, _, _)| {
            key.key()
                .labels()
                .map(|l| (key.key().name().to_string(), l.value().to_string()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// An unregistered name: 400, the machine token, and no echo (always enforced,
/// OQ2).
#[test]
fn under_enforcement_the_same_call_is_refused_with_its_reason_token() {
    let (status, body, counted) = call_claiming("yadgarhq/gateway");
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body.pointer("/error/data/reason"),
        Some(&json!("PROJECT_UNREGISTERED_ORG")),
        "a client branches on the token rather than on English: {body}"
    );
    assert!(
        counted.contains(&(
            "yadgar_gateway_project_refusal_total".to_string(),
            "PROJECT_UNREGISTERED_ORG".to_string()
        )),
        "the same series increments across the flip, so a dashboard reads continuously: \
         {counted:?}"
    );
}

/// A MALFORMED WORKSPACE IS NEVER ECHOED BACK.
///
/// `project-db`'s `validate` refuses an over-long value without repeating it, on
/// the ground that a caller must not decide how large this service's log lines
/// are — and a value that failed the grammar may hold anything at all. The rule
/// applies at this boundary too, and this is the assertion that keeps it.
#[test]
fn a_malformed_workspace_is_refused_without_echoing_it() {
    let (status, body, counted) = call_claiming("sentinel not a path/at all");
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body.pointer("/error/data/reason"),
        Some(&json!("PROJECT_INVALID"))
    );
    assert!(
        !body.to_string().contains("sentinel"),
        "the caller's value must not come back: {body}"
    );
    assert!(
        counted.contains(&(
            "yadgar_gateway_project_refusal_total".to_string(),
            "PROJECT_INVALID".to_string()
        )),
        "{counted:?}"
    );
}

/// A GATEWAY WITH NO REGISTRY ANSWERS 503, not 400 (ADR-0674).
///
/// The distinction is the ADR's requirement: an operator must be able to tell
/// "your project is unregistered" from "this gateway has no registry yet", and a
/// caller told 400 would stop retrying something worth retrying.
#[test]
fn with_no_registry_an_enforcing_gateway_answers_an_availability_failure() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let (status, body) = rt.block_on(async {
        // BUILT INSIDE THE RUNTIME: `connect_lazy` registers with the tokio
        // reactor and panics outside one.
        let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
        Arc::get_mut(&mut state)
            .expect("the state is not shared yet")
            .projects = Arc::new(crate::project::Validator::new(
            crate::project::Registry::never_loaded(),
            crate::upstream::Upstream::new(
                tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
                std::time::Duration::from_secs(30),
            ),
        ));
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "_meta": {
                    meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                    meta_keys::CLIENT_CAPABILITIES: {},
                },
                "name": "find_tasks",
                "arguments": {},
            }
        });
        let req = post()
            .header(headers::METHOD, "tools/call")
            .header(headers::NAME, "find_tasks")
            .header("x-yadgar-user", "max")
            .header("x-yadgar-project", "yadgarhq/docs")
            .body(Body::from(body.to_string()))
            .expect("request");
        send(state, req).await
    });
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body.pointer("/error/data/reason"),
        Some(&json!("PROJECT_REGISTRY_UNAVAILABLE")),
        "and the reason is distinct from every refusal reason: {body}"
    );
}

/// `edit_task` and `transition_task` through the real router, against a fake
/// `task`. A child module so it reaches this file's harness without widening
/// any of it.
mod task_tools;

/// The ledger 1284 ordering between the client's bound and the gateway's
/// own waits, pinned against the chart's `task` maximum.
mod request_deadlines;

/// ADR-1019: every `iam` call states its deadline as `grpc-timeout`, and a
/// stalled `iam` still gets the answer it always got.
mod deadline;

/// What each upstream is handed as D67's join key (ledger 1248).
mod request_id;

/// ADR-0941 through the router: archived projects refuse writes, serve reads.
mod archived;

/// `/admin/revoke-credentials` (ADR-0945): the canonical id check and the
/// refusals that need no answering `iam`.
mod revoke;

/// `/admin/list-credentials` and `/admin/revoke-credential` (ADR-0972 (2)):
/// the refusals that need no answering `iam`.
mod credentials;

/// `PROJECT_NOT_MEMBER` through the router: every tool, the 403, and one
/// answer for every non-owner (`plans/project-membership.md` car P3).
mod not_member;

/// Team grants through the router (`plans/team-access.md` stage 8): attested
/// teams reach the check, the two 403s, and `list_projects`.
mod org_grants;

/// ADR-0959: `GET /auth/whoami` answers the caller's own id and `local/`
/// segment, and refuses exactly as an attested `/admin` route does.
mod whoami;

/// Names to ids through the router (projects PX6): the id `task` receives,
/// the read set, and the child-row write refusal.
mod answers_name_project;
mod names_to_ids;

/// Yaadgaar #687 (option A): every task answer names its project.
mod scope_project;

/// `POST /project/{create,rename,archive,unarchive}` through the router
/// (projects PX6): the trusted-headers refusal, the relayed refusals, the
/// reload and the broadcast.
mod project_routes;

/// Stage 5's stamping through the router: the resolved path and `exact` under
/// enforcement, and the counting body byte-identical to before.
mod stamping;

/// Tag S8: the four `/admin/*-tag` curation routes against a `tag` that
/// answers, and the ADR-1645 refusal mapping.
mod tag_admin;

/// P15 (ADR-1818): `Scope.project_class` as `task` receives it, attested from
/// the resolved row's kind and never from the request.
mod project_class;

/// P15: the `ResolveProject` fallback words a refusal and never stamps a Scope.
mod fallback_class;

/// Wiki W6: whether the six wiki tools are offered (ADR-1851), and that no
/// page or tag text reaches a log line (#1247), through the real router.
mod wiki_tools;

/// Queue QU8: the notice attach, its bound and breaker, and the queued
/// `create_memory`, through the real router.
mod notices;

/// Block B6: the five block tools (ADR-1692) against a `block` stub that
/// records what reached it.
mod block_tools;

/// Agent-prompt AP6: the seven agent-prompt tools (ADR-1684) against an
/// `agent-prompt` stub, and what one deployment offers (ADR-1851).
mod agent_prompt_tools;

/// Adr S7: the five adr tools (ADR-1640) against an `adr` stub, and what one
/// deployment offers (ADR-1851 step 1).
mod adr_tools;

/// Recall R5: the `recall` tool through the router: its rate limit, its offer,
/// and no handle in a log line or a metric (D77).
mod recall_tool;

/// Yaadgaar #793: the whole `tools/list` of a fully configured deployment,
/// pinned byte for byte.
mod tools_list;

/// Audit AU9: the attributed `source_addr` on `/auth/login` and `/auth/enrol`,
/// as the `iam` stub receives it (D72, ADR-0520).
mod auth_source;

/// Audit AU9: no address in any tracing event or `Call` record (D72), the
/// behavioural gate and the source-walk tripwire.
mod telemetry_boundary;

/// Audit AU10: `POST /admin/auth-events` against an `audit` stub, an
/// unreachable one and none (ADR-1698 AQ4, ADR-1851). At the plan's path,
/// mounted here so it reaches this file's harness.
#[path = "admin/tests/auth_events.rs"]
mod auth_events;

/// `POST /admin/lookup-user` (yaadgaar 270) against an `iam` fake that
/// records what reaches `LookupUser`.
#[path = "admin/tests/lookup_user.rs"]
mod lookup_user;

/// Web W1: the session opt-in on `/auth/login` and `/auth/logout` (ADR-1716
/// (1) and (5)), against an `iam` stub that answers `Login`.
mod session;

/// Web W2: the one cookie reader and the closed route set `COOKIE_ROUTES`
/// (ADR-1716 (2)-(4)), against an `iam` stub that records every token.
mod cookie_scope;

/// Web W2 follow-up: the cookie gate decides on the REAL request path, never on
/// a D67 label, and the cookie value is in no log line and no record on an
/// `/admin/*` route.
mod cookie_gate;
