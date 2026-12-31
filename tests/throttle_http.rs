//! D74 at the HTTP seam: what a throttled caller actually receives.
//!
//! `rate_limit.rs` measures the bucket; this measures the wiring — the status
//! code, the `Retry-After` header, the JSON-RPC body, and the D67 record. All
//! four are things a client or an operator keys on, and all four were decided in
//! `http.rs` where a unit test of the limiter cannot reach them.
//!
//! **A SEPARATE TEST BINARY on purpose**, for the reason `telemetry.rs` already
//! gives: a global metrics recorder can be installed once per process, so it
//! cannot share one with the rest of the suite.
//!
//! Needs a real Valkey. `yadgarhq/actions` PR #30 (`b92944f`) added a Valkey
//! service to `ci-pr.yaml`, so this runs in CI now — see the module comment on
//! `rate_limit.rs` for how to run it locally, and why an absent Valkey is a
//! skip locally and a failure on a runner.

use std::sync::Arc;
use std::time::Duration;

mod common;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use serde_json::{json, Value};
use tower::ServiceExt;
use yadgar_gateway::attest::{Attestation, Credentials};
use yadgar_gateway::http::{router, AppState, CredentialLimits};
use yadgar_gateway::limit::{Bucket, Limiter, Limits};
use yadgar_gateway::mcp::{codes, headers, meta_keys, PROTOCOL_VERSION};

fn envelope(tool: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": tool,
            "arguments": { "title": "t" },
        }
    })
}

/// One `tools/call` as an attested caller, returning the status, the
/// `Retry-After` header if there is one, and the body.
async fn call(state: Arc<AppState>, user: &str) -> (StatusCode, Option<String>, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/")
        .header("content-type", "application/json")
        .header(headers::PROTOCOL_VERSION, PROTOCOL_VERSION)
        .header("x-yadgar-user", user)
        .header("x-yadgar-project", "acme/demo")
        .body(Body::from(envelope("create_task").to_string()))
        .expect("request");

    let resp = router(state)
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("a body");
    (
        status,
        retry_after,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_bucket_is_429_with_an_exact_retry_after_and_a_record() {
    let Some(addr) = common::addr() else { return };

    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    recorder.install().expect("install the test recorder");

    // A bucket of exactly one, refilling once every ten seconds: the second call
    // in this test is throttled, and stays throttled for the whole run.
    //
    // THE USER is what is made unique, not the module. A bucket is keyed on
    // `(user, module, kind)` and the module is decided by `tools::module_for`,
    // which answers `task` for every tool this gateway serves — so the only axis
    // a test can vary to get a fresh key is the caller. Without this the second
    // run of this file starts against the bucket the first run emptied, ten
    // seconds from its next token.
    let user = format!("test-{}", uuid::Uuid::now_v7().simple());
    let limits = Limits::parse("task.write=0.1:1", "0.1:1").expect("limits");
    let state = Arc::new(AppState {
        attestation: Attestation::TrustedHeaders,
        // Unreachable, and never reached: `create_task` fails as a TOOL error
        // after the token is spent, which is all this test needs. What matters is
        // that the token WAS spent before the upstream was touched at all — D74
        // enforces at the gateway precisely so a refused call costs `task`
        // nothing.
        task: yadgar_gateway::upstream::TaskUpstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(1),
        ),
        // Never reached. /auth/login IS bounded now, but by its own bucket keyed
        // on a source address (task 497) rather than by D74's `(user, module,
        // kind)` one — and nothing in this file posts to it. This comment used to
        // say login spent no token at all, which was true when it was written.
        iam: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        tag: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        memory: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        wiki: None,
        agent_prompt: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        audit: None,
        adr: None,
        queue: None,
        block: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        // Never reached either: the trusted-header path resolves no credential, so
        // there is nothing to cache. Present because AppState holds it, not because
        // this file exercises it.
        credentials: Credentials::new(Duration::from_secs(30)),
        limiter: Limiter::new(&addr, None, limits, Duration::from_millis(500), 6, None)
            .expect("limiter"),
        allowed_origins: Vec::new(),
        trust: yadgar_gateway::source::TrustBoundary::Undeclared,
        credential_limits: CredentialLimits {
            attributed: Bucket {
                rate: 600.0,
                burst: 600.0,
            },
            unattributed: Bucket {
                rate: 600.0,
                burst: 600.0,
            },
        },
        // WIDE, AND NEVER REACHED: nothing in this file posts to an /admin
        // path. Present because `AppState` holds it.
        admin_limits: CredentialLimits {
            attributed: Bucket {
                rate: 600.0,
                burst: 600.0,
            },
            unattributed: Bucket {
                rate: 600.0,
                burst: 600.0,
            },
        },
        // DISABLED, which is the shipped default until the chart mounts the
        // Secret, and nothing here exercises the bootstrap path.
        bootstrap: yadgar_gateway::admin::BootstrapToken::disabled(),
        pre_minted_ids: yadgar_gateway::admin::PreMintedIds::Admitted,
        // NOT WHAT THIS FILE MEASURES — the shipped value, unused by any assertion here.
        tools_poll_interval: std::time::Duration::from_secs(600),
        // LEDGER 881'S VALIDATOR. Name resolution is always enforced (OQ2), so
        // the registry holds the org rows this file's calls claim.
        projects: std::sync::Arc::new(yadgar_gateway::project::Validator::new(
            yadgar_gateway::project::Registry::loaded_with(
                ["acme", "acme/demo", "zeta", "zeta/invalidation"]
                    .iter()
                    .map(|p| (*p).to_string()),
            ),
            yadgar_gateway::upstream::Upstream::new(
                tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
                std::time::Duration::from_secs(30),
            ),
        )),
        broadcast: yadgar_gateway::registry_broadcast::Broadcast::disabled(),
    });

    let (first, _, _) = call(Arc::clone(&state), &user).await;
    assert_eq!(
        first,
        StatusCode::OK,
        "the first call spends the only token and is served"
    );

    let (status, retry_after, body) = call(Arc::clone(&state), &user).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "an empty bucket is 429, not a tool-level error: the request was well formed and the \
         answer is transport-level backpressure a client must honour"
    );
    assert_eq!(
        retry_after.as_deref(),
        Some("10"),
        "Retry-After is whole seconds (RFC 9110) and never zero"
    );
    assert_eq!(
        body["error"]["code"],
        json!(codes::RATE_LIMITED),
        "and the JSON-RPC body says the same thing to a client that reads bodies"
    );
    // EXACT rather than shared: this is the caller's own wait, so a hundred
    // throttled callers are not all sent back at one instant.
    let precise = body["error"]["data"]["retryAfterMs"]
        .as_u64()
        .expect("retryAfterMs is a number");
    assert!(
        (9_000..=10_000).contains(&precise),
        "expected about 10s in milliseconds, got {precise}"
    );

    // A THROTTLED CALL IS A CALL. Without the record, a throttling storm looks
    // exactly like silence — the reading D15's retirement rule would act on, and
    // the failure shape D76 names.
    let recorded = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .any(|(key, _, _, value)| {
            let key = key.key();
            // BOTH labels, not just the outcome. The recorder is global to this
            // test binary, so a later test throttling a different tool would
            // otherwise satisfy this assertion and quietly make it vacuous —
            // which is why `telemetry.rs` matches on the pair too.
            let label = |want: &str| {
                key.labels()
                    .find(|l| l.key() == want)
                    .map(|l| l.value().to_string())
                    .unwrap_or_default()
            };
            key.name() == yadgar_telemetry::metrics::CALLS
                && label("outcome") == "RESOURCE_EXHAUSTED"
                && label("tool") == "create_task"
                && matches!(value, DebugValue::Counter(n) if n >= 1)
        });
    assert!(recorded, "a throttled call must emit a D67 record");
}

// ---- The kind on the 429 the live limiter answers (yaadgaar 669) ------------

/// A sink that keeps every `CallRecord` line the thread writes.
#[derive(Default)]
struct Lines(std::sync::Mutex<Vec<String>>);

impl yadgar_telemetry::record::Sink for Lines {
    fn write_record(&self, line: &str) -> std::io::Result<()> {
        self.0
            .lock()
            .expect("the record log")
            .push(line.to_string());
        Ok(())
    }
}

/// A lazy channel to a port nothing listens on: reached by no assertion here.
fn dead() -> tonic::transport::Channel {
    tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy()
}

/// A gateway wired to the LIVE Valkey at `addr`, with an empty-after-one-call
/// bucket on every credential endpoint. A live limiter answers
/// `Decision::Throttled`; the closed-port limiter in `credential_throttle.rs`
/// answers `Decision::DegradedThrottled` and so never reaches that arm.
fn live_credential_state(addr: &str) -> Arc<AppState> {
    let one = Bucket {
        rate: 0.05,
        burst: 1.0,
    };
    let wide = Bucket {
        rate: 600.0,
        burst: 600.0,
    };
    let limits = CredentialLimits {
        attributed: one,
        unattributed: one,
    };
    let secs = Duration::from_secs;
    Arc::new(AppState {
        attestation: Attestation::Iam,
        task: yadgar_gateway::upstream::TaskUpstream::new(dead(), secs(1)),
        iam: yadgar_gateway::upstream::Upstream::new(dead(), secs(30)),
        tag: yadgar_gateway::upstream::Upstream::new(dead(), secs(30)),
        memory: yadgar_gateway::upstream::Upstream::new(dead(), secs(30)),
        wiki: None,
        agent_prompt: yadgar_gateway::upstream::Upstream::new(dead(), secs(30)),
        audit: None,
        adr: None,
        queue: None,
        block: yadgar_gateway::upstream::Upstream::new(dead(), secs(30)),
        credentials: Credentials::new(secs(30)),
        limiter: Limiter::new(
            addr,
            None,
            Limits::parse("task.write=600:600", "600:600").expect("limits"),
            Duration::from_millis(500),
            1,
            None,
        )
        .expect("limiter"),
        allowed_origins: Vec::new(),
        trust: yadgar_gateway::source::TrustBoundary::Undeclared,
        credential_limits: limits,
        admin_limits: CredentialLimits {
            attributed: wide,
            unattributed: wide,
        },
        bootstrap: yadgar_gateway::admin::BootstrapToken::disabled(),
        pre_minted_ids: yadgar_gateway::admin::PreMintedIds::Admitted,
        tools_poll_interval: secs(600),
        projects: Arc::new(yadgar_gateway::project::Validator::new(
            yadgar_gateway::project::Registry::loaded_with(std::iter::empty::<String>()),
            yadgar_gateway::upstream::Upstream::new(dead(), secs(30)),
        )),
        broadcast: yadgar_gateway::registry_broadcast::Broadcast::disabled(),
    })
}

/// One request to `method path` from `peer`, returning the status.
async fn credential_call(
    state: &Arc<AppState>,
    method: Method,
    path: &str,
    peer: &str,
) -> StatusCode {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", "Bearer some-token")
        .body(Body::from("{}"))
        .expect("request");
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        format!("{peer}:41000")
            .parse::<std::net::SocketAddr>()
            .expect("peer"),
    ));
    router(Arc::clone(state))
        .oneshot(req)
        .await
        .expect("the router answers")
        .status()
}

/// `Decision::Throttled` is the 429 production answers while Valkey is up, and
/// its record must carry the endpoint's own kind: 1 (read) for `whoami`, 2
/// (write) for `login`. A mutant hard-coding one kind on that arm alone passed
/// the closed-port suite, because that suite only ever reaches
/// `Decision::DegradedThrottled`.
///
/// `#[tokio::test]` is current-thread on purpose: the record sink is
/// thread-scoped, and a `Call` emits from `Drop` on the thread that ran it.
#[tokio::test]
async fn the_live_valkey_429_records_the_endpoints_own_kind() {
    let Some(addr) = common::addr() else { return };
    let sink = Arc::new(Lines::default());
    let _installed = yadgar_telemetry::record::set_sink(sink.clone());
    let state = live_credential_state(&addr);
    // A fresh peer per run: the bucket outlives the process in Valkey.
    let id = uuid::Uuid::now_v7().as_u128();
    let peer = format!("198.51.{}.{}", (id >> 8) & 0xff, id & 0xff);

    for (method, path) in [(Method::GET, "/auth/whoami"), (Method::POST, "/auth/login")] {
        let _ = credential_call(&state, method.clone(), path, &peer).await;
        let throttled = credential_call(&state, method, path, &peer).await;
        assert_eq!(
            throttled,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}: the bucket"
        );
    }

    let records: Vec<(String, i64)> = sink
        .0
        .lock()
        .expect("the record log")
        .iter()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON record"))
        .filter(|r| r["outcome"] == "RESOURCE_EXHAUSTED")
        .map(|r| {
            (
                r["tool"].as_str().unwrap_or_default().to_string(),
                r["kind"].as_i64().unwrap_or_default(),
            )
        })
        .collect();
    for (tool, kind) in [("auth/whoami", 1), ("auth/login", 2)] {
        assert!(
            records.contains(&(tool.to_string(), kind)),
            "{tool}: the throttled record must carry kind {kind} (1 read, 2 write); got {records:?}"
        );
    }
}
