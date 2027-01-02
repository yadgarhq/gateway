//! A gateway over a live Valkey and one credential call into it, shared by
//! `throttle_http.rs` and `throttle_http_unauth.rs` through `#[path]`.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use tower::ServiceExt;
use yadgar_gateway::attest::{Attestation, Credentials};
use yadgar_gateway::http::{router, AppState, CredentialLimits};
use yadgar_gateway::limit::{Bucket, Limiter, Limits};

/// A sink that keeps every `CallRecord` line the thread writes.
#[derive(Default)]
pub struct Lines(pub std::sync::Mutex<Vec<String>>);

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
pub fn dead() -> tonic::transport::Channel {
    tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy()
}

/// A gateway wired to the LIVE Valkey at `addr` (carrying `password`, if any), with an empty-after-one-call
/// bucket on every credential endpoint. A live limiter answers
/// `Decision::Throttled`; the closed-port limiter in `credential_throttle.rs`
/// answers `Decision::DegradedThrottled` and so never reaches that arm.
pub fn live_credential_state(addr: &str, password: Option<&str>) -> Arc<AppState> {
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
        audit: yadgar_gateway::upstream::Upstream::new(dead(), secs(30)),
        adr: None,
        recall: None,
        queue: None,
        block: yadgar_gateway::upstream::Upstream::new(dead(), secs(30)),
        credentials: Credentials::new(secs(30)),
        limiter: Limiter::new(
            addr,
            password,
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
pub async fn credential_call(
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
