//! The OPTIONAL tenth gRPC upstream: `audit` (audit AU10).
//!
//! Its own file for the `complexity` ceiling (#793), as `super::agent_prompt`
//! is.
//!
//! **ADR-1851, STEP 1: EVERY `audit.*` CHART KEY LANDS OPTIONAL**, with no
//! default host or port, so the parent chart and argocd keep rendering, and the
//! live gateway keeps booting, before any estate states an `audit` block. The
//! binary follows the chart, as for `agent-prompt`:
//!
//! - `AUDIT_HOST` and `AUDIT_PORT` both unset: no audit. No other `AUDIT_*`
//!   variable is read, nothing is dialled, and `POST /admin/auth-events`
//!   answers the opaque 503 (`http::admin::auth_events`).
//! - Exactly one of the two set: the boot fails naming the other. An
//!   `AUDIT_PORT` that Kubernetes injected as a service link for the Service
//!   named `audit` (`tcp://…`, `AUDIT_HOST` unset) counts as unset
//!   (`super::optional`). AU6 deploys that Service, so this case is real.
//! - Both set: `AUDIT_REQUEST_TIMEOUT_SECONDS` and `AUDIT_TLS_ENABLED` are
//!   required with no fallback (ADR-0569, ADR-0845), and the dial is lazy
//!   (ADR-0532).

use std::time::Duration;

use yadgar_gateway::upstream::{self, AuditUpstream, UpstreamTls};

use super::super::refusal;
use super::Boxed;

/// A configured audit hop's transport. `tls` is `None` for a cleartext hop.
pub struct Audit {
    pub tls: Option<UpstreamTls>,
}

/// The hop's transport, or `None` when no audit is configured.
pub fn transport() -> Result<Option<Audit>, Boxed> {
    if !super::optional::configured(upstream::AUDIT)? {
        return Ok(None);
    }
    let tls = UpstreamTls::from_env(upstream::AUDIT).map_err(|e| e.to_string())?;
    Ok(Some(Audit { tls }))
}

/// Dial `audit` when [`transport`] found one configured.
pub async fn dial(
    hop: Option<&Audit>,
    address: impl FnOnce(&'static str) -> Result<(String, u16, Duration), Boxed>,
) -> Result<Option<AuditUpstream>, Boxed> {
    let Some(hop) = hop else {
        tracing::info!(
            "no audit configured: AUDIT_HOST is unset and AUDIT_PORT is unset or a Kubernetes \
             service link, so POST /admin/auth-events answers 503"
        );
        return Ok(None);
    };
    let (host, port, timeout) = address(upstream::AUDIT)?;
    let channel = upstream::connect_audit(&host, port, hop.tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    super::upstreams::announce(
        "audit channel ready (connects on first use)",
        &host,
        port,
        &hop.tls,
        timeout,
    );
    Ok(Some(upstream::Upstream::new(channel, timeout)))
}
