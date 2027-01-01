//! The OPTIONAL twelfth gRPC upstream: `recall` (recall R5).
//!
//! Its own file for the `complexity` ceiling (#793), as `super::adr` is.
//!
//! **ADR-1851, STEP 1: EVERY `recall.*` CHART KEY LANDS OPTIONAL**, with no
//! default host or port, so the parent chart and argocd keep rendering, and the
//! live gateway keeps booting, before any estate states a `recall` block. The
//! binary follows the chart, as for `adr`:
//!
//! - `RECALL_HOST` and `RECALL_PORT` both unset: no recall. No other
//!   `RECALL_*` variable is read, nothing is dialled, and the `recall` tool is
//!   not offered (`tools::offered`): a call of it is the unknown-tool error.
//! - Exactly one of the two set: the boot fails naming the other. A
//!   `RECALL_PORT` that Kubernetes injected as a service link for the Service
//!   named `recall` (`tcp://…`, `RECALL_HOST` unset) counts as unset
//!   (`super::optional`).
//! - Both set: `RECALL_REQUEST_TIMEOUT_SECONDS`, `RECALL_TLS_ENABLED`,
//!   `RECALL_HANDLE_TTL_SECONDS` and `RECALL_HANDLE_MAX_BYTES` are required
//!   with no fallback (ADR-0569, ADR-0845), and the dial is lazy (ADR-0532).

use std::time::Duration;

use yadgar_gateway::upstream::{self, RecallUpstream, UpstreamTls};

use super::super::refusal;
use super::Boxed;

/// A configured recall hop: its transport and the handle cache's two knobs.
/// `tls` is `None` for a cleartext hop.
pub struct Recall {
    pub tls: Option<UpstreamTls>,
    /// `recall.handleTtlSeconds`: how long one handle lives.
    pub handle_ttl: Duration,
    /// `recall.handleMaxBytes`: the largest encoded answer a handle holds.
    pub handle_max_bytes: usize,
}

/// The hop's transport and knobs, or `None` when no recall is configured.
pub fn transport() -> Result<Option<Recall>, Boxed> {
    if !super::optional::configured(upstream::RECALL)? {
        return Ok(None);
    }
    let tls = UpstreamTls::from_env(upstream::RECALL).map_err(|e| e.to_string())?;
    let (handle_ttl, handle_max_bytes) = super::super::config::recall_handles()?;
    Ok(Some(Recall {
        tls,
        handle_ttl,
        handle_max_bytes,
    }))
}

/// A dialled recall hop and the handle cache's knobs, for `main` to join with
/// the shared cache's client.
pub struct Dialled {
    pub upstream: RecallUpstream,
    pub handle_ttl: Duration,
    pub handle_max_bytes: usize,
}

/// Dial `recall` when [`transport`] found one configured.
pub async fn dial(
    hop: Option<&Recall>,
    address: impl FnOnce(&'static str) -> Result<(String, u16, Duration), Boxed>,
) -> Result<Option<Dialled>, Boxed> {
    let Some(hop) = hop else {
        tracing::info!(
            "no recall configured: RECALL_HOST is unset and RECALL_PORT is unset or a \
             Kubernetes service link, so the recall tool is not offered"
        );
        return Ok(None);
    };
    let (host, port, timeout) = address(upstream::RECALL)?;
    let channel = upstream::connect_recall(&host, port, hop.tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    super::upstreams::announce(
        "recall channel ready (connects on first use)",
        &host,
        port,
        &hop.tls,
        timeout,
    );
    Ok(Some(Dialled {
        upstream: upstream::Upstream::new(channel, timeout),
        handle_ttl: hop.handle_ttl,
        handle_max_bytes: hop.handle_max_bytes,
    }))
}
