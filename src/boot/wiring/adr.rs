//! The OPTIONAL eleventh gRPC upstream: `adr` (adr S7).
//!
//! Its own file for the `complexity` ceiling (#793), as `super::audit` is.
//!
//! **ADR-1851, STEP 1: EVERY `adr.*` CHART KEY LANDS OPTIONAL**, with no
//! default host or port, so the parent chart and argocd keep rendering, and the
//! live gateway keeps booting, before any estate states an `adr` block. The
//! binary follows the chart, as for `audit`:
//!
//! - `ADR_HOST` and `ADR_PORT` both unset: no adr. No other `ADR_*` variable
//!   is read, nothing is dialled, and the five adr tools are not offered
//!   (`tools::offered`): a call of one is the unknown-tool error.
//! - Exactly one of the two set: the boot fails naming the other. An
//!   `ADR_PORT` that Kubernetes injected as a service link for the Service
//!   named `adr` (`tcp://…`, `ADR_HOST` unset) counts as unset
//!   (`super::optional`).
//! - Both set: `ADR_REQUEST_TIMEOUT_SECONDS` and `ADR_TLS_ENABLED` are required
//!   with no fallback (ADR-0569, ADR-0845), and the dial is lazy (ADR-0532).

use std::time::Duration;

use yadgar_gateway::upstream::{self, AdrUpstream, UpstreamTls};

use super::super::refusal;
use super::Boxed;

/// A configured adr hop's transport. `tls` is `None` for a cleartext hop.
pub struct Adr {
    pub tls: Option<UpstreamTls>,
}

/// The hop's transport, or `None` when no adr is configured.
pub fn transport() -> Result<Option<Adr>, Boxed> {
    if !super::optional::configured(upstream::ADR)? {
        return Ok(None);
    }
    let tls = UpstreamTls::from_env(upstream::ADR).map_err(|e| e.to_string())?;
    Ok(Some(Adr { tls }))
}

/// Dial `adr` when [`transport`] found one configured.
pub async fn dial(
    hop: Option<&Adr>,
    address: impl FnOnce(&'static str) -> Result<(String, u16, Duration), Boxed>,
) -> Result<Option<AdrUpstream>, Boxed> {
    let Some(hop) = hop else {
        tracing::info!(
            "no adr configured: ADR_HOST is unset and ADR_PORT is unset or a Kubernetes \
             service link, so the five adr tools are not offered"
        );
        return Ok(None);
    };
    let (host, port, timeout) = address(upstream::ADR)?;
    let channel = upstream::connect_adr(&host, port, hop.tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    super::upstreams::announce(
        "adr channel ready (connects on first use)",
        &host,
        port,
        &hop.tls,
        timeout,
    );
    Ok(Some(upstream::Upstream::new(channel, timeout)))
}
