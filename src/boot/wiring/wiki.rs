//! The OPTIONAL sixth gRPC upstream: `wiki` (wiki W6).
//!
//! **ADR-1851, STEP 1: EVERY `wiki.*` CHART KEY LANDS OPTIONAL**, with no
//! default host or port, so the parent chart can pin this release before it
//! states a `wiki` block. The binary follows the chart:
//!
//! - `WIKI_HOST` and `WIKI_PORT` both unset: no wiki. No other `WIKI_*`
//!   variable is read, nothing is dialled, and the six wiki tools are not
//!   offered (`tools::offered`).
//! - Exactly one of the two set: the boot fails naming the other. A half
//!   configured hop is a deployment mistake, the class D69 says fails boot.
//! - Both set: `WIKI_REQUEST_TIMEOUT_SECONDS` and `WIKI_TLS_ENABLED` are
//!   required with no fallback, exactly as for `memory` (ADR-0569, ADR-0845),
//!   and the dial is lazy (ADR-0532).

use std::time::Duration;

use yadgar_gateway::upstream::{self, UpstreamTls, WikiUpstream};

use super::super::{env_required, refusal};
use super::Boxed;

/// A configured wiki hop's transport. `tls` is `None` for a cleartext hop.
pub struct Wiki {
    pub tls: Option<UpstreamTls>,
}

/// Whether the deployment configured a wiki at all: see the module comment.
fn configured() -> Result<bool, Boxed> {
    let set = |name: &str| std::env::var_os(name).is_some();
    if !set("WIKI_HOST") && !set("WIKI_PORT") {
        return Ok(false);
    }
    env_required("WIKI_HOST")?;
    env_required("WIKI_PORT")?;
    Ok(true)
}

/// The hop's transport, or `None` when no wiki is configured.
pub fn transport() -> Result<Option<Wiki>, Boxed> {
    if !configured()? {
        return Ok(None);
    }
    let tls = UpstreamTls::from_env(upstream::WIKI).map_err(|e| e.to_string())?;
    Ok(Some(Wiki { tls }))
}

/// Dial `wiki` when [`transport`] found one configured.
pub async fn dial(
    wiki: Option<&Wiki>,
    address: impl FnOnce(&'static str) -> Result<(String, u16, Duration), Boxed>,
) -> Result<Option<WikiUpstream>, Boxed> {
    let Some(wiki) = wiki else {
        tracing::info!("no wiki configured: WIKI_HOST and WIKI_PORT are unset, so the six wiki tools are not offered");
        return Ok(None);
    };
    let (host, port, timeout) = address("WIKI")?;
    let channel = upstream::connect_wiki(&host, port, wiki.tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    super::upstreams::announce(
        "wiki channel ready (connects on first use)",
        &host,
        port,
        &wiki.tls,
        timeout,
    );
    Ok(Some(upstream::Upstream::new(channel, timeout)))
}
