//! The eighth gRPC upstream: `block`, the block module's logic tier (block B6).
//!
//! Its own file for the `complexity` ceiling (#793): [`super::upstreams`]
//! carries the other five required hops, and `super::wiki` and `super::queue`
//! the two optional ones. The block hop is one hop's configuration and its lazy
//! dial, as each of those is. Unlike `wiki` and `queue`, it is required.
//!
//! `block` is reached only from the five block tools. An absent `block` costs
//! those tools a tool error; the other tools and every other route keep
//! answering (ADR-0532).

use yadgar_gateway::upstream::{self, BlockUpstream, UpstreamTls};

use super::super::refusal;
use super::upstreams::{address, announce};
use super::Boxed;

/// `BLOCK_TLS_*`, read as every other hop's switch is: `BLOCK_TLS_ENABLED`
/// has no default, and absence refuses the boot naming it (ADR-0845).
pub fn transport() -> Result<Option<UpstreamTls>, Boxed> {
    Ok(UpstreamTls::from_env(upstream::BLOCK).map_err(|e| e.to_string())?)
}

/// Dial `block` lazily. `BLOCK_HOST`, `BLOCK_PORT` and
/// `BLOCK_REQUEST_TIMEOUT_SECONDS` have no fallback (ADR-0569); what fails the
/// boot is a missing or malformed variable, or material that cannot be used.
pub async fn dial(tls: &Option<UpstreamTls>) -> Result<BlockUpstream, Boxed> {
    let (host, port, timeout) = address("BLOCK")?;
    let block = upstream::connect_block(&host, port, tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    announce(
        "block channel ready (connects on first use)",
        &host,
        port,
        tls,
        timeout,
    );
    Ok(upstream::Upstream::new(block, timeout))
}
