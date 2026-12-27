//! The OPTIONAL ninth gRPC upstream: `agent-prompt` (agent-prompt AP6).
//!
//! Its own file for the `complexity` ceiling (#793), as `super::wiki` is.
//!
//! **ADR-1851, STEP 1: EVERY `agentPrompt.*` CHART KEY LANDS OPTIONAL**, with
//! no default host or port, so the parent chart can pin this release before it
//! states an `agentPrompt` block. The binary follows the chart, as for `wiki`:
//!
//! - `AGENT_PROMPT_HOST` and `AGENT_PROMPT_PORT` both unset: no agent-prompt.
//!   No other `AGENT_PROMPT_*` variable is read, nothing is dialled, and the
//!   seven agent-prompt tools are not offered (`tools::offered`).
//! - Exactly one of the two set: the boot fails naming the other. An
//!   `AGENT_PROMPT_PORT` that Kubernetes injected as a service link for a
//!   Service named `agent-prompt` (`tcp://…`, `AGENT_PROMPT_HOST` unset)
//!   counts as unset (`super::optional`).
//! - Both set: `AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS` and
//!   `AGENT_PROMPT_TLS_ENABLED` are required with no fallback (ADR-0569,
//!   ADR-0845), and the dial is lazy (ADR-0532).

use std::time::Duration;

use yadgar_gateway::upstream::{self, AgentPromptUpstream, UpstreamTls};

use super::super::refusal;
use super::Boxed;

/// A configured agent-prompt hop's transport. `tls` is `None` for a cleartext
/// hop.
pub struct AgentPrompt {
    pub tls: Option<UpstreamTls>,
}

/// The hop's transport, or `None` when no agent-prompt is configured.
pub fn transport() -> Result<Option<AgentPrompt>, Boxed> {
    if !super::optional::configured(upstream::AGENT_PROMPT)? {
        return Ok(None);
    }
    let tls = UpstreamTls::from_env(upstream::AGENT_PROMPT).map_err(|e| e.to_string())?;
    Ok(Some(AgentPrompt { tls }))
}

/// Dial `agent-prompt` when [`transport`] found one configured.
pub async fn dial(
    hop: Option<&AgentPrompt>,
    address: impl FnOnce(&'static str) -> Result<(String, u16, Duration), Boxed>,
) -> Result<Option<AgentPromptUpstream>, Boxed> {
    let Some(hop) = hop else {
        tracing::info!(
            "no agent-prompt configured: AGENT_PROMPT_HOST is unset and AGENT_PROMPT_PORT is \
             unset or a Kubernetes service link, so the seven agent-prompt tools are not offered"
        );
        return Ok(None);
    };
    let (host, port, timeout) = address(upstream::AGENT_PROMPT)?;
    let channel = upstream::connect_agent_prompt(&host, port, hop.tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    super::upstreams::announce(
        "agent-prompt channel ready (connects on first use)",
        &host,
        port,
        &hop.tls,
        timeout,
    );
    Ok(Some(upstream::Upstream::new(channel, timeout)))
}
