//! The ninth gRPC upstream: `agent-prompt`, the agent-prompt module's logic tier
//! (agent-prompt AP6).
//!
//! Its own file for the `complexity` ceiling (#793), as `super::block` is.
//!
//! **ADR-1851, STEP 3: THE HOP IS REQUIRED.** Step 1 (AP6) landed every
//! `agentPrompt.*` key optional. The parent chart and argocd now state them, so
//! the binary follows the chart as for `block`: `AGENT_PROMPT_HOST`,
//! `AGENT_PROMPT_PORT`, `AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS` and
//! `AGENT_PROMPT_TLS_ENABLED` have no fallback (ADR-0569, ADR-0845), and a
//! missing one refuses the boot naming it. A service-link `AGENT_PROMPT_PORT`
//! is not a port number either, so it is refused as any other malformed port.
//!
//! `agent-prompt` is reached only from the seven agent-prompt tools. An absent
//! `agent-prompt` costs those tools a tool error; the other tools and every
//! other route keep answering (ADR-0532).

use yadgar_gateway::upstream::{self, AgentPromptUpstream, UpstreamTls};

use super::super::refusal;
use super::upstreams::{address, announce};
use super::Boxed;

/// `AGENT_PROMPT_TLS_*`, read as every other hop's switch is:
/// `AGENT_PROMPT_TLS_ENABLED` has no default, and absence refuses the boot
/// naming it (ADR-0845).
pub fn transport() -> Result<Option<UpstreamTls>, Boxed> {
    Ok(UpstreamTls::from_env(upstream::AGENT_PROMPT).map_err(|e| e.to_string())?)
}

/// Dial `agent-prompt` lazily. `AGENT_PROMPT_HOST`, `AGENT_PROMPT_PORT` and
/// `AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS` have no fallback (ADR-0569); what
/// fails the boot is a missing or malformed variable, or material that cannot
/// be used.
pub async fn dial(tls: &Option<UpstreamTls>) -> Result<AgentPromptUpstream, Boxed> {
    let (host, port, timeout) = address(upstream::AGENT_PROMPT)?;
    let channel = upstream::connect_agent_prompt(&host, port, tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    announce(
        "agent-prompt channel ready (connects on first use)",
        &host,
        port,
        tls,
        timeout,
    );
    Ok(upstream::Upstream::new(channel, timeout))
}
