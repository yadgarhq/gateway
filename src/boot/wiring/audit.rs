//! The tenth gRPC upstream: `audit`, the audit module's logic tier (audit AU10).
//!
//! Its own file for the `complexity` ceiling (#793), as `super::agent_prompt`
//! is.
//!
//! **ADR-1851, STEP 3: THE HOP IS REQUIRED** (yaadgaar #1306). Step 1 (AU10)
//! landed every `audit.*` key optional. The parent chart and argocd now state
//! them, so the binary follows the chart as for `agent-prompt`: `AUDIT_HOST`,
//! `AUDIT_PORT`, `AUDIT_REQUEST_TIMEOUT_SECONDS` and `AUDIT_TLS_ENABLED` have
//! no fallback (ADR-0569, ADR-0845), and a missing one refuses the boot naming
//! it. A service-link `AUDIT_PORT` is not a port number either, so it is
//! refused as any other malformed port.
//!
//! `audit` is reached only from `POST /admin/auth-events`. An absent `audit`
//! costs that route the opaque 503; every other route keeps answering
//! (ADR-0532).

use yadgar_gateway::upstream::{self, AuditUpstream, UpstreamTls};

use super::super::refusal;
use super::upstreams::{address, announce};
use super::Boxed;

/// `AUDIT_TLS_*`, read as every other hop's switch is: `AUDIT_TLS_ENABLED` has
/// no default, and absence refuses the boot naming it (ADR-0845).
pub fn transport() -> Result<Option<UpstreamTls>, Boxed> {
    Ok(UpstreamTls::from_env(upstream::AUDIT).map_err(|e| e.to_string())?)
}

/// Dial `audit` lazily. `AUDIT_HOST`, `AUDIT_PORT` and
/// `AUDIT_REQUEST_TIMEOUT_SECONDS` have no fallback (ADR-0569); what fails the
/// boot is a missing or malformed variable, or material that cannot be used.
pub async fn dial(tls: &Option<UpstreamTls>) -> Result<AuditUpstream, Boxed> {
    let (host, port, timeout) = address(upstream::AUDIT)?;
    let channel = upstream::connect_audit(&host, port, tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    announce(
        "audit channel ready (connects on first use)",
        &host,
        port,
        tls,
        timeout,
    );
    Ok(upstream::Upstream::new(channel, timeout))
}
