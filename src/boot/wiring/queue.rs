//! The OPTIONAL seventh gRPC upstream: `queue` (queue QU8), the notice hop.
//!
//! **ADR-1851, STEP 1: EVERY `queue.*` CHART KEY LANDS OPTIONAL**, with no
//! default host or port, so the parent chart can pin this release before it
//! states a `queue` block. The binary follows the chart, as for `wiki`:
//!
//! - `QUEUE_HOST` and `QUEUE_PORT` both unset: no queue. No other `QUEUE_*`
//!   variable is read and nothing is dialled. No notice is fetched, and
//!   `create_memory` stays on the synchronous `CreateMemory` path.
//! - Exactly one of the two set: the boot fails naming the other.
//!   A `QUEUE_PORT` that Kubernetes injected as a service link (`tcp://…`,
//!   `QUEUE_HOST` unset) counts as unset (`super::optional`).
//! - Both set: `QUEUE_NOTICE_TIMEOUT_MILLISECONDS`,
//!   `QUEUE_NOTICE_BREAKER_FAILURES`, `QUEUE_NOTICE_BREAKER_SECONDS` and
//!   `QUEUE_TLS_ENABLED` are required with no fallback (ADR-0569, ADR-0845),
//!   and the dial is lazy (ADR-0532): a `queue` that nothing answers costs
//!   each call its notice fetch, never the boot.

use yadgar_gateway::http::{Knobs, Notices};
use yadgar_gateway::upstream::{self, UpstreamTls};

use super::super::{env_required, refusal};
use super::Boxed;

/// A configured queue hop: its transport and its three knobs.
pub struct Queue {
    pub tls: Option<UpstreamTls>,
    knobs: Knobs,
}

/// The hop's transport and knobs, or `None` when no queue is configured.
pub fn transport() -> Result<Option<Queue>, Boxed> {
    if !super::optional::configured("QUEUE")? {
        return Ok(None);
    }
    let knobs = Knobs::from_lookup(|n| std::env::var(n).ok())?;
    let tls = UpstreamTls::from_env(upstream::QUEUE).map_err(|e| e.to_string())?;
    Ok(Some(Queue { tls, knobs }))
}

impl Queue {
    /// A queue hop that carries only a transport, for the watch-set tests in
    /// `super::watch`. The knobs are never read there.
    #[cfg(test)]
    pub fn with_tls(tls: Option<UpstreamTls>) -> Self {
        let knobs = Knobs {
            timeout: std::time::Duration::from_millis(50),
            failures: 1,
            open_for: std::time::Duration::from_secs(1),
        };
        Self { tls, knobs }
    }
}

/// Dial `queue` when [`transport`] found one configured.
pub async fn dial(queue: Option<&Queue>) -> Result<Option<Notices>, Boxed> {
    let Some(queue) = queue else {
        tracing::info!(
            "no queue configured: QUEUE_HOST is unset and QUEUE_PORT is unset or a Kubernetes \
             service link, so no notice is fetched \
             and create_memory stays synchronous"
        );
        return Ok(None);
    };
    let host = env_required("QUEUE_HOST")?;
    let port: u16 = env_required("QUEUE_PORT")?
        .parse()
        .map_err(|e| format!("QUEUE_PORT is not a port number: {e}"))?;
    let timeout = queue.knobs.timeout;
    let channel = upstream::connect_queue(&host, port, queue.tls.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    tracing::info!(
        host = %host,
        port,
        tls = queue.tls.is_some(),
        notice_timeout_ms = timeout.as_millis() as u64,
        breaker_failures = queue.knobs.failures,
        breaker_seconds = queue.knobs.open_for.as_secs(),
        "queue channel ready (connects on first use)"
    );
    let channel = upstream::Upstream::new(channel, timeout);
    Ok(Some(Notices::new(channel, queue.knobs)))
}
