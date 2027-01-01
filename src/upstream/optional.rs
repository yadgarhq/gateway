//! The OPTIONAL upstreams (ADR-1851 step 1): `wiki`, `queue`, `audit`, `adr`
//! and `recall`, each held as an `Option` where the deployment may configure
//! none, and each dialled only when it did.
//!
//! Split out of [`super`] by recall R5 for the 500-line ceiling, along the one
//! seam the hops already share: a required hop is dialled at every boot, an
//! optional one only when its `<PREFIX>_HOST` and `<PREFIX>_PORT` are set
//! (`boot/wiring/optional.rs`). Every `connect_*` here is the same lazy
//! [`super::dial`] as the required hops'.

use std::time::Duration;

use tonic::transport::Channel;

use super::{dial, Upstream, UpstreamTls};

/// The `wiki` upstream (wiki W6). Optional: `None` where it is held means the
/// deployment configured no wiki, and the six wiki tools are not offered.
pub type WikiUpstream = Upstream;

/// The `queue` upstream (queue QU8). Optional, as `wiki` is: `None` where it
/// is held means the deployment configured no queue. Its one RPC is
/// `DeliverNotices`, bounded by the notice timeout rather than the upstream
/// default.
pub type QueueUpstream = Upstream;

/// The `audit` upstream (audit AU10). Optional, as `wiki` is: `None` where it
/// is held means the deployment configured no audit, and
/// `POST /admin/auth-events` answers 503 without a dial.
pub type AuditUpstream = Upstream;

/// The `adr` upstream (adr S7). Optional, as `audit` is: `None` where it is
/// held means the deployment configured no adr, and the five adr tools are not
/// offered.
pub type AdrUpstream = Upstream;

/// The `recall` upstream (recall R5). Optional, as `adr` is: `None` where it
/// is held means the deployment configured no recall, and the `recall` tool is
/// not offered.
pub type RecallUpstream = Upstream;

/// Connect to `wiki`, the wiki module's logic tier (wiki W6).
///
/// **LAZY, FOR `project`'s REASON**: an absent `wiki` must cost the six wiki
/// tools a tool error, never a gateway that does not boot. Called only when
/// the deployment configured a wiki at all (ADR-1851); what fails the boot
/// then is what fails it for the other five.
pub async fn connect_wiki(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to `queue`, the queue module's logic tier (queue QU8).
///
/// **LAZY, FOR `project`'s REASON**: an absent `queue` must cost each call its
/// notice fetch (fail open), never a gateway that does not boot. Called only
/// when the deployment configured a queue (ADR-1851). `timeout` is the notice
/// timeout, so the channel never waits past it.
pub async fn connect_queue(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to `audit`, the audit module's logic tier (audit AU10).
///
/// **LAZY, FOR `project`'s REASON**: an absent `audit` must cost
/// `POST /admin/auth-events` a 503, never a gateway that does not boot.
/// Called only when the deployment configured an audit at all (ADR-1851);
/// what fails the boot then is what fails it for the others.
pub async fn connect_audit(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to `adr`, the adr module's logic tier (adr S7). Lazy, and called
/// only when the deployment configured an adr, as [`connect_audit`] is: an
/// absent `adr` costs the five adr tools a tool error, never the boot.
pub async fn connect_adr(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to `recall`, the read pipeline's orchestrator (recall R5). Lazy,
/// and called only when the deployment configured a recall, as [`connect_adr`]
/// is: an absent `recall` costs the `recall` tool a tool error, never the boot.
pub async fn connect_recall(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}
