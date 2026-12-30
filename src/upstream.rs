//! The gRPC side: clients for the module services.
//!
//! The gateway is a client of every module and a gRPC server to none, which is
//! why `build.rs` generates the client half only.
//!
//! # TLS and mutual TLS
//!
//! See [`tls`] for the full design reasoning (ADR-0845, ADR-0514, ADR-0516):
//! required, per upstream, with no compiled-in default; and the client
//! identity this gateway presents, a separate lever from the encrypted
//! transport. What stays here is the two things [`tls`] cannot see: the DIAL
//! itself, and the absence gauge that dialling through `yadgar_dial`
//! publishes.

use std::time::Duration;

use tonic::transport::Channel;

pub use tls::{
    TlsConfigError, UpstreamTls, ADR, AGENT_PROMPT, AUDIT, BLOCK, IAM, MEMORY, PROJECT, QUEUE, TAG,
    TASK, WIKI,
};

mod tls;

/// One upstream channel and the bound on one RPC over it.
///
/// **THE BOUND TRAVELS WITH THE CHANNEL ON PURPOSE** (yaadgaar #361). The
/// `timeout` is the request timeout the channel was dialled with — the chart's
/// `<upstream>.requestTimeoutSeconds` — and it is the CEILING every outbound
/// call stamps under (ADR-1019): each call runs through
/// [`yadgar_dial::Deadline::call`], which sends `grpc-timeout` =
/// min(ceiling, that call's remaining deadline - 50 ms) and drops the call at
/// the same bound wherever it is waiting. `dial`'s own request timer starts only
/// when a request reaches a READY endpoint, so the wait for one is bounded by
/// `call` and not by `dial`. A separate field on the state would let the
/// ceiling and the dialled value drift.
///
/// ONE type for all eleven upstreams, named eleven ways below, because the
/// eleven carry the same pair for the same reason.
///
/// No `From<Channel>` and no default: the value comes from the chart (ADR-0569).
#[derive(Clone)]
pub struct Upstream {
    channel: Channel,
    timeout: Duration,
}

impl Upstream {
    pub fn new(channel: Channel, timeout: Duration) -> Self {
        Self { channel, timeout }
    }

    pub fn channel(&self) -> Channel {
        self.channel.clone()
    }

    /// The request timeout the channel was dialled with: the ceiling for
    /// [`yadgar_dial::Deadline::call`].
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Run one RPC under a deadline `budget` from now. See [`Upstream::call`].
    pub async fn within<M, T, F, Fut>(
        &self,
        budget: Duration,
        request: M,
        rpc: F,
    ) -> Result<T, CallError>
    where
        F: FnOnce(tonic::Request<M>) -> Fut,
        Fut: std::future::Future<Output = Result<T, tonic::Status>>,
    {
        self.call(yadgar_dial::Deadline::after(budget), request, rpc)
            .await
    }

    /// Run one RPC under `deadline` (ADR-1019): send it with `grpc-timeout` =
    /// min([`Upstream::timeout`], the deadline's remaining time - 50 ms), and
    /// drop it at that bound wherever it waits.
    ///
    /// The gateway has no caller deadline to inherit, so `deadline` is the
    /// bound the call site always had (`AUTH_DEADLINE`, `RESOLVE_DEADLINE`,
    /// ...). It REPLACES the `tokio::time::timeout` each site wrapped its call
    /// in: `Deadline::call` fires at min(ceiling, deadline - 50 ms), before
    /// that timer could, and the sites now tell the two endings apart by
    /// [`CallError`] instead.
    pub async fn call<M, T, F, Fut>(
        &self,
        deadline: yadgar_dial::Deadline,
        request: M,
        rpc: F,
    ) -> Result<T, CallError>
    where
        F: FnOnce(tonic::Request<M>) -> Fut,
        Fut: std::future::Future<Output = Result<T, tonic::Status>>,
    {
        // THE GATEWAY'S OWN CUT, told apart from the upstream's answer by
        // WHEN it came. `call` cuts at `bound` (or refuses to start when it is
        // zero), so a `DEADLINE_EXCEEDED` at or past it is this gateway giving
        // up; one earlier is the upstream's own, e.g. its inner hop timing out
        // under the deadline it was sent, and keeps its words.
        let bound = deadline.bound(self.timeout);
        let started = std::time::Instant::now();
        deadline
            .call(self.timeout, tonic::Request::new(request), rpc)
            .await
            .map_err(|status| {
                if status.code() == tonic::Code::DeadlineExceeded && started.elapsed() >= bound {
                    CallError::Expired
                } else {
                    CallError::Answered(status)
                }
            })
    }
}

/// How an [`Upstream::call`] failed.
#[derive(Debug)]
pub enum CallError {
    /// The gateway's own deadline ran out: the case each call site answered
    /// from its elapsed-timer arm, and still does.
    Expired,
    /// Any other failure, including a `DEADLINE_EXCEEDED` the upstream
    /// answered itself.
    Answered(tonic::Status),
}

/// The `task` upstream.
pub type TaskUpstream = Upstream;

/// The `iam` upstream.
pub type IamUpstream = Upstream;

/// The `project` upstream.
pub type ProjectUpstream = Upstream;

/// The `tag` upstream (tag S8).
pub type TagUpstream = Upstream;

/// The `memory` upstream (memory M6).
pub type MemoryUpstream = Upstream;

/// The `wiki` upstream (wiki W6). Optional: `None` where it is held means the
/// deployment configured no wiki, and the six wiki tools are not offered.
pub type WikiUpstream = Upstream;

/// The `queue` upstream (queue QU8). Optional, as `wiki` is: `None` where it
/// is held means the deployment configured no queue. Its one RPC is
/// `DeliverNotices`, bounded by the notice timeout rather than the upstream
/// default.
pub type QueueUpstream = Upstream;

/// The `block` upstream (block B6).
pub type BlockUpstream = Upstream;

/// The `agent-prompt` upstream (agent-prompt AP6). Required since ADR-1851
/// step 3, as `block` is.
pub type AgentPromptUpstream = Upstream;

/// The `audit` upstream (audit AU10). Optional, as `wiki` is: `None` where it
/// is held means the deployment configured no audit, and
/// `POST /admin/auth-events` answers 503 without a dial.
pub type AuditUpstream = Upstream;

/// The `adr` upstream (adr S7). Optional, as `audit` is: `None` where it is
/// held means the deployment configured no adr, and the five adr tools are not
/// offered.
pub type AdrUpstream = Upstream;

/// Connect to the `task` logic service, balancing across its replicas.
///
/// **This used to pin to a single pod, and fixing it took a change in two
/// repositories.** gRPC holds one long-lived HTTP/2 connection, so against a
/// Service with a virtual IP every request from this process reached the same
/// upstream pod while the others sat idle looking perfectly healthy — and D68's
/// autoscaler would have answered the resulting latency by adding replicas that
/// also received nothing.
///
/// `task`'s Service is headless now, so DNS returns every pod address, and
/// `yadgar-dial` balances across them and re-resolves as pods come and go.
///
/// The balancing code is a shared crate rather than a copy of
/// `task/src/balance.rs`. Two services needing the same logic is precisely the
/// case the invariant covers: a copy is how they come to disagree about how they
/// find their peers, and the disagreement is invisible until one of them is
/// wrong.
///
/// **`tls` decides the transport, and there is no third state.** `None` is the
/// cleartext path this gateway has always taken; `Some` is the same balancing
/// with the connection encrypted and `task` verified, and it returns an error
/// rather than a cleartext channel if the bundle is unusable.
///
/// **A `task` THAT IS NOT THERE YET IS NO LONGER AN ERROR HERE**, as of `dial`
/// v0.2.0 (ADR-0532). This used to resolve DNS before it built anything and
/// propagate the resolver's error, which `main` turned into a failed boot with
/// `?` — the behaviour that crash-looped this gateway six times on a rebuilt
/// cluster before `task`'s Service existed. The variant was
/// `BalanceError::Dns` rather than `NoEndpoints`: a Service that does not exist
/// answers NXDOMAIN, and the `?` on the resolution came before the
/// empty-answer branch that built `NoEndpoints`. The dial is lazy now: it
/// seeds the balancer with the name and returns a channel, so an absent `task`
/// costs a failed request rather than a pod that never starts, exactly as
/// [`connect_iam`] has always cost one. A CONFIGURATION mistake still fails
/// here — an unusable bundle, a missing client certificate, a host that is not a
/// URI authority.
/// [`connect_task`], with `timeout` ALSO kept as the ceiling on one RPC.
///
/// The one value goes to `dial` and into the [`TaskUpstream`], so the two cannot
/// differ. `tests` pin that.
pub async fn connect_task_bounded(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<TaskUpstream, yadgar_dial::BalanceError> {
    let channel = connect_task(host, port, tls, timeout).await?;
    Ok(TaskUpstream::new(channel, timeout))
}

pub async fn connect_task(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to the `iam` logic service.
///
/// It carries the whole credential lifecycle: `POST /auth/login` and
/// `POST /auth/enrol` ISSUE a token over it (D75, D73), and `attest::attest`
/// RESOLVES one over it on every `tools/call` (ADR-0488).
///
/// **IT GOES THROUGH `yadgar_dial` NOW, and the paragraph that said it could
/// not is deleted rather than softened.** That paragraph gave two reasons and
/// neither survived. The first was ADR-0514: the scheme and the TLS
/// configuration must be decided in one expression, and a hand-rolled
/// `Endpoint` was how that was held here. `yadgar_dial::endpoint` IS that
/// expression — it is the implementation ADR-0514's own record points at — so
/// routing through it keeps the invariant in the one place that owns it
/// instead of holding it in two. The second was D23: `iam`'s Service WAS a
/// ClusterIP rather than headless, so "routing it through `yadgar_dial` would
/// change the balancing decision". It would not. A ClusterIP resolves to ONE
/// address, so the balancer holds one endpoint and every request rides one
/// HTTP/2 connection through kube-proxy — which is exactly what
/// `Endpoint::connect_lazy` did. Nothing about D23 moved.
///
/// **AND THE SERVICE DID BECOME HEADLESS, WITH NO SECOND CODE PATH** — ledger
/// 615 set `clusterIP: None` on `iam`'s chart. That sentence used to read "can
/// become headless later"; it has, and the prediction it made held: this
/// function is unchanged, because it names a host and a port and `yadgar_dial`
/// owns everything downstream of that.
///
/// **WHAT ROUTING IT HERE BUYS is the absence gauge.** `yadgar_dial` publishes
/// `yadgar_dial_upstream_never_resolved` for every upstream it dials, and
/// `deploy`'s `DialUpstreamNeverResolved` rule is the only thing that says a
/// lazy dial is pointed at nothing — ADR-0532 made an absent upstream cost a
/// failed request rather than a failed boot, so the pod is `1/1 Running` and
/// Argo-`Healthy` while it cannot log anybody in. The gauge is emitted from
/// INSIDE that crate, so the hop that bypassed the crate emitted nothing:
/// measured against the live store on 2026-09-05, series existed for `task`,
/// `task-db` and `iam-db`, and none for `iam`.
/// `tests/upstream_absence.rs` holds that, against string literals rather than
/// the crate's exported constant.
///
/// **STILL LAZY, and now lazy by the same mechanism as [`connect_task`].**
/// ADR-0532 seeds the balancer with the NAME — `Peer::Unresolved`, dialled the
/// way `connect_lazy` used to dial it — and withdraws it once an address
/// answers. An absent `iam` therefore degrades to a per-request failure that
/// `http::opaque_status` collapses to one opaque status, exactly as before.
///
/// **What that outage costs is larger than it was.** This comment used to say `/`
/// kept serving throughout, which was true while identity came from headers. It is
/// not true now: attestation goes through this channel, so an `iam` that cannot
/// answer stops MCP traffic too. The mitigation D72 names is a cache in front of
/// the lookup — "on a cache miss, never per request" — and it IS built:
/// [`crate::attest::Credentials`], cleared by the broker events
/// [`crate::invalidate`] consumes. So an `iam` outage costs a resolve per cache
/// miss rather than one per request, bounded by
/// `YADGAR_CREDENTIAL_TTL_SECONDS`.
///
/// **THE BUNDLE IS STILL READ EAGERLY, and that is not in tension with the
/// laziness above.** What stays lazy is the NAME RESOLUTION and the connection
/// — the parts that depend on `iam` existing. `yadgar_dial::connect_tls` calls
/// `TlsOptions::prepare` BEFORE it resolves anything, so a CA bundle that
/// cannot be used is still a refusal to boot rather than a per-request mystery
/// found under traffic.
///
/// The only ways THIS call can fail are a host string that cannot form a URI
/// authority and material that cannot be used — both configuration mistakes
/// rather than outages, and D69's rule is the right one for those.
pub async fn connect_iam(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to `project`, the registry's logic tier (ledger 881).
///
/// **LAZY, LIKE THE OTHER TWO, AND HERE IT IS LOAD-BEARING RATHER THAN MERELY
/// CONSISTENT.** ADR-0674 rules that a gateway whose registry load fails still
/// boots and serves: unscoped surfaces — login, enrolment, health — need no
/// project at all, and crash-looping on an absent twin spends the restart budget
/// without changing anything. An eager dial with a `?` on it in `main` is exactly
/// the six-crash-loop shape ADR-0532 removed, and `project` is the newest service
/// in the estate — the one most likely not to be deployed yet on any given
/// cluster.
///
/// What still fails the boot is what fails it for the other two: a host that is
/// not a URI authority, and material that cannot be used.
///
/// **WHAT AN ABSENT `project` COSTS is one gauge at zero and a counter with a
/// reason of its own.** `crate::project::registry` publishes
/// `yadgar_gateway_project_registry_loaded` from boot, and in the shipped
/// `counting` mode every scoped call is served regardless — so the degraded
/// window is observable without being disruptive. Under `enforcing` it becomes a
/// 503 per scoped call, which is the ADR's intended behaviour and the reason the
/// flip is gated.
pub async fn connect_project(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to `tag`, the tag module's logic tier (tag S8).
///
/// **LAZY, FOR `project`'s REASON**: an absent `tag` must cost the four
/// `/admin/*-tag` routes a 503, never a gateway that does not boot. Nothing
/// else in this process calls `tag`. What fails the boot is what fails it for
/// the other three: a host that is not a URI authority, and material that
/// cannot be used.
pub async fn connect_tag(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to `memory`, the memory module's logic tier (memory M6).
///
/// **LAZY, FOR `project`'s REASON**: an absent `memory` must cost the five
/// memory tools a tool error, never a gateway that does not boot, and the task
/// tools keep answering. What fails the boot is what fails it for the other
/// four: a host that is not a URI authority, and material that cannot be used.
pub async fn connect_memory(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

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

/// Connect to `block`, the block module's logic tier (block B6).
///
/// **LAZY, FOR `project`'s REASON**: an absent `block` must cost the five block
/// tools a tool error, never a gateway that does not boot, and the other tools
/// keep answering. What fails the boot is what fails it for the other required
/// hops: a host that is not a URI authority, and material that cannot be used.
pub async fn connect_block(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    dial(host, port, tls, timeout).await
}

/// Connect to `agent-prompt`, the agent-prompt module's logic tier
/// (agent-prompt AP6).
///
/// **LAZY, FOR `project`'s REASON**: an absent `agent-prompt` must cost the
/// seven agent-prompt tools a tool error, never a gateway that does not boot.
/// Called only when the deployment configured an agent-prompt at all
/// (ADR-1851); what fails the boot then is what fails it for the others.
pub async fn connect_agent_prompt(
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

/// The one dial all eleven `connect_*` share: `tls` picks the transport and
/// `timeout` is the per-request bound [`request_timeout`] read.
async fn dial(
    host: &str,
    port: u16,
    tls: Option<&UpstreamTls>,
    timeout: Duration,
) -> Result<Channel, yadgar_dial::BalanceError> {
    match tls {
        None => yadgar_dial::connect_with_request_timeout(host, port, timeout).await,
        Some(tls) => {
            yadgar_dial::connect_tls_with_request_timeout(host, port, &tls.options(), timeout).await
        }
    }
}

/// The per-request bound for one upstream, read from
/// `<PREFIX>_REQUEST_TIMEOUT_SECONDS` (ADR-0925 Q-C1, ledger 1490).
///
/// **NO FALLBACK** (ADR-0569): unset is a refusal, and so is a value outside
/// `yadgar_dial`'s accepted range. The range is the crate's, not this
/// repository's: below it the bound fires before keepalive can notice a
/// vanished peer, and at 60 or above the ingress has already given up.
///
/// The variable and the chart key are both built from `prefix`, the same way
/// [`UpstreamTls::from_lookup`] builds its names, so the eleven hops cannot
/// drift apart. The error is rendered with its whole `source()` chain: the
/// parse reason of a non-numeric value sits one layer below the head.
pub fn request_timeout(
    prefix: &'static str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Duration, String> {
    let var = format!("{prefix}_REQUEST_TIMEOUT_SECONDS");
    let chart_key = format!("{}.requestTimeoutSeconds", tls::chart_block(prefix));
    yadgar_dial::request_timeout_from_lookup(lookup, &var, &chart_key)
        .map_err(|e| yadgar_telemetry::diagnose::chain(&e))
}

/// D67's request id on every outbound request (ledger 1248).
pub mod request_id;

#[cfg(test)]
pub(crate) mod hang;

#[cfg(test)]
mod tests;
