//! The twelve gRPC upstreams: `task`, `iam`, `project`, `tag`, `memory` here,
//! `block` in [`super::block`] (block B6), `agent-prompt` in
//! [`super::agent_prompt`] and `audit` in [`super::audit`], and the optional
//! `wiki` (`super::wiki`), `queue` (`super::queue`), `adr` (`super::adr`) and
//! `recall` (`super::recall`), all
//! collected in [`Dialled`].
//!
//! Its own module since tag S8 added the fourth, which took
//! [`super`] past the file-size ceiling and [`upstreams`] past the function
//! ceiling. The seam is the one the ceiling pointed at: everything here is
//! one hop's configuration and its lazy dial, and nothing here is about the
//! watch set, the registry or serving.

use std::time::Duration;

use yadgar_gateway::upstream::{
    self, AdrUpstream, AgentPromptUpstream, AuditUpstream, BlockUpstream, IamUpstream,
    MemoryUpstream, ProjectUpstream, TagUpstream, TaskUpstream, WikiUpstream,
};

use super::super::{env_required, refusal};
use super::Boxed;

/// What transport each of the twelve hops uses, as this deployment configured it.
///
/// **OPT-IN, OFF UNLESS A DEPLOYMENT ASKS FOR IT, AND READ PER UPSTREAM so the
/// six can be cut over one at a time.** Nothing configured means the cleartext
/// dial this gateway has always done.
///
/// `.to_string()` on the way out. It dates from when `main` returned `Result`
/// and Rust printed a bare `?` here with Debug, as `NoCaFile("TASK")`. `main`
/// prints Display now (ledger 1258), so the conversion no longer changes what
/// the operator reads; it stays as the sentence it always produced.
///
/// A struct rather than a tuple since the fourth hop: four positional
/// `Option<UpstreamTls>` values of one type are four chances to swap two.
pub struct Transports {
    pub task: Option<upstream::UpstreamTls>,
    pub iam: Option<upstream::UpstreamTls>,
    pub project: Option<upstream::UpstreamTls>,
    pub tag: Option<upstream::UpstreamTls>,
    pub memory: Option<upstream::UpstreamTls>,
    /// `None` when no wiki is configured (ADR-1851); see `super::wiki`.
    pub wiki: Option<super::wiki::Wiki>,
    /// `None` when no queue is configured (ADR-1851); see `super::queue`.
    pub queue: Option<super::queue::Queue>,
    pub block: Option<upstream::UpstreamTls>,
    pub agent_prompt: Option<upstream::UpstreamTls>,
    pub audit: Option<upstream::UpstreamTls>,
    /// `None` when no adr is configured (ADR-1851); see `super::adr`.
    pub adr: Option<super::adr::Adr>,
    /// `None` when no recall is configured (ADR-1851); see `super::recall`.
    pub recall: Option<super::recall::Recall>,
}

pub fn transports() -> Result<Transports, Boxed> {
    let read = |prefix| upstream::UpstreamTls::from_env(prefix).map_err(|e| e.to_string());
    Ok(Transports {
        task: read(upstream::TASK)?,
        iam: read(upstream::IAM)?,
        project: read(upstream::PROJECT)?,
        tag: read(upstream::TAG)?,
        memory: read(upstream::MEMORY)?,
        wiki: super::wiki::transport()?,
        queue: super::queue::transport()?,
        block: super::block::transport()?,
        agent_prompt: super::agent_prompt::transport()?,
        audit: super::audit::transport()?,
        adr: super::adr::transport()?,
        recall: super::recall::transport()?,
    })
}

/// The dialled upstreams, each carrying the request timeout it was
/// dialled with as its ceiling (ADR-1019).
pub struct Dialled {
    pub task: TaskUpstream,
    pub iam: IamUpstream,
    pub project: ProjectUpstream,
    pub tag: TagUpstream,
    pub memory: MemoryUpstream,
    pub wiki: Option<WikiUpstream>,
    pub queue: Option<yadgar_gateway::http::Notices>,
    pub block: BlockUpstream,
    pub agent_prompt: AgentPromptUpstream,
    pub audit: AuditUpstream,
    pub adr: Option<AdrUpstream>,
    pub recall: Option<super::recall::Dialled>,
}

/// One hop's three variables: `<PREFIX>_HOST`, `<PREFIX>_PORT` and
/// `<PREFIX>_REQUEST_TIMEOUT_SECONDS`.
///
/// **NO FALLBACK ON ANY OF THEM** (ADR-0569). An unset host or port refuses the
/// boot naming the variable (`env_required`), a port that is not a number names
/// the variable too, and the timeout refuses unset or outside 14..=59 naming the
/// variable and its chart key (ADR-0925 Q-C1). Those are deployment mistakes,
/// which is the class D69 says fails boot.
pub(super) fn address(prefix: &'static str) -> Result<(String, u16, Duration), Boxed> {
    let host = env_required(&format!("{prefix}_HOST"))?;
    let port: u16 = env_required(&format!("{prefix}_PORT"))?
        .parse()
        .map_err(|e| format!("{prefix}_PORT is not a port number: {e}"))?;
    let timeout = upstream::request_timeout(prefix, |n| std::env::var(n).ok())?;
    Ok((host, port, timeout))
}

/// Dial the upstreams: eight always (`task`, `iam`, `project`, `tag`, `memory`,
/// `block`, `agent-prompt` and `audit`), and `wiki`, `queue`, `adr` and
/// `recall` when configured.
///
/// **EVERY DIAL IS LAZY** (ADR-0532, `dial` v0.2.0): each seeds the
/// balancer with the NAME and returns a channel, so an absent upstream costs a
/// bounded failure per request rather than a pod that never starts. `?` still
/// stands on every line, and what it covers is configuration rather than
/// reachability: a port that is not a number, a host string that cannot form a
/// URI, and a CA bundle that cannot be used.
///
/// **THE CA BUNDLE IS READ HERE even though the channel is lazy**, and the two
/// are not in tension: what stays lazy is the part that depends on the upstream
/// EXISTING. A bundle depends only on the deployment that wrote it, so deferring
/// the read would turn an operator's mistake into a per-request failure found
/// under traffic rather than a refusal to boot.
///
/// `refusal` RATHER THAN `to_string()` on every dial: `BalanceError::Tls` is the
/// one error reaching `main` that hides its reason a layer down.
///
/// - `task`: every task tool (`tools::call`).
/// - `iam`: BOTH halves of the credential lifecycle. `POST /auth/login` and
///   `POST /auth/enrol` issue a token through it (D75, D73), and `attest`
///   resolves one through it on every call, so an `iam` outage degrades all MCP
///   traffic; `attest::Credentials` (D72) is what bounds that cost.
/// - `project`: the registry's logic tier (ledger 881). ADR-0674 rules that its
///   absence costs a degraded window rather than a front door that never opens.
/// - `tag`: the tag module's logic tier (tag S8), reached only from the four
///   `/admin/*-tag` routes. An absent `tag` costs those routes a 503 and
///   nothing else: no MCP tool and no login path goes near it.
/// - `memory`: the memory module's logic tier (memory M6), reached only from the
///   five memory tools. An absent `memory` costs those tools a tool error; the
///   task tools and every other route keep answering.
/// - `wiki`: the wiki module's logic tier (wiki W6), reached only from the six
///   wiki tools, and dialled only when configured (ADR-1851).
/// - `queue`: the queue module's logic tier (queue QU8), reached only by the
///   notice fetch beside each attested call, and dialled only when configured
///   (ADR-1851).
/// - `block`: the block module's logic tier (block B6), reached only from the
///   five block tools, and always dialled (`super::block`).
/// - `agent-prompt`: the agent-prompt module's logic tier (agent-prompt AP6),
///   reached only from the seven agent-prompt tools, and always dialled
///   (`super::agent_prompt`; ADR-1851 step 3).
/// - `audit`: the audit module's logic tier (audit AU10), reached only from
///   `POST /admin/auth-events`, and always dialled (`super::audit`; ADR-1851
///   step 3).
pub async fn upstreams(tls: &Transports) -> Result<Dialled, Boxed> {
    let (host, port, timeout) = address("TASK")?;
    let task = upstream::connect_task_bounded(&host, port, tls.task.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    announce("connected to task", &host, port, &tls.task, timeout);

    let (host, port, timeout) = address("IAM")?;
    let iam = upstream::connect_iam(&host, port, tls.iam.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    announce(
        "iam channel ready (connects on first use)",
        &host,
        port,
        &tls.iam,
        timeout,
    );
    let iam = upstream::Upstream::new(iam, timeout);

    let (host, port, timeout) = address("PROJECT")?;
    let project = upstream::connect_project(&host, port, tls.project.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    announce(
        "project channel ready (connects on first use)",
        &host,
        port,
        &tls.project,
        timeout,
    );
    let project = upstream::Upstream::new(project, timeout);

    let (host, port, timeout) = address("TAG")?;
    let tag = upstream::connect_tag(&host, port, tls.tag.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    announce(
        "tag channel ready (connects on first use)",
        &host,
        port,
        &tls.tag,
        timeout,
    );
    let tag = upstream::Upstream::new(tag, timeout);

    let (host, port, timeout) = address("MEMORY")?;
    let memory = upstream::connect_memory(&host, port, tls.memory.as_ref(), timeout)
        .await
        .map_err(|e| refusal(&e))?;
    announce(
        "memory channel ready (connects on first use)",
        &host,
        port,
        &tls.memory,
        timeout,
    );
    let memory = upstream::Upstream::new(memory, timeout);

    let wiki = super::wiki::dial(tls.wiki.as_ref(), address).await?;
    let queue = super::queue::dial(tls.queue.as_ref()).await?;

    // THE EIGHTH (block B6), whose configuration and dial are its own file.
    let block = super::block::dial(&tls.block).await?;
    // THE NINTH (agent-prompt AP6, required since ADR-1851 step 3), likewise.
    let agent_prompt = super::agent_prompt::dial(&tls.agent_prompt).await?;
    // THE TENTH (audit AU10, required since ADR-1851 step 3), likewise.
    let audit = super::audit::dial(&tls.audit).await?;
    let adr = super::adr::dial(tls.adr.as_ref(), address).await?;
    let recall = super::recall::dial(tls.recall.as_ref(), address).await?;

    Ok(Dialled {
        task,
        iam,
        project,
        tag,
        memory,
        wiki,
        queue,
        block,
        agent_prompt,
        audit,
        adr,
        recall,
    })
}

/// The one boot line each dial writes.
pub(super) fn announce(
    what: &'static str,
    host: &str,
    port: u16,
    tls: &Option<upstream::UpstreamTls>,
    timeout: Duration,
) {
    tracing::info!(
        host = %host,
        port,
        tls = tls.is_some(),
        request_timeout_secs = timeout.as_secs(),
        "{what}"
    );
}
