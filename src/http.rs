//! The HTTP surface: stateless, and POST everywhere but `GET /auth/whoami`.
//!
//! THREE paths matter here, and the asymmetry is the thing to know. `/` is MCP and
//! every call through it carries a credential the gateway resolves against `iam`.
//! `/auth/login` and `/auth/enrol` are not MCP and carry none — they are where a
//! client with no credential gets one (D75, D73), so they are the only
//! unauthenticated surfaces this server has. `/admin/*` and `/auth/whoami`
//! (ADR-0959) are attested like `/`, and refuse a dead credential with one
//! rendering, `authority::attested_refusal`.
//!
//! **All three answer an upstream refusal by ONE rule** (ADR-0507, superseding
//! ADR-0506): `UNAUTHENTICATED` is 401, and every other gRPC code is one opaque
//! status indistinguishable from the rest. [`opaque_status`] IS that rule, in one
//! function, because it is the security property rather than a mapping table.

use std::net::IpAddr;
use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{OriginalUri, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};
use yadgar_telemetry::observe::{Call, Outcome};
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use crate::admin::{Ask, Authority, Bootstrap, BootstrapToken, Verb};
use crate::attest::{self, Attestation, Claimed, Credentials};
use crate::limit::{Bucket, Decision, Limiter};
use crate::mcp::{self, codes, headers, meta_keys};
use crate::pb::yadgar::common::v1::Idempotency;
use crate::pb::yadgar::iam::v1::{
    iam_service_client::IamServiceClient, CreateUserRequest, IssueEnrolmentRequest, LoginRequest,
    RedeemEnrolmentRequest,
};
use crate::source::{PeerAddr, Source, TrustBoundary};
use crate::tools;

mod admin;
mod answer;
mod auth;
mod authority;
mod call;
mod dispatch;
mod gate;
mod listing;
mod project_routes;
mod session;
mod whoami;

pub use answer::{login_status, opaque_status};
pub use call::notices::{Clock, Knobs, Notices};

const SERVICE: &str = "gateway";

/// The bounded labels for the two methods that are not `tools/call`.
///
/// `&'static str` and a closed set, for the same reason `tools::label_for`
/// exists: a metric label must come from a fixed range (D67).
const DISCOVER: &str = "server/discover";
const TOOLS_LIST: &str = "tools/list";
/// The two credential endpoints' labels. PATHS rather than MCP methods, because
/// that is what they are — but bounded and `&'static` for the same D67 reason as
/// the two above.
const AUTH_LOGIN: &str = "auth/login";
const AUTH_ENROL: &str = "auth/enrol";
/// The `module` dimension the credential endpoints report under.
///
/// A FOURTH VALUE in an existing closed set rather than a new series: `degraded`
/// is already labelled `(service, tool, reason, outcome)` plus a module, and these
/// two paths degrade for exactly the reasons a `tools/call` does. One value for
/// both, because the operator's question — "is the cache answering?" — is the
/// same for both and splitting it would halve every count.
const AUTH_MODULE: &str = "auth";

/// The ten administrative endpoints' labels (ADR-0492, D73, ledger 638,
/// ADR-0945, ADR-0972 (2), tag S8, audit AU10).
///
/// PATHS rather than MCP methods, for [`AUTH_LOGIN`]'s reason — that is what they
/// are — and `&'static` and closed for D67's.
///
/// **ONE VALUE PER VERB AND NOT ONE, because these ARE the throttle keys.**
/// [`guard`] passes `endpoint` straight to `Limiter::check_source`, so one label
/// across the verbs would be one bucket across them: an administrator's ordinary work
/// would spend the budget that bounds a bootstrap-token brute force, and the
/// operator watching that budget could not tell the two apart.
const ADMIN_CREATE_USER: &str = "admin/create-user";
const ADMIN_ISSUE_ENROLMENT: &str = "admin/issue-enrolment";
const ADMIN_REVOKE_CREDENTIALS: &str = "admin/revoke-credentials";
const ADMIN_LIST_CREDENTIALS: &str = "admin/list-credentials";
const ADMIN_REVOKE_CREDENTIAL: &str = "admin/revoke-credential";
// Tag S8: the four curation routes, one throttle key each for the reason above.
const ADMIN_LIST_TAGS: &str = "admin/list-tags";
const ADMIN_PROMOTE_TAG: &str = "admin/promote-tag";
const ADMIN_ALIAS_TAG: &str = "admin/alias-tag";
const ADMIN_RETIRE_TAG: &str = "admin/retire-tag";
// Audit AU10: the authentication-trail read, its own throttle key.
const ADMIN_AUTH_EVENTS: &str = "admin/auth-events";
// yaadgaar 270: the name-to-id lookup, its own throttle key.
const ADMIN_LOOKUP_USER: &str = "admin/lookup-user";

/// Where a caller presents D73's bootstrap token.
///
/// **ITS OWN HEADER, NOT `Authorization`**, and the separation is what makes §6's
/// "no actor on the bootstrap path" structural rather than remembered. A request
/// carrying this header is a BOOTSTRAP request and is judged by the bootstrap
/// rules alone — there is no arm in which it falls back to the attested path, so
/// there is no arm in which it acquires an identity that could be stamped by
/// accident. Sharing `Authorization` would have made "which mechanism admitted
/// this?" a question about the value's shape, which is the kind of question that
/// gets answered wrongly under a rewrite.
const BOOTSTRAP_HEADER: &str = "x-yadgar-bootstrap-token";

/// How long an unauthenticated request waits on `iam` before being answered
/// without it.
///
/// A CONSTANT rather than a setting: it bounds a request from a caller who does
/// not have to be anyone, and a bound an operator can raise is one an operator can
/// raise to something useless. Sized well above a healthy call — `iam` spends
/// ~50ms on Argon2id for every attempt, including one for a username it has never
/// seen, and `RedeemEnrolment` is required to pay the same cost for a secret it
/// has never seen — so this fires on a stall rather than on load.
///
/// ONE constant for both paths, not two: they bound the same class of request for
/// the same reason, and two numbers would be two things to keep in agreement.
/// `attest`'s lookup has its OWN, much shorter, because that one sits on the hot
/// path of every call rather than on a person typing a password.
const AUTH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10); // ADR-0569-EXCEPTION(CC): coupled to iam's Argon2id cost, not a tuning knob.

/// The longest `label` `iam` accepts, IN CHARACTERS. Its `MAX_LABEL_CHARS`.
///
/// **A SECOND ENFORCEMENT POINT, NOT A SECOND AUTHORITY.** `iam/src/service.rs`
/// owns this number and keeps its check: `iam`'s gRPC is reachable in-cluster
/// without this process — that is how the identity ceremony mints the first
/// administrator — so a bound that lived only here would leave the path this
/// server does not sit on unguarded. What the copy here buys is the STATUS: an
/// over-long label refused upstream comes back as `INVALID_ARGUMENT`, and
/// [`opaque_status`] collapses that into a 503 that says login is unavailable.
/// Nothing is unavailable. The request was measurable from here.
///
/// **DRIFT CUTS BOTH WAYS AND ONLY ONE WAY IS OBVIOUS.** Too LOOSE here and the
/// 503 comes back for the labels between the two numbers, which is the defect
/// this exists to close, quietly reopened. Too TIGHT here and this server refuses
/// a request `iam` would have accepted — a 400 the caller cannot appeal to any
/// upstream, which is worse than what it replaced. If `iam` moves its constant,
/// this one moves with it.
///
/// **CHARACTERS AND NOT BYTES.** The column is `label VARCHAR(255)` on utf8mb4
/// and `VARCHAR(n)` there bounds characters, so 255 four-byte codepoints is 1020
/// bytes and stores without complaint. A `.len()` check here would refuse it and
/// invent a rule `iam` does not have.
const MAX_LABEL_CHARS: usize = 255; // ADR-0569-EXCEPTION(CB): contract bound to iam's own MAX_LABEL_CHARS; a second enforcement point, not a second authority.

/// The longest password `iam.RedeemEnrolment` will hash, IN BYTES. Its
/// `MAX_PASSWORD_BYTES`.
///
/// **ENROLMENT ONLY, AND THE ASYMMETRY IS THE POINT.** `RedeemEnrolment` hashes
/// the password BEFORE it looks the secret up — which is what stops its
/// `INVALID_ARGUMENT` from reporting that the secret was good — so an unbounded
/// input there is Argon2id work a stranger can ask for. `Login` has no
/// counterpart bound: it verifies against a stored hash and answers 401 whatever
/// the length. Borrowing this number onto the login path would refuse a request
/// `iam` accepts, and an edge check that invents refusals is a defect wearing the
/// shape of a fix.
///
/// The same second-enforcement-point argument as [`MAX_LABEL_CHARS`] above, and
/// `iam` keeps its own check for the same reason.
///
/// BYTES, because that is the unit `iam` uses (`r.password.len()`) and a password
/// is hashed as bytes.
const MAX_PASSWORD_BYTES: usize = 1024; // ADR-0569-EXCEPTION(CB): contract bound to iam's own MAX_PASSWORD_BYTES; a second enforcement point, not a second authority.

/// The largest request body this server accepts, over EVERY route, in bytes.
///
/// A contract on payload size rather than a tuning knob: every caller must get
/// the same answer, and a value an operator could raise per-deployment would
/// make "my request is too large" depend on which cluster answered it.
const MAX_BODY_BYTES: usize = 1024 * 1024; // ADR-0569-EXCEPTION(CB): a contract bound on payload size, not a tuning knob.

pub struct AppState {
    pub attestation: Attestation,
    pub task: crate::upstream::TaskUpstream,
    /// The `iam` logic service. ONE channel, and it now carries both halves of
    /// the credential lifecycle: `/auth/login` and `/auth/enrol` ISSUE a token
    /// through it, and `attest` RESOLVES one through it on every `tools/call`.
    ///
    /// It used to issue and nothing more, with identity coming from headers the
    /// caller wrote. A second channel for the resolving half would have been a
    /// second address for one service, which is the confusion the deleted
    /// `YADGAR_IAM_ADDR` was.
    pub iam: crate::upstream::IamUpstream,
    /// The `tag` logic service (tag S8). Reached ONLY by the four
    /// `/admin/*-tag` curation routes, behind an attested administrator; no MCP
    /// tool calls it (D73, ADR-0492).
    pub tag: crate::upstream::TagUpstream,
    /// The `memory` logic service (memory M6). Reached ONLY by the five memory
    /// tools, through `tools::call`.
    pub memory: crate::upstream::MemoryUpstream,
    /// The `wiki` logic service (wiki W6). Reached ONLY by the six wiki tools,
    /// through `tools::call`. `None` when the deployment set no `WIKI_HOST`
    /// (ADR-1851): the six tools are then not offered at all.
    pub wiki: Option<crate::upstream::WikiUpstream>,
    /// The notice hop (queue QU8): `queue`'s `DeliverNotices`, its bound and
    /// its breaker. `None` when the deployment set no `QUEUE_HOST` (ADR-1851):
    /// then no notice is fetched, and `create_memory` stays synchronous.
    pub queue: Option<Notices>,
    /// The `block` logic service (block B6). Reached ONLY by the five block
    /// tools, through `tools::call`.
    pub block: crate::upstream::BlockUpstream,
    /// The `agent-prompt` logic service (agent-prompt AP6). Reached ONLY by the
    /// seven agent-prompt tools, through `tools::call`. Required since
    /// ADR-1851 step 3, as `block` is.
    pub agent_prompt: crate::upstream::AgentPromptUpstream,
    /// The `audit` logic service (audit AU10). Reached ONLY by
    /// `POST /admin/auth-events`, behind an attested administrator; no MCP tool
    /// calls it (ADR-0492). `None` when the deployment set no `AUDIT_HOST`
    /// (ADR-1851): the route then answers 503 and dials nothing.
    pub audit: Option<crate::upstream::AuditUpstream>,
    /// The `adr` logic service (adr S7). Reached ONLY by the five adr tools,
    /// through `tools::call`. `None` when the deployment set no `ADR_HOST`
    /// (ADR-1851): the five tools are then not offered at all.
    pub adr: Option<crate::upstream::AdrUpstream>,
    /// The `recall` orchestrator and the D77 handle cache (recall R5). Reached
    /// ONLY by the `recall` tool, through `tools::call`. `None` when the
    /// deployment set no `RECALL_HOST` (ADR-1851): the tool is then not
    /// offered at all.
    pub recall: Option<crate::tools::Recall>,
    /// What `iam` last said about each token this replica has seen (D72,
    /// ADR-0491). Held here for the same reason the limiter is: it is process
    /// state, and one built per request would cache nothing.
    pub credentials: Credentials,
    /// D74's token buckets, in the shared cache. Held here rather than built per
    /// request so one connection manager serves the whole process.
    pub limiter: Limiter,
    /// Origins permitted to reach this server from a browser. Empty means no
    /// browser origin is accepted at all, which is the correct default for a
    /// server whose clients are agents.
    pub allowed_origins: Vec<String>,
    /// How many proxies stand in front, and which peers may be them, as this
    /// deployment declares it (ADR-0520, D80). `Undeclared` is the default and
    /// it REFUSES — see [`crate::source`].
    pub trust: TrustBoundary,
    /// What bounds the two unauthenticated endpoints (task 497). See
    /// [`CredentialLimits`].
    pub credential_limits: CredentialLimits,
    /// What bounds the ten administrative endpoints (§3.2).
    ///
    /// **A THIRD AND FOURTH BUCKET RATHER THAN A SHARE OF
    /// [`Self::credential_limits`].** Sharing login's would make an
    /// administrator's ordinary work consume a budget sized for password
    /// attempts, and would make a bootstrap-token brute force spend a bucket an
    /// operator reads as login pressure. Same TYPE, because the attributed and
    /// unattributed split is the same split for the same reason — see
    /// [`CredentialLimits`], whose whole argument applies here unchanged.
    pub admin_limits: CredentialLimits,
    /// D73's bootstrap token as this deployment holds it (ADR-0492).
    ///
    /// [`BootstrapToken::disabled`] where no Secret is mounted, which disables
    /// the bootstrap path and NOTHING else — see the type for why that is
    /// serve-and-disable rather than ADR-0569's refuse-to-start.
    pub bootstrap: BootstrapToken,
    /// The fail-closed switch on the pre-minted `create-user` arm, from
    /// `adminBootstrap.refusePreMintedUserId`. See [`crate::admin::PreMintedIds`].
    pub pre_minted_ids: crate::admin::PreMintedIds,
    /// How often a client should re-poll `tools/list` for a changed catalogue,
    /// resolved from `gateway.yaml`'s `toolsPoll.intervalSeconds`
    /// (ADR-0569/0570). Read once at boot and held for the life of the
    /// process, same as every other knob on this struct — a rotated value
    /// restarts the pod via `rotate::GatewayDocument`'s membership in the
    /// ADR-0523 watch set rather than being re-read per request.
    pub tools_poll_interval: std::time::Duration,
    /// The project registry, the validation mode, and the channel a refusal is
    /// composed over (ledger 881).
    ///
    /// Held here for the reason [`Self::credentials`] is: the loaded set is
    /// process state, and one built per request would resolve against nothing.
    /// **In the shipped `counting` mode it refuses nobody** — see
    /// [`crate::project`], whose module comment is the argument for why a counted
    /// stage exists before an enforcing one.
    pub projects: Arc<crate::project::Validator>,
    /// The registry-change broadcast the `/project/*` routes publish on after a
    /// change (OQ6, `crate::registry_broadcast`).
    pub broadcast: crate::registry_broadcast::Broadcast,
}

/// The two buckets that bound `/auth/login` and `/auth/enrol` (task 497).
///
/// # Why TWO numbers rather than one
///
/// The bucket is keyed on a source address, and how much that address is WORTH
/// depends on whether this deployment can attribute it. Those are two different
/// controls wearing one mechanism, and giving them one rate makes whichever
/// deployment you did not think about wrong:
///
/// - **Attributed** — the trust boundary is declared and was met, so the key
///   names one client. The bucket's job is GUESS PREVENTION, and it is sized
///   for a person typing a password: a handful at once and then slowly.
/// - **Unattributed** — the boundary is undeclared, or a request did not arrive
///   through the declared chain, so the key names the nearest hop this process
///   saw. Behind an ingress that is ONE address for every caller in the
///   installation. A guess-prevention rate here would let one attacker at that
///   rate refuse every login for everybody — a limiter that is itself the
///   outage. So this bucket's job is the OTHER half of 497: bounding the
///   Argon2id CPU an unauthenticated stranger can spend, which `iam` pays per
///   attempt whether or not the username exists. It is sized against a core, not
///   against a guesser.
///
/// **Guess prevention arrives when the operator declares the boundary**, and that
/// is the honest statement of what an undeclared deployment gets. It is not a
/// weaker version of the same control; it is the other control. Saying so here
/// rather than letting a reader infer it from two numbers is the point of this
/// type existing at all.
#[derive(Debug, Clone, Copy)]
pub struct CredentialLimits {
    /// Per attributable CLIENT address.
    pub attributed: Bucket,
    /// Per OBSERVED hop, which behind a proxy is shared by everyone.
    pub unattributed: Bucket,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .merge(dispatch::routes())
        .merge(auth::routes())
        .merge(admin::routes())
        .merge(whoami::routes())
        .merge(session::routes())
        .merge(project_routes::routes())
        .layer(tower_http::limit::RequestBodyLimitLayer::new(
            MAX_BODY_BYTES,
        ))
        .with_state(state)
}

async fn method_not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, "MCP uses POST").into_response()
}

#[cfg(test)]
mod tests;
