//! [`watch_set`]: the ADR-0523 watch set, as one expression.
//!
//! Its own file since wiki W6 added `wiki`, which took `rotate.rs` past the
//! 500-line ceiling (#793 allows the split). The list and its reasons moved
//! unchanged. Each later upstream took its place in the list by its own name:
//! `queue`, `block`, `agent_prompt`, `audit` and `adr`, in that order, after
//! `wiki`. Members are named here and never numbered, because a number goes
//! stale each time a member is added (yaadgaar #619, #1436).

use std::path::Path;

use yadgar_cache::tls;

use super::{Configuration, GatewayDocument, Inputs, SERVICE};
use crate::invalidate::Broker;
use crate::upstream::UpstreamTls;

/// Everything this deployment read at boot, hashed as it was read.
///
/// **THE LIST IS THE ASSERTION.** TLS is opt-in and read PER UPSTREAM so they
/// can be cut over one at a time, and `Option<M>: Material` folds an absent one
/// to nothing — so no argument needs a branch. A watch set that is empty
/// because every hop is cleartext is the ordinary deployment today, and
/// [`yadgar_lifecycle::rotate::watch`] never ends on one.
///
/// **THE SHARED CLIENT PAIR IS HASHED ONCE.** `gateway-client-tls` is presented
/// to every peer, so the same two paths arrive once per TLS peer: every upstream, `broker`
/// and `valkey`. The fold watches a path once, in the position it first appeared.
///
/// **THE TWO PASSWORDS ARE `broker` AND `cache_password`, and neither is transport.**
/// `broker` is `crate::invalidate::Broker`, which keeps the path beside the
/// value precisely so this set can be built from the RESOLVED credential rather
/// than by reading the environment a second time; a second reading could name a
/// different file from the one actually opened. `cache_password` is the plain
/// path `main.rs` read `YADGAR_VALKEY_PASSWORD_FILE` from, taken as `&Path`
/// exactly the way the three `*-db` services take their database password —
/// this gateway has no resolved cache-credential type to hang a [`Material`](super::Material) on,
/// and inventing one to satisfy the shape would be a restructuring rather than
/// a fix.
///
/// **BOTH ARE `Option`, AND BOTH ARE `Some` IN THE DEPLOYMENT RUNNING TODAY.**
/// The chart sets `rateLimit.passwordSecret` by default and points `nats.url` at
/// a broker whose authorization block declares a `gateway` user, so a reference
/// pod resolves both credentials and watches both password files.
/// Both files are read boot-fatally — an unreadable or empty one refuses the
/// start — so a pod that is up has read both, and a rotation of either now ends
/// it. The `Option` is for the off-reference deployment that runs an open cache
/// or an open broker (D80): there the credential names no file, `Option<M>:
/// Material` folds it to nothing, and it cannot push
/// [`WATCHED_FILES_UNREADABLE`](super::WATCHED_FILES_UNREADABLE) off zero by watching a path that never
/// existed.
///
/// **THE CACHE HOP'S TRANSPORT IS `valkey`, RIGHT AFTER `broker` AND
/// BEFORE `cache_password` (B-V3, ADR-0852).** `valkey` is `Option<&
/// UpstreamTls>`, the same type every upstream argument already is — unlike `broker`'s own TLS, which folds into `Broker`'s own
/// [`Material`](super::Material) impl because `async-nats` re-reads its paths on every
/// reconnect. `redis::Client::build_with_tls` instead bakes the cache hop's
/// bytes into the `Client` once, in `limit::Limiter::new`, so there is no
/// analogous place to hang the transport beside a credential the way
/// `Broker` does — `crate::limit::Limiter::tls` is the resolved value this
/// set is built from, the same reason `cache_password` is taken as the path
/// `main.rs` itself read rather than a second read of the environment. It is
/// `None` on every deployment today, and `Option<M>: Material` folds an
/// absent one to nothing. What it buys on the day the cut-over reaches the
/// cache (B-V4.2): a rotated bundle for this hop ends this process exactly
/// as a rotated `task` bundle does, rather than being the one hop whose
/// rotation is silent.
///
/// **AND THE CACHE LIBRARY'S OWN READ SET, FOLDED IN RIGHT AFTER `valkey`
/// (yaadgaar 274).** The cache hop's files are not read here: `yadgar_cache::
/// tls::{check, certificates}` read them, from the paths `valkey` names. So
/// the set also folds [`tls::watched_files`], the library's own list of what
/// those two functions read, with `Inputs::also`. Today it names the same three
/// paths `UpstreamTls`'s impl already added, and `also` watches a path once,
/// so the set is unchanged. What it buys: a file the library starts to read
/// joins the watch set without a change here, and the `boot-reads-watched`
/// gate can hold that through the `ADR-0523-LIBRARY-WATCHED` marker below.
/// `valkey` stays in the list because its impl records the client leaf for the
/// expiry gauge, which a plain path does not.
///
/// **D73'S BOOTSTRAP TOKEN IS `bootstrap_token`, AND IT IS ABSENT ON THE DEPLOYMENT
/// RUNNING TODAY.** The chart mounts no `admin-bootstrap-token` Secret yet
/// (ledger 638's step 7), so this arm folds to nothing and the reference pod
/// watches what it always did. What it buys on the day the mount lands: the token
/// is held as a DIGEST for the life of the process, so a Secret rotated
/// underneath a running pod would otherwise leave the gateway comparing against
/// the value it booted with — the `present-and-wrong` shape ADR-0596 names, and
/// one no existence check discriminates. `Option<&Path>` rather than a resolved
/// type for `cache_password`'s reason: there is no credential object here to hang
/// a [`Material`](super::Material) on, and inventing one to satisfy the shape would be a
/// restructuring rather than a fix.
///
/// **THE MOUNTED CONFIGURATION DOCUMENT IS `config` (step 2a).**
/// `config` is `shared/shared.yaml`, mounted from `yadgarhq/config`'s `shared`
/// ConfigMap, and it is a [`Material`](super::Material) like the others: `Configuration`
/// implements the trait by returning the one file it read its schedule from
/// (`yadgar_lifecycle::rotate::Configuration::files`), so folding it in here
/// joins the document to the ADR-0523 watch set through the exact same
/// `Inputs::also` path the CA bundles and the client leaf already take. An
/// operator editing `shared.yaml` restarts this pod exactly as editing a CA
/// bundle would.
///
/// **`gateway.yaml` IS `gateway_config`, THE LAST, and the first gateway-only
/// document this service ever watched.** Until the `tools/list` poll interval, `config-gateway` was
/// mounted and unread — see `chart/templates/deployment.yaml`'s volume-mount
/// comment, which named this exact gap and said the fix belongs in the same
/// pull request as the first gateway-only knob. This is that pull request:
/// [`GatewayDocument`] is a [`Material`](super::Material) on the same terms as [`Configuration`],
/// so an operator editing `gateway.yaml` now restarts this pod too.
///
/// Called from `main.rs` INSIDE boot and BEFORE the dials: every entry is hashed
/// as it is added, so the baseline is the bytes the process actually loaded.
/// Collecting paths and reading them when the watcher first polls would put the
/// rest of boot inside a window where a kubelet swap quietly becomes the
/// baseline, and the real rotation would never be noticed.
/// **ONE ARGUMENT PER MEMBER, AND THE ALTERNATIVE IS WORSE THAN THE LINT.** Grouping
/// them into a struct is what clippy is asking for, and a struct that satisfied
/// the call sites would carry `Default` — at which point `tests/assembly.rs`'s
/// per-half cases could omit a member with `..Default::default()`, and a NEW
/// member added later would be silently absent from every one of them. That is
/// precisely the mutation this list exists to kill: the file's opening comment is
/// "an upstream deleted from that list turns this red". Positional arguments make
/// every call site name every member, so adding one is a visible edit everywhere
/// it matters.
// ADR-0523-LIBRARY-WATCHED: yadgar_cache::tls
#[allow(clippy::too_many_arguments)]
pub fn watch_set(
    task: Option<&UpstreamTls>,
    iam: Option<&UpstreamTls>,
    project: Option<&UpstreamTls>,
    tag: Option<&UpstreamTls>,
    memory: Option<&UpstreamTls>,
    wiki: Option<&UpstreamTls>,
    queue: Option<&UpstreamTls>,
    block: Option<&UpstreamTls>,
    agent_prompt: Option<&UpstreamTls>,
    audit: Option<&UpstreamTls>,
    adr: Option<&UpstreamTls>,
    recall: Option<&UpstreamTls>,
    broker: Option<&Broker>,
    valkey: Option<&UpstreamTls>,
    cache_password: Option<&Path>,
    bootstrap_token: Option<&Path>,
    config: &Configuration,
    gateway_config: &GatewayDocument,
) -> Inputs {
    let inputs = Inputs::of(
        SERVICE,
        &[
            &task,
            &iam,
            // `project` (ledger 881), IN THE SAME POSITION ITS DIAL
            // TAKES. It is `None` on every deployment today — no module serves
            // TLS yet, and TLS is opt-in per upstream so each can be cut
            // over one at a time — and `Option<M>: Material` folds an absent one
            // to nothing. What it buys on the day the cut-over reaches
            // `project`: a rotated bundle for that hop ends this process exactly
            // as a rotated `task` bundle does, rather than being the one upstream
            // whose rotation is silent.
            &project,
            // `tag` (tag S8), `memory` (memory M6) and `wiki` (wiki W6), for
            // `project`'s reason. `wiki` is also `None` where no wiki is
            // configured at all (ADR-1851).
            &tag,
            &memory,
            &wiki,
            // `queue` (queue QU8), for `wiki`'s reason: `None` where no
            // queue is configured (ADR-1851).
            &queue,
            // `block` (block B6), for `project`'s reason. Unlike `wiki` and
            // `queue`, `block` is required, so only cleartext folds it away.
            &block,
            // `agent_prompt` (agent-prompt AP6), for `block`'s reason: required
            // since ADR-1851 step 3, so only cleartext folds it away.
            &agent_prompt,
            // `audit` (audit AU10), for `agent_prompt`'s reason: required
            // since ADR-1851 step 3, so only cleartext folds it away.
            &audit,
            // `adr` (adr S7), for `wiki`'s reason: `None` where no adr
            // is configured (ADR-1851).
            &adr,
            // `recall` (recall R5), for `adr`'s reason: `None` where no recall
            // is configured (ADR-1851).
            &recall,
            &broker,
            // THE CACHE HOP'S OWN TRANSPORT (B-V3, ADR-0852), SEPARATE FROM
            // `broker` for the reason given above it: `redis` bakes its bytes
            // into a `Client` once rather than re-reading paths, so there is
            // no credential-carrying type to fold this into the way the
            // broker's TLS folds into `Broker`.
            &valkey,
        ],
    );
    // THE CACHE LIBRARY'S READ SET (yaadgaar 274), in `valkey`'s position.
    valkey
        .map(|valkey| {
            tls::watched_files(
                valkey.ca_file(),
                valkey
                    .client_certificate_file()
                    .zip(valkey.client_key_file()),
            )
        })
        .unwrap_or_default()
        .into_iter()
        .fold(inputs, |inputs, path| inputs.also(path))
        .take(&cache_password)
        .take(&bootstrap_token)
        .take(config)
        .take(gateway_config)
}
