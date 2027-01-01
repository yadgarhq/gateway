//! Wiring, and the one thing that must happen before the listener binds.
//!
//! **THE METRICS RECORDER IS INSTALLED FIRST, BEFORE ANY OTHER PHASE
//! (ADR-0677).** A `gauge!` or `counter!` reached before it is discarded with no
//! error and no log line, so a component wired above that call publishes a boot
//! value nobody can ever see. The constraint is stated at the call itself, and
//! `tests/boot_ordering.rs` asserts it rather than trusting the sentence.
//!
//! **Attestation is resolved next, and it can no longer fail.** It used to exit
//! the process when neither identity source was configured, because the only
//! available default was trusting the caller — D69's rule for a missing
//! capability, applied to identity. iam-backed attestation is implemented now, so
//! an unset environment selects THAT, and a deployment reaches the trusting path
//! only by naming it. There is no unconfigured state left to refuse. Resolving it
//! ahead of the rest of the wiring is still worth the line: the log below says
//! which source this process will use, before it accepts anything.
//!
//! The upstream connection is NOT gated the same way, deliberately — same
//! reasoning as `task`: the twin's own boot is gated, so an unreachable `task`
//! means no endpoint, and failing a request with an upstream error is
//! recoverable where refusing to start is not. Under D68 a pod stuck in startup
//! is one the autoscaler cannot help.
//!
//! **THAT HELD FOR `iam` AND NOT FOR `task` UNTIL `dial` v0.2.0.**
//! `upstream::connect_iam` has always been lazy; `upstream::connect_task` went
//! through `yadgar_dial::connect`, which resolved DNS eagerly and returned an
//! error for an empty answer, and the `?` on it made a `task` Service that did
//! not exist yet a failed boot. ADR-0532 made that dial lazy as well, so the
//! paragraph above now describes `task` as well as `iam` — and by the SAME
//! mechanism, since `connect_iam` and `connect_project` go through `yadgar_dial`
//! too.
//!
//! **WHAT IT COSTS, stated rather than left to be found.** The readiness probe
//! is a `tcpSocket` on the HTTP port, so this pod reports Ready as soon as it is
//! listening: with `task` absent it serves an opaque failure for every task
//! tool, and with `iam` absent it cannot attest at all, which is every
//! `tools/call`. The probe is deliberately NOT changed to gate on an upstream,
//! and the reason is D69's own scope rather than a preference: **D69's
//! boot-failure rule is about a capability of an engine the module OWNS**, which
//! is why the sequence it names is probe, migrate, then listen and why the `-db`
//! services are where that sequence lives. This gateway owns no engine, so the
//! only thing it could gate on is an RPC asking an upstream whether the upstream
//! is up — inference by proxy, which D69's first rule refuses by name, and the
//! cascade this paragraph rejects, moved one layer up.
//!
//! **The discriminator that generalises is whether a RESTART could change the
//! outcome.** An unusable CA bundle, a client certificate that is not mounted, a
//! host that is not a URI authority: a permanent gap, identical after a restart,
//! so fail boot — and all of those still do. An upstream that has not appeared
//! yet: transient, and a restart only costs backoff, so dial lazily.
//!
//! What makes the absent state visible instead is `yadgar_dial`'s refresh loop,
//! which logs at ERROR on every tick while a host has never resolved, distinctly
//! from the warning a blip gets. **That line reaches `kubectl logs` and nothing
//! else today**: `dial` exports no metric for the never-resolved state, no chart
//! here ships a `PrometheusRule`, and nothing ships logs off the node. The
//! signal exists and is not yet alertable.
//!
//! **WHY THE RECORDER IS FIRST (the prose that used to sit above `install_prometheus` in `run`).**
//! THAT IS NOT HYPOTHETICAL. The call used to sit seven lines BELOW the `boot::wiring` await.
//! `Registry::start` sets `yadgar_gateway_project_registry_loaded` to `0` from inside that
//! await, so the gauge reached a scrape ONLY once the registry had loaded and a replica whose
//! registry had never loaded was indistinguishable from one nobody scraped — the exact failure
//! that gauge's own comment forbids. The absent series is also why the gateway spent a release
//! dialling `project` on `project-db`'s port with nothing saying so. `tests/boot_ordering.rs`
//! is the guard; a scrape of a replica that never loaded is the proof.
//!
//! FIRST, rather than merely above `boot::wiring`, because "above the one phase that publishes
//! at boot today" has to be re-derived every time a phase is added — and stating the constraint
//! at one call site demonstrably did not generalise to the next one. Nothing in `run` before the
//! call depends on a boot phase: the address is one environment variable, and
//! `install_prometheus` binds a listener and installs the global recorder. Two consequences,
//! both accepted: "metrics endpoint listening" is now the first line of the boot log, and an
//! unparseable METRICS_LISTEN fails the boot before the attestation source is resolved.
//!
//! The BINARY installs the exporter, never the library — a library that installs one picks the
//! backend for every service linking it. A failure is logged and ignored: telemetry must never
//! fail a call (D67), and that rule covers the metrics endpoint too.

use std::net::SocketAddr;
use std::sync::Arc;

use yadgar_gateway::http::AppState;

/// The boot sequence, phase by phase, in the order `run` calls them.
mod boot;

use boot::{env_required, install_logging, log_trust_boundary};

/// The process entry point: run the service, and print a refusal as its SENTENCE.
///
/// **NOT `main() -> Result`** (ledger 1258). Rust prints a `main` that returns
/// `Err` with DEBUG, so even a refusal already converted to its sentence
/// arrived quoted and escaped — `Error: "LISTEN is not a host:port address: \
/// invalid socket address syntax"` — and a bare `.parse()?` that skipped any
/// conversion arrived as the parse error's Debug, e.g. `ParseIntError { kind:
/// InvalidDigit }`. ADR-0569 asks a refusal to name the knob and where it is
/// set; an operator reading a crash loop must get that as plain text.
/// `tests/boot_message.rs` runs the binary and holds it. Shape and wording
/// follow `iam-db`'s `main`.
///
/// The exit status is unchanged: an `Err` from `main` exits 1, and so does
/// `ExitCode::FAILURE`. A drain — after SIGTERM or after a rotation — still
/// returns `Ok(())` and exits 0, which `tests/exit_chain.rs` holds (ledger 748).
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    install_logging();

    // PHASE 0: THE METRICS RECORDER, BEFORE EVERY OTHER PHASE (ADR-0677).
    //
    // NOTHING BELOW THIS LINE MAY MOVE ABOVE IT. `metrics::gauge!` and `metrics::counter!` are
    // accepted whenever no recorder is installed and then DISCARDED SILENTLY. The history, and why
    // it is FIRST rather than merely above `boot::wiring`, is in the module docs. The BINARY
    // installs the exporter, never the library; a failure is logged and ignored (D67).
    let metrics_addr: SocketAddr = env_required("METRICS_LISTEN")?
        .parse()
        .map_err(|e| format!("METRICS_LISTEN is not a host:port address: {e}"))?;
    if let Err(e) = yadgar_telemetry::metrics::install_prometheus(metrics_addr) {
        tracing::warn!(error = %e, "metrics endpoint unavailable; continuing without it");
    }

    let (attestation, credentials, ttl, broker) = boot::identity()?;

    let (limiter, valkey_password) = boot::rate_limiting()?;

    let boot::Wiring {
        bootstrap,
        watch_inputs,
        schedule,
        tools_poll_interval,
        task,
        iam,
        tag,
        memory,
        wiki,
        queue,
        block,
        agent_prompt,
        audit,
        adr,
        recall,
        projects,
    } = boot::wiring(&broker, &valkey_password, limiter.tls()).await?;
    let recall = recall.map(|r| recall_hop(r.upstream, r.handle_ttl, r.handle_max_bytes, &limiter));

    // THE FIRST POINT AT WHICH BOTH VALUES EXIST: the attestation source from
    // phase 1 and the org-grant knob `boot::wiring` read. Team grants enforced
    // against a caller-written identity enforce nothing, so that does not boot.
    boot::refuse_unverifiable_enforcement(&attestation, projects.org_grants())?;

    let broadcast = start_broadcast(broker.clone(), &projects);

    // AFTER THE EXPORTER, NEVER BEFORE IT. A value recorded before there is a recorder is a
    // value nobody ever sees. This process serves no certificate, so the only series it
    // publishes is the CLIENT leaf's — which under ADR-0516 is the one whose expiry stops a hop.
    watch_inputs.export_not_after();

    let (allowed_origins, trust, credential_limits, admin_limits) = boot::http_configuration()?;
    // NO COMPILED-IN DEFAULT (ADR-0569): absent or not "1"/"0" refuses the boot.
    let pre_minted_ids = yadgar_gateway::admin::PreMintedIds::from_env()?;
    log_trust_boundary(&trust);

    let state = Arc::new(AppState {
        attestation,
        task,
        iam,
        tag,
        memory,
        wiki,
        queue,
        block,
        agent_prompt,
        audit,
        adr,
        recall,
        credentials,
        limiter,
        allowed_origins,
        trust,
        credential_limits,
        admin_limits,
        bootstrap,
        pre_minted_ids,
        tools_poll_interval,
        projects,
        broadcast,
    });

    serve_state(state, broker, ttl, watch_inputs, schedule).await?;

    Ok(())
}

/// The tail of the boot: warm the limiter, start invalidation, serve, and stop the warm-up.
///
/// Moved out of `run` unchanged (yaadgar 1436 item 6) so `run` keeps room under the complexity
/// hook's function ceiling. The order is the one `run` had: warm, invalidation, serve, abort.
async fn serve_state(
    state: Arc<AppState>,
    broker: Option<yadgar_gateway::invalidate::Broker>,
    ttl: std::time::Duration,
    watch_inputs: yadgar_gateway::rotate::Inputs,
    schedule: yadgar_gateway::rotate::Schedule,
) -> Result<(), Box<dyn std::error::Error>> {
    // SPAWNED, NEVER AWAITED (D69/ADR-0555, ledger 1430): `Limiter::warm` gives the cache
    // connection a head start in the background, but this boot must not wait on a downstream any
    // more than it ever did — `tokio::spawn` returns at once. A Valkey that is down at boot is
    // retried by that task until it answers (ledger 1438), so no request has to pay for the connect.
    let warming = tokio::spawn({
        let state = Arc::clone(&state);
        async move { state.limiter.warm().await }
    });

    boot::start_invalidation(broker, ttl, Arc::clone(&state)).await;

    let served = boot::serve(state, watch_inputs, schedule).await;
    // ABORTED WHEN SERVING ENDS, on every path out of `serve`: a warm-up still
    // retrying against an absent cache has nothing left to warm for, and must
    // not hold a connect open through the rest of shutdown (ledger 1438).
    warming.abort();
    served?;

    Ok(())
}

/// THE REGISTRY BROADCAST (OQ6), on its own broker connection, started
/// whether or not the credential cache is on: a replica that missed a create
/// must reload whatever its cache does. Spawned, never awaited.
fn start_broadcast(
    broker: Option<yadgar_gateway::invalidate::Broker>,
    projects: &Arc<yadgar_gateway::project::Validator>,
) -> yadgar_gateway::registry_broadcast::Broadcast {
    let projects = Arc::clone(projects);
    let reloader = yadgar_gateway::registry_broadcast::Reloader::spawn(move || {
        let projects = Arc::clone(&projects);
        async move { projects.reload(&yadgar_gateway::request_id()).await }
    });
    yadgar_gateway::registry_broadcast::start(broker, reloader)
}

/// The `recall` tool's hop (recall R5): the dialled upstream, and the D77
/// handle cache in the shared Valkey, reached through the limiter's client
/// (ADR-1667: the shared cache, no second `VALKEY_*` contract).
fn recall_hop(
    upstream: yadgar_gateway::upstream::RecallUpstream,
    ttl: std::time::Duration,
    max_bytes: usize,
    limiter: &yadgar_gateway::limit::Limiter,
) -> yadgar_gateway::tools::Recall {
    use yadgar_gateway::tools::handle::{Handles, Valkey};
    yadgar_gateway::tools::Recall {
        upstream,
        handles: Handles::new(Arc::new(Valkey::new(limiter.client())), ttl, max_bytes),
    }
}
