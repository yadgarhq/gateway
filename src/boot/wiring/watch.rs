//! The ADR-0523 watch set: every file this boot read and must restart on.
//!
//! Its own file since yaadgaar #793: [`super::wiring`] stood at 120 of its 120
//! lines, and each new hop adds an argument here. The lines are unchanged and
//! run at the same point in the boot.
//!
//! THE WATCH SET, ASSEMBLED FROM THE RESOLVED CONFIGURATION AND BEFORE THE
//! DIALS (ADR-0523). The baseline is the bytes each file held when this
//! process read them; deferring the first reading to the watcher's first poll
//! would put the rest of boot inside a window where a kubelet swap quietly
//! becomes the baseline, and the real rotation would never be noticed.
//!
//! EVERY PEER, AND ONE CLIENT LEAF BETWEEN THEM. `gateway-client-tls` goes to every gRPC
//! upstream, the broker and the cache, so the same paths arrive up to 14x; the fold
//! de-duplicates, so the pair is hashed once and named once in the line that reports a change.
//!
//! AND THE TWO PASSWORDS, WHICH ARE NOT TRANSPORT. The broker password and
//! the cache password are files this process read at boot and is about to
//! bake into an `async-nats` client and into `Limiter` for the life of the
//! process. ADR-0523's rule is about provenance rather than payload, so both
//! are watched exactly as the bundles are. Each is passed as the value this
//! boot RESOLVED — `broker` carries its own path, `valkey_password` carries
//! the one it opened — because re-reading the environment here could name a
//! different file from the one actually read.
//!
//! BOTH ARE `Some` ON THE DEPLOYMENT RUNNING TODAY. The chart sets
//! `rateLimit.passwordSecret` by default and points `nats.url` at a broker
//! whose authorization block declares a `gateway` user, so a reference pod
//! watches FIVE files rather than three and a rotation of either credential
//! ends this process from the first release that carries this line. Both
//! reads, made before [`super::wiring`] runs, are boot-fatal on an unreadable
//! or empty file, so a pod that reached this point has read both. The
//! `Option` is for the off-reference deployment running an open cache or an
//! open broker (D80): there the credential names no file, and nothing is
//! watched for it rather than a path that never existed.
//!
//! THE MOUNTED DOCUMENT JOINS THE SAME SET, last — an operator editing
//! `shared.yaml` now restarts this pod exactly as editing a CA bundle would.
//!
//! ONE CALL, AND TWO TESTS MAKE IT. This used to be two chained builder
//! calls here, where nothing could reach them: no test spawned this binary
//! then, so deleting either compiled and passed everything. The list lives in
//! `rotate::watch_set`, which `tests/assembly.rs` calls. The wiring of each
//! `Transports` field into its slot is tested here, in `watch/tests.rs`
//! (yaadgaar #1302): `tests/assembly.rs` cannot reach `inputs`, a bin item.

use std::path::{Path, PathBuf};

use yadgar_gateway::invalidate::Broker;
use yadgar_gateway::rotate;
use yadgar_gateway::upstream;

use super::upstreams::Transports;

/// The watch set, from the RESOLVED transports, the two passwords, the
/// bootstrap token and the two mounted documents.
pub fn inputs(
    tls: &Transports,
    broker: &Option<Broker>,
    valkey_password: &Option<(String, PathBuf)>,
    valkey_tls: Option<&upstream::UpstreamTls>,
    bootstrap_file: Option<&Path>,
    config: &rotate::Configuration,
    gateway_config: &rotate::GatewayDocument,
) -> rotate::Inputs {
    rotate::watch_set(
        tls.task.as_ref(),
        tls.iam.as_ref(),
        tls.project.as_ref(),
        tls.tag.as_ref(),
        tls.memory.as_ref(),
        tls.wiki.as_ref().and_then(|w| w.tls.as_ref()),
        tls.queue.as_ref().and_then(|q| q.tls.as_ref()),
        tls.block.as_ref(),
        tls.agent_prompt.as_ref(),
        tls.audit.as_ref().and_then(|a| a.tls.as_ref()),
        tls.adr.as_ref().and_then(|a| a.tls.as_ref()),
        tls.recall.as_ref().and_then(|r| r.tls.as_ref()),
        broker.as_ref(),
        valkey_tls,
        valkey_password.as_ref().map(|(_, file)| file.as_path()),
        bootstrap_file,
        config,
        gateway_config,
    )
}

#[cfg(test)]
mod tests;
