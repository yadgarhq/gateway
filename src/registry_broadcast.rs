//! The project-registry broadcast (#1070, ruled OQ6 / ADR-1785): a create,
//! rename, archive or unarchive served by one replica reloads EVERY replica at
//! once, instead of after its next poll.
//!
//! **THE GATEWAY PUBLISHES.** The four `/project/*` routes are the only callers
//! of those writes, and the gateway already holds a broker user. After
//! `project` answers a changing call with success, the serving replica reloads
//! itself and publishes ONE message on [`SUBJECT`]. A create that answers
//! `existed: true` changed nothing and publishes nothing.
//!
//! **THE PAYLOAD IS THE CHANGED ROW'S ID, NOTHING ELSE.** Names are per-caller
//! labels and can be private. A receiver reloads the whole registry through
//! `ListProjects` and reads the payload only to log it.
//!
//! **EVERY REPLICA SUBSCRIBES, WITH NO QUEUE GROUP**, for the reason
//! `crate::invalidate` gives: a group delivers each message to one member, so
//! one replica would reload and the others would stay stale.
//!
//! **ITS OWN CONNECTION AND ITS OWN GAUGE.** A broker whose ACL refuses this
//! subject must not stop credential invalidation, so the subscription is not
//! on `crate::invalidate`'s connection, and [`CONSUMING`] is not that module's
//! gauge. A refused subscription is reported, not fatal: the gateway serves,
//! and the poll (`registryPollSeconds`) still converges every replica.
//!
//! **THE BROKER BEING DOWN NEVER FAILS A ROUTE.** The write already succeeded
//! and this replica already reloaded. The failure is logged and counted on
//! [`PUBLISH_FAILURES`]; the other replicas converge on the poll.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;

use crate::invalidate::Broker;

mod consume;
mod reload;

pub use reload::Reloader;

/// The subject every create, rename, archive and unarchive is broadcast on.
/// `yadgar.<module>.<noun>.<event>`, as iam's subjects; a constant here, not in
/// the proto (D70).
pub const SUBJECT: &str = "yadgar.project.registry.changed";

/// `1` while this replica consumes [`SUBJECT`]: subscribed, flushed, and not
/// refused by the broker. `0` from boot and whenever that stops.
pub const CONSUMING: &str = "yadgar_gateway_registry_broadcast_consuming";

/// Broadcasts this replica could not hand to the broker: no connection, or a
/// flush that did not complete.
pub const PUBLISH_FAILURES: &str = "yadgar_gateway_registry_broadcast_publish_failures_total";

/// Messages this replica received on [`SUBJECT`], each one a reload request.
pub const RECEIVED: &str = "yadgar_gateway_registry_broadcast_received_total";

/// How long one publish may take to reach the broker before it counts as
/// failed. `publish` only buffers; the flush is what proves the broker took it.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(2); // ADR-0569-EXCEPTION(CC): a bound on one publish inside a route's own deadline, not a tuning knob.

/// The publishing half: the connection [`start`] holds, shared with the
/// routes. Cloned into `crate::http::AppState`.
#[derive(Clone, Default)]
pub struct Broadcast {
    client: Arc<RwLock<Option<async_nats::Client>>>,
}

impl Broadcast {
    /// A broadcast that never reached a broker: every publish counts a failure.
    /// For a gateway with no broker configured, and for tests.
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Publish one change: the row's `id` and nothing else.
    ///
    /// Never fails the caller. A missing connection or a flush that does not
    /// complete within [`FLUSH_TIMEOUT`] is logged and counted.
    pub async fn publish(&self, id: &str) {
        let client = self.client.read().await.clone();
        let Some(client) = client else {
            fail(id, "no broker connection is open");
            return;
        };
        if let Err(e) = client.publish(SUBJECT, id.to_string().into()).await {
            fail(id, &e.to_string());
            return;
        }
        match tokio::time::timeout(FLUSH_TIMEOUT, client.flush()).await {
            Ok(Ok(())) => tracing::debug!(id, subject = SUBJECT, "registry change broadcast"),
            Ok(Err(e)) => fail(id, &e.to_string()),
            Err(_) => fail(id, "the flush did not complete in time"),
        }
    }

    async fn hold(&self, client: Option<async_nats::Client>) {
        *self.client.write().await = client;
    }
}

fn fail(id: &str, why: &str) {
    metrics::counter!(PUBLISH_FAILURES).increment(1);
    tracing::warn!(
        id,
        subject = SUBJECT,
        error = why,
        "the registry change could not be broadcast; this replica has reloaded, and the other \
         replicas will see the change on their next poll"
    );
}

/// The broker refused a publish (an asynchronous `-ERR` after the local
/// `publish` and `flush` succeeded). Counted like any other publish failure;
/// the subscription and the connection are not touched.
fn publish_refused(error: &str) {
    metrics::counter!(PUBLISH_FAILURES).increment(1);
    tracing::error!(
        subject = SUBJECT,
        error,
        "the broker REFUSED this gateway's publish of a registry change, so the other replicas \
         see it only on their next poll. Check the gateway user's publish permissions."
    );
}

/// Publish the gauge, start consuming behind this call, and return the
/// publishing half.
///
/// **NOTHING IS AWAITED**, so an unreachable broker never delays the boot. With
/// no broker configured nothing is dialled: the gauge stays 0 and every publish
/// counts a failure.
pub fn start(broker: Option<Broker>, reloader: Reloader) -> Broadcast {
    metrics::gauge!(CONSUMING).set(0.0);
    let broadcast = Broadcast::default();
    match broker {
        Some(broker) => {
            tokio::spawn(consume::run(broker, reloader, broadcast.clone()));
        }
        None => tracing::warn!(
            "NO BROKER IS CONFIGURED, so this gateway neither publishes nor consumes registry \
             changes; a project created on another replica resolves here after the next poll"
        ),
    }
    broadcast
}
