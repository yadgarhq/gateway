//! The broadcast's broker connection: dial, subscribe with no queue group,
//! watch for a refused subscription, trigger a reload per message, redial.
//!
//! Split out of [`super`] for the file-size ceiling. The shape follows
//! `crate::invalidate`'s consumer: a permission violation arrives as an
//! asynchronous `-ERR` and leaves the connection OPEN, so the event callback
//! watches for it and the gauge is set only after a flush and a grace period
//! with no refusal.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio_stream::StreamExt;

use super::{Broadcast, Reloader, CONSUMING, RECEIVED, SUBJECT};
use crate::invalidate::Broker;

/// How long one dial may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3); // ADR-0569-EXCEPTION(CC): the same bound crate::invalidate dials with, not a tuning knob.

/// How long after the flush a refused subscription is waited for.
const PERMISSION_GRACE: Duration = Duration::from_millis(250); // ADR-0569-EXCEPTION(CC): the same grace crate::invalidate allows, not a tuning knob.

/// How often the grace period looks at the refusal flag.
const PERMISSION_POLL: Duration = Duration::from_millis(5); // ADR-0569-EXCEPTION(CC): a poll interval sized against PERMISSION_GRACE, not a tuning knob.

/// The wait before a redial after an outage.
const RETRY: Duration = Duration::from_secs(5); // ADR-0569-EXCEPTION(CC): crate::invalidate's outage retry, not a tuning knob.

/// The wait before a retry after the broker REFUSED the subscription: a
/// deployment error that retrying at the outage rate does not fix.
const REFUSED_RETRY: Duration = Duration::from_secs(60); // ADR-0569-EXCEPTION(CC): crate::invalidate's refusal retry, not a tuning knob.

/// The loop: one pass per connection, for ever.
pub(super) async fn run(broker: Broker, reloader: Reloader, broadcast: Broadcast) {
    loop {
        let (refusals, refused) = watch::channel(false);
        let client = match connect(&broker, refusals).await {
            Ok(client) => client,
            Err(e) => {
                tracing::error!(
                    url = broker.url(), error = %e,
                    "cannot reach the broker for registry broadcasts; retrying every {} seconds",
                    RETRY.as_secs()
                );
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        // THE PUBLISHER USES THIS CONNECTION FROM NOW: a broker that refuses the
        // subscription may still allow the publish.
        broadcast.hold(Some(client.clone())).await;
        let forbidden = consume(&client, refused, &reloader).await;
        metrics::gauge!(CONSUMING).set(0.0);
        let wait = if forbidden { REFUSED_RETRY } else { RETRY };
        if forbidden {
            tracing::error!(
                url = broker.url(),
                subject = SUBJECT,
                "the broker FORBIDS this gateway's subscription to registry changes, so this \
                 replica sees projects created on other replicas only on its next poll. The \
                 gateway serves, and credential invalidation is unaffected. Check the \
                 gateway user's subscribe permissions. Retrying every {} seconds.",
                REFUSED_RETRY.as_secs()
            );
        }
        tokio::time::sleep(wait).await;
        broadcast.hold(None).await;
    }
}

async fn connect(
    broker: &Broker,
    refusals: watch::Sender<bool>,
) -> Result<async_nats::Client, async_nats::ConnectError> {
    let refusals = Arc::new(refusals);
    broker
        .connect_options()
        .connection_timeout(CONNECT_TIMEOUT)
        .event_callback(move |event| {
            let refusals = Arc::clone(&refusals);
            async move { on_event(event, &refusals) }
        })
        .connect(broker.url())
        .await
}

/// Sort the broker's asynchronous errors. This one connection carries both the
/// subscription and the publish, and a refusal of either arrives only here:
///
/// - `Subscription to "<SUBJECT>"`: the subscription is refused. The consumer
///   reports it (gauge 0) and retries at the refusal rate.
/// - `Publish to "<SUBJECT>"`: a publish was refused after `publish` and
///   `flush` had already succeeded locally. Counted as a publish failure; the
///   subscription and the connection are left alone.
fn on_event(event: async_nats::Event, refused: &watch::Sender<bool>) {
    match event {
        async_nats::Event::ServerError(e) => match refusal(&e.to_string()) {
            Some(Refusal::Subscribe) => {
                let _ = refused.send(true);
            }
            Some(Refusal::Publish) => super::publish_refused(&e.to_string()),
            None => {
                tracing::error!(error = %e, "the broker reported an error on the broadcast connection");
            }
        },
        other => tracing::debug!(event = %other, "registry broadcast connection event"),
    }
}

/// Which permission on [`SUBJECT`] a broker error refuses, if any.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Subscribe,
    Publish,
}

fn refusal(error: &str) -> Option<Refusal> {
    if error.contains(&format!("Subscription to \"{SUBJECT}\"")) {
        Some(Refusal::Subscribe)
    } else if error.contains(&format!("Publish to \"{SUBJECT}\"")) {
        Some(Refusal::Publish)
    } else {
        None
    }
}

/// Subscribe and consume until the stream ends or the broker refuses the
/// subscription. Answers whether it was refused.
async fn consume(
    client: &async_nats::Client,
    refused: watch::Receiver<bool>,
    reloader: &Reloader,
) -> bool {
    let Some(mut messages) = subscribed(client).await else {
        return false;
    };
    if refused_within_grace(&refused).await {
        return true;
    }
    metrics::gauge!(CONSUMING).set(1.0);
    tracing::info!(subject = SUBJECT, "consuming registry changes");
    drain(&mut messages, refused, reloader).await
}

/// The subscription, written to the broker; `None` (logged) when either step
/// failed.
async fn subscribed(client: &async_nats::Client) -> Option<async_nats::Subscriber> {
    // A PLAIN SUBSCRIPTION: `SUB <subject> <sid>`, no queue group.
    let messages = client
        .subscribe(SUBJECT)
        .await
        .map_err(|e| tracing::error!(error = %e, "cannot subscribe to registry changes"))
        .ok()?;
    let flushed = tokio::time::timeout(CONNECT_TIMEOUT, client.flush()).await;
    if !matches!(flushed, Ok(Ok(()))) {
        tracing::error!("the registry-change subscription could not be written to the broker");
        return None;
    }
    Some(messages)
}

/// Trigger one reload per message until the stream ends (answers `false`) or
/// the broker refuses the subscription (answers `true`).
async fn drain(
    messages: &mut async_nats::Subscriber,
    mut refused: watch::Receiver<bool>,
    reloader: &Reloader,
) -> bool {
    loop {
        tokio::select! {
            biased;
            _ = refused.changed() => return *refused.borrow(),
            message = messages.next() => match message {
                Some(message) => received(&message, reloader),
                None => return false,
            },
        }
    }
}

fn received(message: &async_nats::Message, reloader: &Reloader) {
    metrics::counter!(RECEIVED).increment(1);
    tracing::debug!(
        id = %String::from_utf8_lossy(&message.payload),
        "registry change received; reloading"
    );
    reloader.trigger();
}

async fn refused_within_grace(refused: &watch::Receiver<bool>) -> bool {
    let deadline = tokio::time::Instant::now() + PERMISSION_GRACE;
    while tokio::time::Instant::now() < deadline {
        if *refused.borrow() {
            return true;
        }
        tokio::time::sleep(PERMISSION_POLL).await;
    }
    *refused.borrow()
}
