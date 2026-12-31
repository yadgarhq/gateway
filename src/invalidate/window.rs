//! The window in which this replica is connected to nothing, and the gauge
//! that says so.
//!
//! Split out of [`super::broker`] for the file-size ceiling. `async-nats`
//! reconnects and restores subscriptions underneath a live [`super::drain`], so
//! the message stream does NOT end when the broker drops: `drain` keeps
//! waiting, and [`super::CONSUMING`] would read `1` for the whole outage unless
//! the connection events move it. They are the only signal of the outage there
//! is (yaadgaar #191, ruled 2026-11-07).

use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::watch;

use super::CONSUMING;

/// The pair that marks the window in which nothing is consumed.
///
/// `Disconnected` opens the window and sets the gauge to `0`; `Connected` ends
/// it and sets the gauge back to `1`, but only for a connection that had earned
/// a `1` and is not refused.
pub(super) fn on_connection(
    event: async_nats::Event,
    established: &AtomicBool,
    refused: &watch::Sender<bool>,
) {
    match event {
        // LOUD, because the window it opens is the one this module exists to
        // close. `async-nats` reconnects and restores subscriptions underneath
        // this, so the matching `Connected` below is the end of the window.
        async_nats::Event::Disconnected => {
            metrics::gauge!(CONSUMING).set(0.0);
            tracing::warn!(
                "disconnected from the broker; no invalidation is being consumed until it \
                 reconnects"
            );
        }
        // CONNECTED IS NOT CONSUMING on its own. It fires from
        // `try_connect_to_server` BEFORE a single `SUB` is written, on the first
        // dial and on every internal reconnect, so a forbidden replica would read
        // `1` ahead of the ERROR contradicting it. The consuming claim belongs to
        // `drain`, which sets `established` when it publishes the `1`. A
        // reconnect restores the live subscriptions with no permission re-check,
        // so for an established, unrefused connection the `1` is true again.
        async_nats::Event::Connected => {
            if established.load(Ordering::SeqCst) && !*refused.borrow() {
                metrics::gauge!(CONSUMING).set(1.0);
            }
            tracing::info!("connected to the broker");
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_nats::Event;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    /// Feed `events` to [`on_connection`] under a local recorder and return the
    /// gauge after each. `start` is what the gauge reads before the first event.
    fn gauge_after(start: f64, established: bool, refused: bool, events: &[Event]) -> Vec<f64> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let established = AtomicBool::new(established);
        let (refusals, _rx) = watch::channel(refused);
        let mut seen = Vec::new();
        metrics::with_local_recorder(&recorder, || {
            metrics::gauge!(CONSUMING).set(start);
            for event in events {
                on_connection(event.clone(), &established, &refusals);
                let now = snapshotter
                    .snapshot()
                    .into_vec()
                    .into_iter()
                    .find_map(|(key, _, _, value)| match value {
                        DebugValue::Gauge(g) if key.key().name() == CONSUMING => {
                            Some(g.into_inner())
                        }
                        _ => None,
                    })
                    .expect("the gauge is published");
                seen.push(now);
                // `snapshot` drains nothing for a gauge, but re-set so each read
                // is of what the event wrote and not a leftover.
                metrics::gauge!(CONSUMING).set(now);
            }
        });
        seen
    }

    #[test]
    fn a_dropped_broker_connection_reads_zero_and_its_return_reads_one() {
        let seen = gauge_after(1.0, true, false, &[Event::Disconnected, Event::Connected]);
        assert_eq!(seen, vec![0.0, 1.0], "1 -> 0 -> 1 across one outage");
    }

    #[test]
    fn a_connection_that_never_consumed_does_not_read_one_on_connect() {
        // CONNECTED IS NOT CONSUMING: it fires before a single SUB is written.
        let seen = gauge_after(0.0, false, false, &[Event::Connected]);
        assert_eq!(seen, vec![0.0]);
    }

    #[test]
    fn a_refused_subscription_does_not_read_one_on_reconnect() {
        let seen = gauge_after(0.0, true, true, &[Event::Disconnected, Event::Connected]);
        assert_eq!(seen, vec![0.0, 0.0]);
    }
}
