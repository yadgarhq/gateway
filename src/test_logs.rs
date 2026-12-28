//! One process-wide log listener for every test that captures log lines.
//!
//! **WHY A GLOBAL DISPATCHER.** `tracing` decides once per callsite whether
//! anybody listens, and caches the answer. A test captures lines with a
//! thread-local `set_default`. A callsite that a parallel test hits first, on a
//! thread with no subscriber, can cache "never" after the capturing test has
//! rebuilt the cache, so the captured line is dropped. How often it happens
//! depends on which tests share the process, which is why
//! `cargo test --lib -- wiki` failed (yaadgaar #1299) while the full run
//! passed: the full run happened to include a test that installed a global.
//!
//! [`listen_for_logs`] installs one global dispatcher that enables every level
//! and discards the output. Once it exists, the interest computed on any thread
//! is "always", so no callsite caches "never". A test's own `set_default` then
//! only chooses where the events go. Every test that captures a log line calls
//! this first, so none of them depends on the other tests in the run.

use std::sync::Once;

/// Install the global listener once. Safe to call from any test, any number of
/// times, in any order.
pub(crate) fn listen_for_logs() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let sink = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish();
        tracing::subscriber::set_global_default(sink).expect("no other global subscriber");
    });
}
