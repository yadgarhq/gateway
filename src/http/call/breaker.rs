//! The notice-fetch breaker (ADR-1703 QQ11), as a pure state.
//!
//! "The gateway breaks the circuit on the notice fetch. After N consecutive
//! failed fetches, it skips the fetch for T seconds. N and T are knobs, and
//! each skip is counted." ONE state per gateway replica, not per
//! `(user, project)`: a slow `queue` then costs N calls per replica per T, not
//! every call.
//!
//! **PURE, AND THE CLOCK IS AN ARGUMENT.** Every method takes `now`, so a test
//! drives it with instants it chose and no timer runs. The caller
//! ([`super::notices::Notices`]) reads its injected clock and holds the lock.

use std::time::{Duration, Instant};

/// The breaker's state: consecutive failures, and when an open breaker lets
/// the next fetch through.
#[derive(Debug, Clone)]
pub struct Breaker {
    /// N: consecutive failed or late fetches that open the breaker.
    threshold: u32,
    /// T: how long an open breaker skips the fetch.
    open_for: Duration,
    failures: u32,
    /// `Some` once the breaker has opened and no fetch has succeeded since.
    /// Before the instant it holds, no fetch starts; at or after it, the next
    /// call fetches (the probe).
    open_until: Option<Instant>,
}

impl Breaker {
    /// A closed breaker. `threshold` is at least 1 (the boot refuses 0).
    pub fn new(threshold: u32, open_for: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            open_for,
            failures: 0,
            open_until: None,
        }
    }

    /// Whether a fetch may start at `now`. False only while open.
    pub fn allows(&self, now: Instant) -> bool {
        self.open_until.is_none_or(|until| now >= until)
    }

    /// A fetch succeeded: the breaker closes and the count resets.
    pub fn succeeded(&mut self) {
        self.failures = 0;
        self.open_until = None;
    }

    /// A fetch failed or ran late at `now`. The N-th consecutive failure opens
    /// the breaker for T. A failed probe (a fetch let through after T) opens
    /// it for T again at once, without N more failures.
    pub fn failed(&mut self, now: Instant) {
        if self.open_until.is_some() {
            self.open_until = Some(now + self.open_for);
            return;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures >= self.threshold {
            self.failures = 0;
            self.open_until = Some(now + self.open_for);
        }
    }
}

#[cfg(test)]
mod tests;
