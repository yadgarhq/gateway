//! The connection slot: where [`super::Limiter`] keeps its `ConnectionManager`,
//! and the count that replaces it when its hop is half-open (yaadgaar 1121, N2).
//!
//! A peer lost without a reset answers nothing and closes nothing. `redis`
//! rates a response timeout recoverable, so the manager never redials after
//! one, and every call would pay the response timeout until kernel TCP gave up
//! (about 15 minutes). The slot counts consecutive response timeouts on the
//! connection it holds. At [`STALL_LIMIT`] it drops that connection. The next
//! call then dials a fresh one through the path a first call uses, with the
//! single re-invoke of ledger 1430 as before.
//!
//! **SHARED WITH THE HANDLE CACHE** (yaadgaar 1532). `tools::handle::Valkey`
//! holds its own connection in its own [`Slot`], with the same limit. It has no
//! response timeout of `redis`'s: the `recall` tool's deadline cuts its call,
//! and it notes that cut as a [`Degrade::Timeout`].
//!
//! **WHAT THIS DOES NOT FIX.** The manager still redials from inside a call
//! that sees an I/O error (N1). That stays open on yaadgaar 1121 until the
//! yadgar-cache library replaces this hop.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use redis::aio::ConnectionManager;
use tokio::sync::OnceCell;

use super::super::Degrade;

/// Consecutive response timeouts on one connection that replace it, as
/// yadgar-cache's (yaadgaar 1119). Three, not one: a single slow reply on a
/// healthy node must not cost a redial. A reply of any kind resets the count,
/// an error reply too: the server answered.
const STALL_LIMIT: u32 = 3; // ADR-0569-EXCEPTION(CC): a count of the library's own response timeouts, as yadgar-cache's; bounds no caller.

/// One connection's cell and its stall count. A new one is made when the
/// connection is replaced, so a late outcome of the old connection lands on the
/// old count and never on the new one.
#[derive(Default)]
pub(crate) struct Held {
    pub(crate) cell: OnceCell<ConnectionManager>,
    stalls: AtomicU32,
}

/// The swappable holder of the current [`Held`].
#[derive(Default)]
pub(crate) struct Slot(Mutex<Arc<Held>>);

impl Slot {
    /// The connection cell now in use.
    pub(crate) fn current(&self) -> Arc<Held> {
        Arc::clone(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Applies what one call saw on `held`. Returns `true` when this call
    /// replaced the connection.
    ///
    /// - `Ok`, `Error` and `Unauthenticated` are answers from the server: the
    ///   count restarts.
    /// - `Timeout` is a response timeout: it counts, and [`STALL_LIMIT`] in a
    ///   row replace the connection.
    /// - `Unreachable` changes nothing: the manager already handles a dropped
    ///   connection.
    pub(crate) fn note<T>(&self, held: &Arc<Held>, result: &Result<T, Degrade>) -> bool {
        match result {
            Err(Degrade::Timeout) => {
                let stalls = held.stalls.fetch_add(1, Ordering::Relaxed) + 1;
                stalls >= STALL_LIMIT && self.replace(held)
            }
            Err(Degrade::Unreachable) => false,
            _ => {
                held.stalls.store(0, Ordering::Relaxed);
                false
            }
        }
    }

    /// Swaps in an empty cell, only if `held` is still the current one.
    fn replace(&self, held: &Arc<Held>) -> bool {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !Arc::ptr_eq(&current, held) {
            return false;
        }
        *current = Arc::new(Held::default());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timeouts(slot: &Slot, held: &Arc<Held>, n: u32) -> Vec<bool> {
        (0..n)
            .map(|_| slot.note::<()>(held, &Err(Degrade::Timeout)))
            .collect()
    }

    /// MUTATION: `STALL_LIMIT` of `u32::MAX`, or a `note` that never calls
    /// `replace`, turns the last assertion red.
    #[test]
    fn the_stall_limit_in_a_row_replaces_the_connection() {
        let slot = Slot::default();
        let held = slot.current();
        let seen = timeouts(&slot, &held, STALL_LIMIT);
        assert_eq!(seen.iter().filter(|r| **r).count(), 1);
        assert!(seen[STALL_LIMIT as usize - 1]);
        assert!(!Arc::ptr_eq(&slot.current(), &held));
    }

    /// MUTATION: dropping the `store(0)` arm turns this red.
    #[test]
    fn an_answer_between_timeouts_restarts_the_count() {
        let slot = Slot::default();
        let held = slot.current();
        for _ in 0..3 {
            assert!(timeouts(&slot, &held, STALL_LIMIT - 1).iter().all(|r| !r));
            assert!(!slot.note(&held, &Ok::<(), Degrade>(())));
        }
        assert!(Arc::ptr_eq(&slot.current(), &held));
        assert!(!slot.note::<()>(&held, &Err(Degrade::Error)));
    }

    /// A lost connection is the manager's to redial: it neither counts nor
    /// resets.
    #[test]
    fn an_unreachable_call_neither_counts_nor_resets() {
        let slot = Slot::default();
        let held = slot.current();
        timeouts(&slot, &held, STALL_LIMIT - 1);
        assert!(!slot.note::<()>(&held, &Err(Degrade::Unreachable)));
        assert!(slot.note::<()>(&held, &Err(Degrade::Timeout)));
    }

    /// MUTATION: dropping the `ptr_eq` check turns this red.
    #[test]
    fn a_late_timeout_on_a_replaced_connection_leaves_the_new_one() {
        let slot = Slot::default();
        let old = slot.current();
        timeouts(&slot, &old, STALL_LIMIT);
        let new = slot.current();
        assert!(!Arc::ptr_eq(&new, &old));
        assert!(!timeouts(&slot, &old, STALL_LIMIT).contains(&true));
        assert!(Arc::ptr_eq(&slot.current(), &new));
    }
}
