//! The breaker's pure state (ADR-1703 QQ11), driven by instants the test
//! chooses.

use std::time::{Duration, Instant};

use super::Breaker;

const T: Duration = Duration::from_secs(30);

#[test]
fn a_new_breaker_allows_a_fetch() {
    let b = Breaker::new(3, T);
    assert!(b.allows(Instant::now()));
}

/// N = 3: the third consecutive failure opens it; until T has passed no
/// fetch starts.
#[test]
fn the_nth_consecutive_failure_opens_it_for_t() {
    let t0 = Instant::now();
    let mut b = Breaker::new(3, T);
    b.failed(t0);
    assert!(b.allows(t0), "one failure leaves it closed");
    b.failed(t0);
    assert!(b.allows(t0), "two failures leave it closed");
    b.failed(t0);
    assert!(!b.allows(t0), "the third failure opens it");
    assert!(!b.allows(t0 + T - Duration::from_millis(1)));
    assert!(b.allows(t0 + T), "after T the next call fetches");
}

/// A success between failures resets the count: two, a success, two more
/// never reach three.
#[test]
fn a_success_resets_the_count() {
    let t0 = Instant::now();
    let mut b = Breaker::new(3, T);
    b.failed(t0);
    b.failed(t0);
    b.succeeded();
    b.failed(t0);
    b.failed(t0);
    assert!(b.allows(t0), "the success reset the count");
}

/// The probe after T: a failure opens it for T again at once.
#[test]
fn a_failed_probe_reopens_it_for_t_at_once() {
    let t0 = Instant::now();
    let mut b = Breaker::new(3, T);
    for _ in 0..3 {
        b.failed(t0);
    }
    let probe = t0 + T;
    assert!(b.allows(probe));
    b.failed(probe);
    assert!(!b.allows(probe), "one failed probe reopens it");
    assert!(b.allows(probe + T));
}

/// The probe after T: a success closes it, and the following call fetches.
#[test]
fn a_successful_probe_closes_it() {
    let t0 = Instant::now();
    let mut b = Breaker::new(3, T);
    for _ in 0..3 {
        b.failed(t0);
    }
    b.succeeded();
    assert!(b.allows(t0 + T));
    b.failed(t0 + T);
    assert!(
        b.allows(t0 + T),
        "closed again: one failure does not reopen it"
    );
}
