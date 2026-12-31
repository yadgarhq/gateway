//! A half-open hop to the cache is replaced, not waited on (yaadgaar 1121, N2).
//!
//! A peer lost without a reset answers nothing and closes nothing. `redis`
//! reports a response timeout as recoverable, so its `ConnectionManager` never
//! redials after one, and every call used to pay the response timeout until
//! kernel TCP gave up (about 15 minutes). `Limiter` now counts consecutive
//! response timeouts on the connection it holds and, at `STALL_LIMIT`, drops
//! it, so the next call dials a fresh one through the same path a first call
//! uses.
//!
//! **THE DEGRADED BEHAVIOUR IS NOT LOOSENED.** Every call that times out on the
//! dead hop is still `Degraded` or `DegradedThrottled`, and no call is
//! `Allowed` until a live connection answers.
//!
//! Needs a real Valkey (`YADGAR_TEST_VALKEY`, see `tests/rate_limit.rs`).

mod common;
mod half_open;

use std::time::Duration;

use half_open::Proxy;
use yadgar_gateway::limit::{Decision, Limiter, Limits, Overrides};
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

/// The caller budget. The response timeout is two thirds of it, so a stalled
/// reply comes back as a `Timeout` of its own before the outer bound fires.
const BUDGET: Duration = Duration::from_millis(300);

/// Three, the limit cache PR #7 uses: one slow reply must not cost a redial.
const STALL_LIMIT: usize = 3;

fn limiter(addr: &str) -> Limiter {
    let limits = Limits::parse("auth.write=1000:1000", "1000:1000").expect("the limits parse");
    Limiter::new(addr, None, limits, BUDGET, 6, None).expect("the limiter opens")
}

async fn spend(limiter: &Limiter) -> Decision {
    limiter
        .check("someone", "auth", Kind::Write, &Overrides::default())
        .await
}

fn degraded(decision: &Decision) -> bool {
    matches!(
        decision,
        Decision::Degraded(_) | Decision::DegradedThrottled { .. }
    )
}

#[tokio::test]
async fn a_half_open_connection_is_replaced_after_the_stall_limit() {
    let Some(valkey) = common::addr() else { return };
    let proxy = Proxy::start(&valkey).await;
    let limiter = limiter(&proxy.addr());
    assert_eq!(spend(&limiter).await, Decision::Allowed);
    assert_eq!(proxy.accepted(), 1);

    proxy.half_open();
    for n in 1..=STALL_LIMIT {
        let decision = spend(&limiter).await;
        assert!(
            degraded(&decision),
            "call {n} on the dead hop: {decision:?}"
        );
    }

    // The limit was reached: the dead connection is gone, so this call dials a
    // new one, and it answers.
    assert_eq!(
        spend(&limiter).await,
        Decision::Allowed,
        "the half-open connection was not replaced"
    );
    assert_eq!(proxy.accepted(), 2, "exactly one redial");
}

#[tokio::test]
async fn fewer_timeouts_than_the_limit_keep_the_connection() {
    let Some(valkey) = common::addr() else { return };
    let proxy = Proxy::start(&valkey).await;
    let limiter = limiter(&proxy.addr());
    assert_eq!(spend(&limiter).await, Decision::Allowed);

    proxy.half_open();
    for _ in 1..STALL_LIMIT {
        assert!(degraded(&spend(&limiter).await));
    }
    assert_eq!(proxy.accepted(), 1, "a slow reply or two cost a redial");
}
