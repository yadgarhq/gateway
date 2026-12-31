//! The one assertion that cannot pass against an unauthenticated cache.
//!
//! **A test that only proves the credentialled client works is the check that
//! cannot fail.** It passes identically against a Valkey with no `requirepass`
//! at all, because a server that wants no password accepts one and ignores it.
//! So the tests here come in a PAIR against ONE server: a client carrying the
//! password is served, and a client carrying none is REFUSED. Only the pair
//! distinguishes an authenticated cache from an open one.
//!
//! # Why this makes the server demand a password rather than being handed one
//!
//! The Valkey the suite already has — `YADGAR_TEST_VALKEY`, a service container
//! in the shared workflow (`yadgarhq/actions`, `ci-pr.yaml`) — has no
//! `requirepass`, and this repository cannot add a second one to a workflow it
//! does not own. `CONFIG SET requirepass` turns the one it has into an
//! authenticated server for the length of a test and back again, so the property
//! is measured against a REAL Valkey speaking the real protocol on every pull
//! request rather than against a mock that would agree with whatever this code
//! believes.
//!
//! **It mutates a server the other test binaries share**, which is safe for
//! exactly one reason: `cargo test` runs test binaries one after another, never
//! concurrently, so no other binary is talking to it while this one runs. Within
//! this binary the tests DO run concurrently, so every one of them takes
//! [`Locked`], which serialises them on a mutex — two tests toggling
//! `requirepass` on one server would otherwise each see the other's state.
//!
//! [`Locked`] restores the server on the way out, including on a panic, which is
//! when it matters. It also clears first, which recovers from a run killed
//! between the set and the restore ONLY while the password is one the next
//! process can present. It is not, any more: the password is random per process
//! (`random_secret`), so a local run killed there (a SIGINT, say) leaves the
//! persistent Valkey locked behind a value nobody knows, and the next run's
//! `CONFIG SET` fails with `NOAUTH`. **The recovery is to restart the
//! container.** CI is unaffected: its Valkey is a service container that lives
//! for one job.
//!
//! Run locally with:
//!
//! ```text
//! podman run -d --rm --name valkey-test -p 16379:6379 \
//!     docker.io/valkey/valkey:9.1.1 --save "" --appendonly no
//! YADGAR_TEST_VALKEY=127.0.0.1:16379 cargo test --test valkey_auth -- --nocapture
//! ```

use std::time::Duration;

mod common;
use common::addr;

#[path = "shared_valkey/valkey_lock.rs"]
mod valkey_lock;
use valkey_lock::{Locked, PASSWORD};

use yadgar_gateway::limit::{Decision, Degrade, Limiter, Limits, Overrides};
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

/// A limiter with a bucket wide enough that nothing here is ever throttled: the
/// answer under test is `Allowed` versus `Unauthenticated`, and a `Throttled`
/// would be a third outcome muddying both.
fn limiter(addr: &str, password: Option<&str>) -> Limiter {
    let limits = Limits::parse("auth.write=1000:1000", "1000:1000").expect("the limits parse");
    Limiter::new(addr, password, limits, Duration::from_millis(500), 6, None)
        .expect("the limiter opens")
}

async fn spend(limiter: &Limiter) -> Decision {
    limiter
        .check("someone", "auth", Kind::Write, &Overrides::default())
        .await
}

#[tokio::test]
async fn a_client_with_no_password_is_refused_by_a_cache_that_demands_one() {
    let Some(addr) = addr() else { return };
    let _locked = Locked::requiring_a_password(&addr);

    // THE HALF THAT CANNOT PASS AGAINST AN OPEN SERVER. A Valkey with no
    // requirepass answers this client and the decision is `Allowed`.
    assert_eq!(
        spend(&limiter(&addr, None)).await,
        Decision::Unauthenticated,
        "a gateway with no credential reached a cache that demands one and was not refused. \
         Either the cache is not actually authenticated, or the NOAUTH it sent was classified \
         as an ordinary degradation and the call failed OPEN onto the floor."
    );
}

#[tokio::test]
async fn the_same_cache_serves_a_client_that_carries_the_password() {
    let Some(addr) = addr() else { return };
    let _locked = Locked::requiring_a_password(&addr);

    // THE HALF THE MUTATION BITES. Drop the password on the way into
    // `Limiter::new`, or stop `Limiter::new` recording it on the connection, and
    // this goes red — which is what proves the refusal above is about the
    // credential rather than about the server being broken for some unrelated
    // reason.
    assert_eq!(
        spend(&limiter(&addr, Some(PASSWORD.as_str()))).await,
        Decision::Allowed,
        "the password this gateway was configured with was not accepted by the cache that \
         demands it, so it never reached the handshake"
    );
}

#[tokio::test]
async fn a_wrong_password_is_refused_rather_than_degraded() {
    let Some(addr) = addr() else { return };
    let _locked = Locked::requiring_a_password(&addr);

    // A DIFFERENT ARM OF THE SAME PROPERTY, over a different code path: a
    // password that IS sent and rejected fails inside the handshake, where
    // `redis` reports a failed connection rather than a command error.
    // Classifying only the NOAUTH case would leave this one arriving as
    // `unreachable` and failing open.
    assert_eq!(
        spend(&limiter(&addr, Some("not-the-password"))).await,
        Decision::Unauthenticated,
        "a rejected password was not distinguished from an unreachable cache, so the call \
         proceeded on the degraded floor instead of being refused"
    );
}

#[tokio::test]
async fn a_password_offered_to_a_cache_that_wants_none_is_also_refused() {
    let Some(addr) = addr() else { return };
    let _locked = Locked::requiring_none(&addr);

    // THE MERGE ORDER, PINNED AS A TEST rather than left as a claim in a pull
    // request body. The deployment sequence for ledger 518 rests on this
    // asymmetry: `yadgarhq/deploy` (retired since) had to merge BEFORE this repository, because
    // this direction is an outage and the other is a bounded degradation.
    //
    // - `deploy` first: the cache gains a password while the running gateway has
    //   none. That build classifies the resulting NOAUTH as an ordinary error
    //   and fails OPEN onto its floor — served, bounded, counted.
    // - This repository first: a gateway holds a password for a cache that has
    //   none. `valkey-server` answers `AUTH` with an error when no password is
    //   set, `redis` reports it as `AuthenticationFailed`, and THIS build
    //   refuses. A 503 on every user-attributed call until `deploy` catches up.
    //
    // Asserted rather than reasoned about, because the claim outlives the change:
    // this repository squash-merges with the pull request body as the commit
    // message, so a sentence about deployment order that nothing checks becomes
    // permanent folklore the day the behaviour drifts.
    assert_eq!(
        spend(&limiter(&addr, Some(PASSWORD.as_str()))).await,
        Decision::Unauthenticated,
        "a gateway carrying a password reached a cache that wants none and was NOT refused. \
         That is a better outcome than the one documented, but the merge order in \
         MIGRATION_NOTES.md and in all three pull request bodies is argued from this refusal — \
         correct them rather than deleting this test."
    );
}

#[tokio::test]
async fn an_unreachable_cache_still_fails_open_onto_the_floor() {
    // THE CONTROL, and it needs no server — so it runs even where the rest of
    // this binary skips. D74's deliberate fail-open for an OUTAGE must survive
    // this change: the argument on `Decision::Degraded` is unchanged, and only
    // the credential case is carved out of it.
    assert_eq!(
        spend(&limiter("127.0.0.1:1", Some(PASSWORD.as_str()))).await,
        Decision::Degraded(Degrade::Unreachable),
        "a cache that is simply absent must still let the call through under this replica's \
         own floor; only a REFUSED credential is fatal"
    );
}
