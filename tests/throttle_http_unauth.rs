//! The 503 `Decision::Unauthenticated` arm of `guard`, and the `CallRecord` it
//! writes.
//!
//! `throttle_http.rs` pins the 429 arms. This arm needs a Valkey that REFUSES
//! the gateway's credential. CI's one Valkey service (`yadgarhq/actions`,
//! `ci-pr.yaml`) has no `requirepass` and a `services:` entry cannot take one,
//! so [`Locked`] turns it into an authenticated server for the length of the
//! test with `CONFIG SET requirepass`, the way `valkey_auth.rs` does.
//!
//! **A SEPARATE BINARY on purpose.** While the server is locked, any test in the
//! same binary that talks to it without the password sees `NOAUTH`. Every test
//! here takes the lock. `cargo test` runs binaries one after another, so no
//! other binary is using the server meanwhile.
//!
//! Run locally with a Valkey and `YADGAR_TEST_VALKEY`; see `valkey_auth.rs`.

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use serde_json::Value;

mod common;

#[allow(dead_code)]
#[path = "shared_valkey/credential_http.rs"]
mod credential_http;
#[allow(dead_code)]
#[path = "shared_valkey/valkey_lock.rs"]
mod valkey_lock;

use credential_http::{credential_call, live_credential_state, Lines};
use valkey_lock::Locked;

/// A gateway with NO password reaches a cache that demands one. The limiter
/// answers `Decision::Unauthenticated`, `guard` answers 503, and the record it
/// writes must carry the endpoint's own kind: 1 (read) for `whoami`, 2 (write)
/// for `login`. The outcome is `INTERNAL`, which the arm sets by hand.
///
/// `#[tokio::test]` is current-thread on purpose: the record sink is
/// thread-scoped, and a `Call` emits from `Drop` on the thread that ran it.
#[tokio::test]
async fn the_503_for_a_refused_credential_records_the_endpoints_own_kind() {
    let Some(addr) = common::addr() else { return };
    let _locked = Locked::requiring_a_password(&addr);
    let sink = Arc::new(Lines::default());
    let _installed = yadgar_telemetry::record::set_sink(sink.clone());
    let state = live_credential_state(&addr, None);
    let id = uuid::Uuid::now_v7().as_u128();
    let peer = format!("198.51.{}.{}", (id >> 8) & 0xff, id & 0xff);

    for (method, path) in [(Method::GET, "/auth/whoami"), (Method::POST, "/auth/login")] {
        let status = credential_call(&state, method, path, &peer).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}: a refused credential is a 503, not a 429 and not an allow"
        );
    }

    let records: Vec<(String, i64)> = sink
        .0
        .lock()
        .expect("the record log")
        .iter()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON record"))
        .filter(|r| r["outcome"] == "INTERNAL")
        .map(|r| {
            (
                r["tool"].as_str().unwrap_or_default().to_string(),
                r["kind"].as_i64().unwrap_or_default(),
            )
        })
        .collect();
    for (tool, kind) in [("auth/whoami", 1), ("auth/login", 2)] {
        assert!(
            records.contains(&(tool.to_string(), kind)),
            "{tool}: the 503 record must carry kind {kind} (1 read, 2 write); got {records:?}"
        );
    }
}
