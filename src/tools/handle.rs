//! The `recall` tool's handle cache (recall R5, D77, ADR-1667).
//!
//! A `recall` answer is sent in its compact form with a handle; the full
//! `RecallResponse` behind it is kept here, under `(user_id, handle)`, for
//! `recall.handleTtlSeconds`. `recall(handle=...)` reads it back.
//!
//! **THE SHARED CACHE, NOT A SECOND ONE** (ADR-1667, RQ18): the entry lives in
//! the estate Valkey the rate limiter uses, reached through the limiter's own
//! `redis::Client` (same address, password and TLS), so this adds no
//! `VALKEY_*` variable. **ITS OWN CONNECTION, NOT THE LIMITER'S**: the
//! limiter's connection answers within two thirds of `rateLimit.timeoutMs`
//! and replaces itself after three late replies (`limit::valkey::slot`). A
//! write of up to 131,072 bytes on that connection would be late by design,
//! and every late reply would count against the limiter.
//!
//! **EVERY CALL HERE IS BOUNDED BY THE CALLER**, with the `recall` tool's one
//! `Deadline` (ADR-1667: "the handle write shares the Recall call's
//! Deadline"). Nothing here carries a timeout of its own.
//!
//! **A CONNECTION THAT STOPS REPLYING IS REPLACED** (yaadgaar 1532). A peer
//! lost without a reset answers nothing, and `redis` never redials after a
//! reply it does not get, so every `recall` would wait out its deadline until
//! kernel TCP gave up (about 15 minutes). The connection sits in the limiter's
//! own `Slot` (`limit::slot`, yaadgaar 1121): a call the caller's deadline
//! cuts counts as a stall, a reply restarts the count, and the slot's limit in
//! a row drops the connection, so the next call dials a fresh one.
//!
//! **A HANDLE NEVER ENTERS A LOG OR A METRIC** (D77). Nothing in this file
//! logs, and no error text built here carries the handle or the key.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use redis::aio::ConnectionManager;

use crate::limit::slot::{Held, Slot};
use crate::limit::Degrade;

/// One store operation in flight. The error is a text for the caller to drop
/// or to log WITHOUT the handle; it never carries one.
pub type Pending<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

/// Where handle entries live. A trait so the tests can stand in a store that
/// records, fails, stalls or must never be read.
pub trait Store: Send + Sync {
    /// Keep `value` under `key` for `ttl`, replacing any entry there.
    fn put(&self, key: String, value: Vec<u8>, ttl: Duration) -> Pending<'_, ()>;
    /// The entry under `key`, or `None` when there is none.
    fn get(&self, key: String) -> Pending<'_, Option<Vec<u8>>>;
}

/// The lower-case Crockford base32 alphabet: no `i`, `l`, `o` or `u` (D77).
pub const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Characters in one handle: 13 of 5 bits each is 65 bits, D77's "at least
/// 64 bits".
pub const LENGTH: usize = 13;

/// The key prefix. `gw:` names the service, `exp:` the concern, beside the
/// limiter's `gw:rl:` (`limit::PREFIX` reserves it).
const PREFIX: &str = "gw:exp";

/// A fresh handle: 65 bits from the OS CSPRNG, as [`LENGTH`] characters of
/// [`ALPHABET`].
pub fn mint() -> Result<String, String> {
    let mut bytes = [0u8; 9];
    getrandom::fill(&mut bytes).map_err(|e| format!("the OS random source failed: {e}"))?;
    let mut bits = u128::from_be_bytes({
        let mut wide = [0u8; 16];
        wide[7..].copy_from_slice(&bytes);
        wide
    });
    let mut out = [0u8; LENGTH];
    for slot in out.iter_mut().rev() {
        *slot = ALPHABET[(bits & 0x1f) as usize];
        bits >>= 5;
    }
    Ok(out.iter().map(|&b| char::from(b)).collect())
}

/// Whether `handle` has the shape [`mint`] gives. A handle of another shape
/// was never issued, and is answered as an unknown one without a read.
pub fn well_formed(handle: &str) -> bool {
    handle.len() == LENGTH && handle.bytes().all(|b| ALPHABET.contains(&b))
}

/// The key of `handle` for `user_id`. The user id is hashed, as the
/// limiter's bucket key is (`limit::user_component`): it is caller-supplied
/// under trusted headers, and a plaintext id in the shared cache is readable
/// by every other tenant.
pub fn key(user_id: &str, handle: &str) -> String {
    format!(
        "{PREFIX}:{}:{handle}",
        crate::limit::user_component(user_id)
    )
}

/// The handle cache one deployment configured: a store and the two knobs.
#[derive(Clone)]
pub struct Handles {
    store: Arc<dyn Store>,
    ttl: Duration,
    max_bytes: usize,
}

impl Handles {
    /// `ttl` is `recall.handleTtlSeconds`, `max_bytes` `recall.handleMaxBytes`.
    pub fn new(store: Arc<dyn Store>, ttl: Duration, max_bytes: usize) -> Self {
        Self {
            store,
            ttl,
            max_bytes,
        }
    }

    pub(super) fn ttl(&self) -> Duration {
        self.ttl
    }

    pub(super) fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub(super) fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }
}

/// The shared Valkey as a [`Store`], through the limiter's client.
pub struct Valkey {
    client: redis::Client,
    /// Dialled on first use, as the limiter's is, so the boot never waits on
    /// the cache. `get_or_try_init` caches no error: a cache that comes back
    /// is picked up by the next call. The slot replaces a connection that
    /// stopped replying (yaadgaar 1532).
    conn: Slot,
}

impl Valkey {
    /// No I/O happens here.
    pub fn new(client: redis::Client) -> Self {
        Self {
            client,
            conn: Slot::default(),
        }
    }

    async fn connection(&self, held: &Held) -> Result<ConnectionManager, String> {
        held.cell
            .get_or_try_init(|| {
                self.client
                    .get_connection_manager_with_config(connection_config())
            })
            .await
            .cloned()
            .map_err(|e| format!("the shared cache is unreachable: {}", e.kind_name()))
    }

    /// Runs `cmd` on the current connection and notes what it saw in the slot.
    /// `what` names the operation in the error text, never the key.
    async fn query<T: redis::FromRedisValue>(
        &self,
        cmd: redis::Cmd,
        what: &str,
    ) -> Result<T, String> {
        let mut watch = Watch {
            slot: &self.conn,
            held: self.conn.current(),
            connected: false,
            settled: false,
        };
        let mut conn = match self.connection(&watch.held).await {
            Ok(conn) => conn,
            Err(e) => {
                watch.settle(Err(Degrade::Unreachable));
                return Err(e);
            }
        };
        watch.connected = true;
        let result = cmd.query_async::<T>(&mut conn).await;
        watch.settle(match &result {
            Ok(_) => Ok(()),
            Err(e) if e.is_timeout() => Err(Degrade::Timeout),
            Err(e) if e.is_io_error() || e.is_connection_dropped() => Err(Degrade::Unreachable),
            // The server answered, with an error: a reply all the same.
            Err(_) => Err(Degrade::Error),
        });
        result.map_err(|e| format!("the handle {what} failed: {}", e.kind_name()))
    }
}

/// One call's note to the slot. A call dropped before it settled is one the
/// caller's deadline cut. Cut after it had a connection, it counts as a stall
/// on that connection; cut while it dialled, it is `Unreachable`, as the
/// limiter labels it (`limit::valkey::elapsed_label`), and changes nothing.
struct Watch<'a> {
    slot: &'a Slot,
    held: Arc<Held>,
    connected: bool,
    settled: bool,
}

impl Watch<'_> {
    fn settle(mut self, seen: Result<(), Degrade>) {
        self.settled = true;
        self.slot.note(&self.held, &seen);
    }
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        if !self.settled {
            let cut = if self.connected {
                Degrade::Timeout
            } else {
                Degrade::Unreachable
            };
            self.slot.note::<()>(&self.held, &Err(cut));
        }
    }
}

/// **NO TIMER OF `redis`'S OWN, AND NO RETRY LOOP.** `redis`'s defaults would
/// put a second bound beside the caller's (a 1 s connect and a 500 ms reply
/// timeout) and, on a refused connection, six retries with a growing delay, so
/// a cache that is down would hold every `recall` answer for seconds before it
/// said `cache_unavailable`. The one bound is the tool's deadline (ADR-1667),
/// and one attempt per call is enough: the next call tries again.
fn connection_config() -> redis::aio::ConnectionManagerConfig {
    redis::aio::ConnectionManagerConfig::new()
        .set_number_of_retries(0)
        .set_connection_timeout(None)
        .set_response_timeout(None)
}

/// `redis`'s error kind, as a bounded word, never its message.
trait KindName {
    fn kind_name(&self) -> &'static str;
}

impl KindName for redis::RedisError {
    fn kind_name(&self) -> &'static str {
        if self.is_timeout() {
            "timeout"
        } else if self.is_io_error() || self.is_connection_dropped() {
            "io"
        } else {
            "error"
        }
    }
}

impl Store for Valkey {
    fn put(&self, key: String, value: Vec<u8>, ttl: Duration) -> Pending<'_, ()> {
        let mut cmd = redis::cmd("SET");
        cmd.arg(key).arg(value).arg("EX").arg(ttl.as_secs().max(1));
        Box::pin(self.query::<()>(cmd, "write"))
    }

    fn get(&self, key: String) -> Pending<'_, Option<Vec<u8>>> {
        let mut cmd = redis::cmd("GET");
        cmd.arg(key);
        Box::pin(self.query::<Option<Vec<u8>>>(cmd, "read"))
    }
}
