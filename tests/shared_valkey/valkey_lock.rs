//! The shared Valkey put into an authenticated state for one test, and cleared
//! whatever happens. Included by `valkey_auth.rs` and `throttle_http_unauth.rs`
//! with `#[path]`, so neither binary carries its own copy of the guard.
//!
//! **EVERY test in a binary that includes this takes [`Locked`].** The server is
//! shared with whatever else that binary runs, so a test outside the mutex would
//! see `NOAUTH` while a sibling holds the lock. That is why the 503 record test
//! lives in its own binary rather than in `throttle_http.rs`.

use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// A per-run password with no string constant in its derivation: the standard
/// library's per-instance random hasher keys, hashed over the clock. A literal
/// here is what CodeQL's `rust/hard-coded-cryptographic-value` flags (gateway#110
/// hit it); this also keeps the old property that the fixture equals nothing the
/// implementation could contain, so a build that ignored the configured password
/// and used one of its own would fail. Mirrors `random_secret` in
/// `tests/valkey_restart.rs`: sharing it through `tests/common/` would compile
/// the `addr` gate and its tests into `valkey_restart`, which uses Docker rather
/// than `YADGAR_TEST_VALKEY`, and leave unused items in the binaries that do
/// not need it.
pub fn random_secret() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("a clock after 1970")
            .as_nanos(),
    );
    hasher.finish().to_string()
}

pub static PASSWORD: LazyLock<String> = LazyLock::new(random_secret);

/// Held for the whole of each test that touches the shared server. See the module
/// comment: the binaries are serialised by cargo, the tests inside one are not.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// A synchronous connection that is authenticated if the server wants it to be.
///
/// Synchronous rather than async because [`Locked::drop`] needs one on a thread
/// that may be unwinding, where there is no runtime left to await on.
fn admin(addr: &str) -> Option<redis::Connection> {
    let client = redis::Client::open(format!("redis://{addr}")).ok()?;
    let mut conn = client.get_connection().ok()?;
    // Unconditional, and its failure is ignored on purpose. Against a server with
    // no password `AUTH` answers `ERR Client sent AUTH, but no password is set`,
    // which is not a problem — the connection is usable either way, and this is
    // the one call site that has to work in BOTH states.
    let _: Result<(), _> = redis::cmd("AUTH").arg(PASSWORD.as_str()).exec(&mut conn);
    Some(conn)
}

/// `None` clears the password. `unwrap_or_default` rather than a `""` literal: a
/// literal in a password position is what CodeQL's
/// `rust/hard-coded-cryptographic-value` flags (see `random_secret`).
fn set_requirepass(conn: &mut redis::Connection, password: Option<&str>) -> redis::RedisResult<()> {
    redis::cmd("CONFIG")
        .arg("SET")
        .arg("requirepass")
        .arg(password.unwrap_or_default())
        .exec(conn)
}

/// The shared server put into a known authentication state for one test, and
/// cleared whatever happens.
///
/// It takes the state rather than assuming it, because one of the tests below
/// needs the server to want NO password — and that test still has to hold the
/// mutex, or a sibling toggling `requirepass` underneath it would decide its
/// answer.
pub struct Locked {
    addr: String,
    _held: std::sync::MutexGuard<'static, ()>,
}

impl Locked {
    pub fn requiring_a_password(addr: &str) -> Self {
        Self::new(addr, Some(PASSWORD.as_str()))
    }

    pub fn requiring_none(addr: &str) -> Self {
        Self::new(addr, None)
    }

    fn new(addr: &str, password: Option<&str>) -> Self {
        let held = ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut conn = admin(addr).expect("the test Valkey is reachable");
        // CLEARED FIRST, then set. A previous run killed between the two would
        // otherwise leave the shared server locked, and `admin` above is written
        // to get in from either state.
        let _: Result<(), _> = set_requirepass(&mut conn, None);
        set_requirepass(&mut conn, password).expect(
            "the test Valkey refused CONFIG SET requirepass. If an earlier local run was killed \
between the set and the restore, the server is still locked behind that run's random \
password: restart the container",
        );
        Self {
            addr: addr.to_string(),
            _held: held,
        }
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        if let Some(mut conn) = admin(&self.addr) {
            let _: Result<(), _> = set_requirepass(&mut conn, None);
        }
    }
}
