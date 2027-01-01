//! Yaadgaar #1532: the handle cache's `Valkey` store against a half-open peer.
//!
//! A peer lost without a reset answers nothing, and `redis` never redials
//! after a response it does not get. The store counts consecutive calls the
//! caller's deadline cut on one connection, and replaces that connection at
//! the limiter's stall limit (three), so the next call dials a fresh one.
//!
//! The peer is an in-process TCP listener that speaks just enough RESP for
//! `redis`'s handshake, `SET` and `GET`. No live Valkey is needed
//! (`YADGAR_TEST_VALKEY` is unset in CI, yaadgaar 1533).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::handle::{Store, Valkey};

/// A key with this prefix is answered only after the peer's stall delay.
const STALL: &str = "stall";
/// How long the caller's deadline gives each cut call.
const CUT: Duration = Duration::from_millis(150);
/// A bound for a call that must be answered, far above any reply here.
const ANSWERED: Duration = Duration::from_secs(10);
const TTL: Duration = Duration::from_secs(60);

/// Reads one RESP array of bulk strings, as `redis` sends every command.
async fn command(reader: &mut BufReader<TcpStream>) -> Option<Vec<Vec<u8>>> {
    let mut line = String::new();
    if reader.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    let count: usize = line.trim_end().strip_prefix('*')?.parse().ok()?;
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        line.clear();
        reader.read_line(&mut line).await.ok()?;
        let len: usize = line.trim_end().strip_prefix('$')?.parse().ok()?;
        let mut bytes = vec![0u8; len + 2];
        reader.read_exact(&mut bytes).await.ok()?;
        bytes.truncate(len);
        parts.push(bytes);
    }
    Some(parts)
}

/// One connection: every command is answered in order; a `SET` or `GET` on a
/// [`STALL`] key only after `stall`. `+OK` answers the handshake too.
async fn serve(stream: TcpStream, stall: Duration) {
    let mut reader = BufReader::new(stream);
    while let Some(parts) = command(&mut reader).await {
        let verb = parts.first().map(|v| v.to_ascii_uppercase());
        let key = parts.get(1).map(Vec::as_slice).unwrap_or_default();
        let reply: &[u8] = match verb.as_deref() {
            Some(b"GET") => b"$-1\r\n",
            _ => b"+OK\r\n",
        };
        if matches!(verb.as_deref(), Some(b"SET" | b"GET")) && key.starts_with(STALL.as_bytes()) {
            tokio::time::sleep(stall).await;
        }
        if reader.get_mut().write_all(reply).await.is_err() {
            return;
        }
    }
}

/// A listener whose connections stall [`STALL`] keys by `stall`, and the
/// count of connections it accepted.
async fn peer(stall: Duration) -> (Valkey, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a free port");
    let addr = listener.local_addr().expect("a bound address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve(stream, stall));
        }
    });
    let client = redis::Client::open(format!("redis://{addr}")).expect("a valid address");
    (Valkey::new(client), accepted)
}

/// One `put` bounded the way `recall` bounds it: the caller's deadline cuts it.
async fn put(store: &Valkey, key: &str, bound: Duration) -> Option<Result<(), String>> {
    tokio::time::timeout(bound, store.put(key.into(), b"v".to_vec(), TTL))
        .await
        .ok()
}

/// MUTATION: a store that never counts a cut call (or never drops the
/// connection at the limit) leaves the fourth call queued behind the silent
/// ones, and it is cut too.
#[tokio::test]
async fn three_cut_calls_replace_the_connection_and_the_fourth_reaches_a_fresh_one() {
    let (store, accepted) = peer(Duration::from_secs(3600)).await;
    for n in 0..3 {
        assert!(
            put(&store, STALL, CUT).await.is_none(),
            "call {n} was not cut"
        );
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(put(&store, "fresh", ANSWERED).await, Some(Ok(())));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// Fewer cut calls than the limit keep the connection.
#[tokio::test]
async fn two_cut_calls_keep_the_connection() {
    let (store, accepted) = peer(Duration::from_millis(300)).await;
    for _ in 0..2 {
        assert!(put(&store, STALL, CUT).await.is_none());
    }
    assert_eq!(put(&store, "answered", ANSWERED).await, Some(Ok(())));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// MUTATION: a reply that does not restart the count makes the first cut after
/// it the third in the count, and the last call dials a second connection.
#[tokio::test]
async fn a_reply_restarts_the_count() {
    let (store, accepted) = peer(Duration::from_millis(300)).await;
    for _ in 0..2 {
        for _ in 0..2 {
            assert!(put(&store, STALL, CUT).await.is_none());
        }
        assert_eq!(put(&store, "answered", ANSWERED).await, Some(Ok(())));
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}
