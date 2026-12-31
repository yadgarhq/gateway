//! A TCP proxy in front of the test Valkey, for `tests/valkey_half_open.rs`.
//! It relays bytes and counts the connections it accepts. [`Proxy::half_open`]
//! makes the connections open now stop answering without closing them, as a
//! peer lost without a reset; connections made later are relayed as usual.
//!
//! Adapted from the counting proxy of yadgarhq/cache (`tests/support/proxy.rs`,
//! yaadgaar 1119), cut down to what this file needs. It is not
//! `tests/support/`, which is the mount-namespace helper for the boot tests.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Default)]
struct State {
    accepted: AtomicUsize,
    /// Connections numbered below this swallow every reply.
    half_open_below: AtomicUsize,
}

pub struct Proxy {
    addr: SocketAddr,
    state: Arc<State>,
    task: JoinHandle<()>,
}

impl Proxy {
    /// A proxy on a fresh local port, relaying to `upstream` (`host:port`).
    pub async fn start(upstream: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let addr = listener.local_addr().expect("proxy address");
        let state = Arc::new(State::default());
        let upstream = upstream.to_owned();
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let index = shared.accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(relay(client, upstream.clone(), Arc::clone(&shared), index));
            }
        });
        Self { addr, state, task }
    }

    /// `host:port` to hand a `Limiter`.
    pub fn addr(&self) -> String {
        self.addr.to_string()
    }

    /// Connections accepted so far.
    pub fn accepted(&self) -> usize {
        self.state.accepted.load(Ordering::SeqCst)
    }

    /// The connections open now stop answering and are never closed.
    pub fn half_open(&self) {
        let open = self.state.accepted.load(Ordering::SeqCst);
        self.state.half_open_below.store(open, Ordering::SeqCst);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn relay(client: TcpStream, upstream: String, state: Arc<State>, index: usize) {
    let Ok(server) = TcpStream::connect(&upstream).await else {
        return;
    };
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n @ 1..) = client_read.read(&mut buf).await {
            if server_write.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    let mut buf = vec![0u8; 16 * 1024];
    while let Ok(n @ 1..) = server_read.read(&mut buf).await {
        if index < state.half_open_below.load(Ordering::SeqCst) {
            continue;
        }
        if client_write.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    up.abort();
}
