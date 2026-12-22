//! The single-flight reload: one reload at a time per replica, and messages
//! that arrive during one queue AT MOST ONE more.
//!
//! Split out of [`super`] for the file-size ceiling.
//!
//! **`Notify::notify_one` STORES ONE PERMIT, NEVER MORE.** A trigger with the
//! worker idle wakes it; triggers while it reloads leave one permit, so ten
//! messages during a reload cost one more reload, not ten.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::Notify;

/// The reload trigger. Cloned freely; every clone wakes the same worker.
#[derive(Clone)]
pub struct Reloader {
    notify: Arc<Notify>,
}

impl Reloader {
    /// Spawn the worker that runs `reload` once per wake.
    ///
    /// `reload` must not fail: a failed load keeps the previous registry and
    /// logs, and the poll retries (`crate::project`).
    pub fn spawn<F, Fut>(reload: F) -> Self
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let notify = Arc::new(Notify::new());
        let woken = Arc::clone(&notify);
        tokio::spawn(async move {
            loop {
                woken.notified().await;
                reload().await;
            }
        });
        Self { notify }
    }

    /// Ask for one reload. Coalesces with every other request made while a
    /// reload runs.
    pub fn trigger(&self) {
        self.notify.notify_one();
    }
}
