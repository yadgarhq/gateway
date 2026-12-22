//! A load that started earlier never replaces a set that started later
//! (PR #259 review, defect 1).
//!
//! Three paths load and install: the poll (`retry::drive`), a project route's
//! reload (`create.rs`) and the broadcast `Reloader`. A load that began BEFORE
//! a create, archive or rename committed can finish AFTER the load that saw it.
//! Without an order, the older set wins: the new row disappears, or an archived
//! row is active again, until the next reload. Each load takes a sequence
//! number when it STARTS; `install` keeps a set only when its number is above
//! the installed one.

use tokio::sync::oneshot;

use super::super::registry::install;
use super::super::retry::drive;
use super::*;

fn older() -> Vec<RegisteredPath> {
    vec![row("acme/notes", ProjectStatus::Active, &[])]
}

fn newer() -> Vec<RegisteredPath> {
    vec![row("acme/notes", ProjectStatus::Archived, &[])]
}

/// Whether the one row in the installed set is archived.
fn archived(registry: &Registry) -> bool {
    let loaded = registry.loaded().expect("a set is installed");
    assert_eq!(loaded.ids().len(), 1, "one row");
    loaded.row(0).archived
}

/// Load A starts, load B starts and installs, then A installs: B's set stays.
#[test]
fn a_load_that_started_first_and_finished_last_is_dropped() {
    let registry = Registry::never_loaded();
    let a = registry.begin();
    let b = registry.begin();
    install(&registry, b, newer());
    install(&registry, a, older());
    assert!(
        archived(&registry),
        "the older load reinstated an archived row as active"
    );
}

/// In order, every load installs: the gate drops only what is older.
#[test]
fn loads_that_finish_in_order_each_install() {
    let registry = Registry::never_loaded();
    let a = registry.begin();
    install(&registry, a, older());
    assert!(!archived(&registry));
    let b = registry.begin();
    install(&registry, b, newer());
    assert!(archived(&registry));
}

/// The poll is covered: a poll load that started before a route's reload, and
/// answers after it, does not replace the route's set.
#[tokio::test]
async fn a_slow_poll_does_not_undo_a_route_reload() {
    let registry = Registry::never_loaded();
    let (started_tx, started) = oneshot::channel::<()>();
    let (release_tx, release) = oneshot::channel::<()>();
    let mut gate = Some((started_tx, release));
    let loader = move || {
        let step = gate.take();
        async move {
            match step {
                Some((started_tx, release)) => {
                    let _ = started_tx.send(());
                    let _ = release.await;
                    Ok(older())
                }
                None => std::future::pending().await,
            }
        }
    };
    let poll = tokio::spawn(drive(loader, Duration::from_secs(3600), registry.clone()));
    started.await.expect("the poll began its load");

    // The route's reload starts after the poll's and installs first.
    let route = registry.begin();
    install(&registry, route, newer());
    release_tx.send(()).expect("the poll waits");
    // Let the poll install (or drop) its set.
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    poll.abort();
    assert!(
        archived(&registry),
        "the poll's older set replaced the route's newer one"
    );
}
