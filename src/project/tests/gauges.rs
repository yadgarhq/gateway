//! The registry gauges are PUBLISHED by `install`, not only computable
//! (yaadgaar 1090, item 4).
//!
//! `an_unspecified_kind_admits_no_caller` reads
//! `Loaded::private_rows_without_owner()`; that stays green if `install` stops
//! setting the gauge an operator alerts on. These tests read the gauge itself
//! from a local recorder. Names are literals (ADR-0599).

use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use super::super::registry::install;
use super::*;

/// The last value of the gauge `name` in the recorder's snapshot, if emitted.
fn gauge(recorder: &DebuggingRecorder, name: &str) -> Option<f64> {
    let snapshot = recorder.snapshotter().snapshot().into_vec();
    snapshot.iter().find_map(|(key, _, _, value)| match value {
        DebugValue::Gauge(g) if key.key().name() == name => Some(g.into_inner()),
        _ => None,
    })
}

#[test]
fn install_publishes_the_private_without_owner_gauge() {
    let recorder = DebuggingRecorder::new();
    let registry = Registry::never_loaded();
    metrics::with_local_recorder(&recorder, || {
        let ticket = registry.begin();
        install(
            &registry,
            ticket,
            vec![
                org("yadgarhq"),
                owned("maxagahi/odd", ProjectKind::Unspecified, MAX, "odd"),
                owned("maxagahi/odd2", ProjectKind::Unspecified, MAX, "odd2"),
                owned("maxagahi/fine", ProjectKind::Private, MAX, "fine"),
            ],
        );
    });
    assert_eq!(
        gauge(
            &recorder,
            "yadgar_gateway_project_registry_private_without_owner"
        ),
        Some(2.0),
        "two UNSPECIFIED rows with an owner are the ones the gauge counts"
    );
}

#[test]
fn a_dropped_older_load_publishes_no_gauge() {
    let recorder = DebuggingRecorder::new();
    let registry = Registry::never_loaded();
    metrics::with_local_recorder(&recorder, || {
        let older = registry.begin();
        let newer = registry.begin();
        install(&registry, newer, vec![org("yadgarhq")]);
        install(
            &registry,
            older,
            vec![owned("maxagahi/odd", ProjectKind::Unspecified, MAX, "odd")],
        );
    });
    assert_eq!(
        gauge(
            &recorder,
            "yadgar_gateway_project_registry_private_without_owner"
        ),
        Some(0.0),
        "the dropped load's count must not reach the gauge"
    );
}
