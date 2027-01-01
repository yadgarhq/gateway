//! Tests for [`super`]: names to ids for one caller (ADR-1781), the refusal
//! taxonomy, the read set (OQ1), the counters, and the boot gauge.
//!
//! **THE METRIC AND REASON STRINGS ARE LITERALS HERE, never `super::REFUSALS`**
//! (ADR-0599): an interface string asserted through its own constant renames to
//! a green suite.
//!
//! **THE EXPECTED VALUES ARE LITERALS TOO**, never computed by the walk under
//! test.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};

use super::*;
use crate::pb::yadgar::project::v1::{ProjectKind, ProjectStatus, RegisteredPath};

/// Max, as the plan names him.
const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";
/// Any other enrolled user.
const U2: &str = "yadgar:user:0192f0a0-0000-7000-9000-000000000b0b";
/// `U2` without its prefix: the segment an old-style `local/<seg>/...` used.
const U2_SEGMENT: &str = "0192f0a0-0000-7000-9000-000000000b0b";

/// One wire row: `kind`, `owner` (empty for org), ACTIVE, id `yadgar:project:<tag>`.
fn wire(name: &str, kind: ProjectKind, owner: &str, tag: &str) -> RegisteredPath {
    RegisteredPath {
        id: format!("yadgar:project:{tag}"),
        path: name.to_string(),
        status: ProjectStatus::Active as i32,
        owner_user_id: owner.to_string(),
        kind: kind as i32,
        version: 7,
        ..RegisteredPath::default()
    }
}

fn org(name: &str) -> RegisteredPath {
    wire(name, ProjectKind::Org, "", name)
}

fn owned(name: &str, kind: ProjectKind, owner: &str, tag: &str) -> RegisteredPath {
    wire(name, kind, owner, tag)
}

/// A registry holding exactly the org paths a test names.
fn registered(paths: &[&str]) -> Registry {
    Registry::loaded_with(paths.iter().map(|p| (*p).to_string()))
}

/// One seeded root, one org project beneath it, and Max's own projects.
fn estate() -> Registry {
    Registry::loaded_from(vec![
        org("yadgarhq"),
        org("yadgarhq/docs"),
        owned("maxagahi/nix", ProjectKind::Private, MAX, "nix"),
        owned("torvalds/linux", ProjectKind::Private, MAX, "linux"),
        owned("local/notes", ProjectKind::Local, MAX, "notes"),
        owned(
            &format!("local/{U2_SEGMENT}/x"),
            ProjectKind::Local,
            U2,
            "u2-x",
        ),
    ])
}

/// A channel to a port nothing listens on: every fallback dial FAILS, and the
/// refusal must stand anyway. Built inside a runtime (`connect_lazy`).
fn dead_channel() -> crate::upstream::ProjectUpstream {
    crate::upstream::Upstream::new(
        tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
        std::time::Duration::from_secs(30),
    )
}

/// Classify one claim for one caller, with no metrics and no dial.
fn outcome_for(registry: &Registry, claimed: &str, user: &str) -> Outcome {
    let loaded = registry.loaded().expect("the registry is loaded");
    classify(loaded.as_ref(), claimed, user)
}

/// Classify for a caller who owns nothing.
fn outcome(registry: &Registry, claimed: &str) -> Outcome {
    outcome_for(registry, claimed, "a-user")
}

/// The row a resolved outcome landed on, and whether it was exact.
fn landed(registry: &Registry, claimed: &str, user: &str) -> (String, bool) {
    let loaded = registry.loaded().expect("loaded");
    match classify(loaded.as_ref(), claimed, user) {
        Outcome::Resolved { at, exact } => (loaded.row(at).name.clone(), exact),
        Outcome::Refused(r) => panic!("{claimed}: refused {r:?}"),
    }
}

/// Run one `resolve` under a local recorder: the answer and the snapshot.
///
/// A local recorder and a current-thread runtime: `with_local_recorder` is
/// THREAD-LOCAL and this binary runs its tests in parallel.
fn resolved_by(
    registry: Registry,
    org_grants: OrgGrants,
    access: Access,
    user: &str,
    teams: &[&str],
    claimed: &str,
) -> (Result<Stamp, Denied>, Snapshotter) {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let teams: Vec<String> = teams.iter().map(|t| (*t).to_string()).collect();
    let answer = metrics::with_local_recorder(&recorder, || {
        rt.block_on(async {
            Validator::new(registry, dead_channel())
                .with_org_grants(org_grants)
                .resolve(claimed, access, user, &teams, "a-request-id")
                .await
        })
    });
    (answer, snapshotter)
}

/// [`resolved_by`] with `orgGrants: counting` and no teams.
fn resolved(
    registry: Registry,
    access: Access,
    user: &str,
    claimed: &str,
) -> Result<Stamp, Denied> {
    resolved_by(registry, OrgGrants::Counting, access, user, &[], claimed).0
}

fn reason(answer: Result<Stamp, Denied>) -> &'static str {
    answer.expect_err("refused").reason.token()
}

/// What one named series holding one named label was incremented to; `None`
/// when the series was never registered.
fn counted(snapshotter: Snapshotter, name: &str, label: (&str, &str)) -> Option<u64> {
    let emitted = snapshotter.snapshot().into_vec();
    assert!(
        !emitted.is_empty(),
        "the recorder saw no metric at all, which is what a second metrics facade looks like"
    );
    emitted
        .iter()
        .filter(|(key, _, _, _)| {
            key.key().name() == name
                && key
                    .key()
                    .labels()
                    .any(|l| l.key() == label.0 && l.value() == label.1)
        })
        .map(|(_, _, _, value)| match value {
            DebugValue::Counter(n) => *n,
            other => panic!("{name} is a counter, got {other:?}"),
        })
        .reduce(|a, b| a + b)
}

// ---------------------------------------------------------------------------
// Names to ids (PX6).
// ---------------------------------------------------------------------------

/// PX6 criterion 1: Max's own private name resolves to its ID, and the stamp
/// shows the name.
#[test]
fn an_own_private_name_resolves_to_its_id_and_shows_the_name() {
    let stamp = resolved(estate(), Access::Read, MAX, "maxagahi/nix").expect("resolved");
    assert_eq!(stamp.id, "yadgar:project:nix");
    assert_eq!(stamp.name, "maxagahi/nix");
    assert!(stamp.exact);
    assert_eq!(stamp.project_ids(Access::Read), vec!["yadgar:project:nix"]);
}

/// PX6 criterion 2: another user's name is not in u2's candidate set, so u2
/// is told to create its own, naming the command.
#[test]
fn another_users_private_name_is_unregistered_for_the_caller() {
    let denied = resolved(estate(), Access::Read, U2, "maxagahi/nix").expect_err("refused");
    assert_eq!(denied.reason.token(), "PROJECT_UNREGISTERED_PERSONAL");
    assert!(
        denied.prose.contains("`yaadgaar project create`"),
        "{}",
        denied.prose
    );
    assert!(
        denied.prose.starts_with("PROJECT_UNREGISTERED_PERSONAL:"),
        "{}",
        denied.prose
    );
    assert!(
        denied.prose.contains("\"maxagahi/nix\""),
        "{}",
        denied.prose
    );
}

/// PX6 criterion 3: a claim into another user's old-style `local/<uuid>/`
/// segment is the caller's own namespace problem, not a membership refusal.
#[test]
fn a_foreign_local_segment_is_unregistered_not_a_membership_refusal() {
    let claim = format!("local/{U2_SEGMENT}/x");
    assert_eq!(
        reason(resolved(estate(), Access::Write, MAX, &claim)),
        "PROJECT_UNREGISTERED_PERSONAL"
    );
    // And u2 itself reaches its own row.
    assert_eq!(
        resolved(estate(), Access::Write, U2, &claim)
            .expect("u2 owns it")
            .id,
        "yadgar:project:u2-x"
    );
}

/// PX6 criterion 4: a name under a seeded root is the org refusal (ADR-0673).
#[test]
fn a_name_under_a_seeded_root_is_unregistered_org() {
    assert_eq!(
        outcome_for(&estate(), "yadgarhq/never-registered", MAX),
        Outcome::Refused(Refusal::under_anchor("yadgarhq"))
    );
}

/// PX6 criterion 5: no row and no seeded root is PERSONAL, never UNRESOLVABLE.
#[test]
fn a_name_under_no_row_is_unregistered_personal_never_unresolvable() {
    for (claim, user) in [("torvalds/linux", U2), ("nobody/here", MAX), ("x/y/z", "")] {
        let answer = resolved(estate(), Access::Write, user, claim);
        assert_eq!(reason(answer), "PROJECT_UNREGISTERED_PERSONAL", "{claim}");
    }
}

/// PX6 criterion 10: D52's soft landing under a registered own project, and
/// the create refusal when no ancestor is registered for the caller.
#[test]
fn a_subpath_soft_lands_on_the_callers_ancestor_and_refuses_without_one() {
    assert_eq!(
        landed(&estate(), "torvalds/linux/drivers", MAX),
        ("torvalds/linux".to_string(), false)
    );
    let stamp = resolved(estate(), Access::Write, MAX, "torvalds/linux/drivers").expect("lands");
    assert_eq!(
        (stamp.id.as_str(), stamp.exact),
        ("yadgar:project:linux", false)
    );
    let denied =
        resolved(estate(), Access::Write, U2, "torvalds/linux/drivers").expect_err("refused");
    assert_eq!(denied.reason.token(), "PROJECT_UNREGISTERED_PERSONAL");
    assert!(
        denied.prose.contains("yaadgaar project create"),
        "{}",
        denied.prose
    );
}

/// PX6 criterion 11: an archived own project refuses writes and serves reads.
#[test]
fn an_archived_own_project_refuses_writes_and_serves_reads() {
    let mut notes = owned("local/notes", ProjectKind::Local, MAX, "notes");
    notes.status = ProjectStatus::Archived as i32;
    let registry = || Registry::loaded_from(vec![notes.clone()]);
    assert_eq!(
        reason(resolved(registry(), Access::Write, MAX, "local/notes")),
        "PROJECT_ARCHIVED"
    );
    assert_eq!(
        resolved(registry(), Access::Read, MAX, "local/notes")
            .expect("a read answers")
            .id,
        "yadgar:project:notes"
    );
}

/// The class is `kind`, never the `local/` prefix: a PRIVATE row named like a
/// repository admits only its owner, and an ORG row under `local/` would admit
/// by grants (fail-safe direction pinned by the owner check below).
#[test]
fn the_class_is_read_from_kind_and_not_from_the_name() {
    // A PRIVATE row: an org-is-everyone reading would admit u2.
    assert_eq!(
        reason(resolved(estate(), Access::Read, U2, "maxagahi/nix")),
        "PROJECT_UNREGISTERED_PERSONAL"
    );
    // A LOCAL row whose owner did not load matches nobody, its owner included.
    let ownerless = Registry::loaded_from(vec![owned("local/x", ProjectKind::Local, "", "x")]);
    assert_eq!(
        reason(resolved(ownerless, Access::Read, MAX, "local/x")),
        "PROJECT_UNREGISTERED_PERSONAL"
    );
}

/// An UNSPECIFIED row admits nobody and is nobody's candidate (yaadgaar 1482,
/// ADR-1898 as accepted by ADR-1918): the owner and every other caller get the
/// answer they would get if the row did not exist, and the gauge still counts
/// the row when it carries an owner.
#[test]
fn an_unspecified_kind_admits_no_caller() {
    let rows = vec![
        owned("maxagahi/odd", ProjectKind::Unspecified, MAX, "odd"),
        org("yadgarhq"),
        wire("yadgarhq/odd", ProjectKind::Unspecified, "", "org-odd"),
    ];
    for (claim, user, want) in [
        ("maxagahi/odd", MAX, "PROJECT_UNREGISTERED_PERSONAL"),
        ("maxagahi/odd", U2, "PROJECT_UNREGISTERED_PERSONAL"),
        ("yadgarhq/odd", MAX, "PROJECT_UNREGISTERED_ORG"),
    ] {
        for knob in [OrgGrants::Counting, OrgGrants::Enforcing] {
            let registry = Registry::loaded_from(rows.clone());
            let (answer, _) = resolved_by(registry, knob, Access::Read, user, &["t"], claim);
            assert_eq!(reason(answer), want, "{claim} {user} {knob:?}");
        }
    }
    let loaded = Loaded::from_registered(rows);
    assert_eq!(
        loaded.private_rows_without_owner(),
        1,
        "the UNSPECIFIED row with an owner is counted; the ownerless one is not"
    );
}

/// yaadgaar 1482: a bad-kind row of user B changes no answer for user A with
/// the same name. Before the fix A's own row shared its spelling with B's
/// UNSPECIFIED row and the claim was PROJECT_AMBIGUOUS.
#[test]
fn another_users_unspecified_row_changes_no_answer_for_the_caller() {
    let mine = owned("acme/tool", ProjectKind::Private, MAX, "mine");
    let theirs = owned("acme/tool", ProjectKind::Unspecified, U2, "theirs");
    let alone = Registry::loaded_from(vec![mine.clone()]);
    let with_bad = Registry::loaded_from(vec![mine, theirs]);
    assert_eq!(
        outcome_for(&alone, "acme/tool", MAX),
        outcome_for(&with_bad, "acme/tool", MAX)
    );
    assert_eq!(
        resolved(with_bad, Access::Read, MAX, "acme/tool")
            .expect("own row")
            .id,
        "yadgar:project:mine"
    );
    // A caller with no row of their own is told the name is unregistered for
    // them, as if the bad row were absent: it is not disclosed.
    let registry = Registry::loaded_from(vec![owned(
        "acme/tool",
        ProjectKind::Unspecified,
        U2,
        "theirs",
    )]);
    assert_eq!(
        reason(resolved(registry, Access::Read, MAX, "acme/tool")),
        "PROJECT_UNREGISTERED_PERSONAL"
    );
}

/// One name on an org row and on one of the caller's own rows: never picked.
#[test]
fn one_name_on_two_reachable_rows_is_ambiguous() {
    let registry = Registry::loaded_from(vec![
        org("acme/tool"),
        owned("acme/tool", ProjectKind::Private, MAX, "mine"),
    ]);
    let denied = resolved(registry, Access::Read, MAX, "acme/tool").expect_err("refused");
    assert_eq!(denied.reason.token(), "PROJECT_AMBIGUOUS");
    assert!(
        denied.prose.contains("tell the operator"),
        "{}",
        denied.prose
    );
    // Another user sees only the org row.
    let registry = Registry::loaded_from(vec![
        org("acme/tool"),
        owned("acme/tool", ProjectKind::Private, MAX, "mine"),
    ]);
    assert_eq!(
        resolved(registry, Access::Read, U2, "acme/tool")
            .expect("org")
            .id,
        "yadgar:project:acme/tool"
    );
}

/// Two users may own the same name; each resolves to its own id.
#[test]
fn two_users_owning_one_name_each_reach_their_own() {
    let rows = vec![
        owned("torvalds/linux", ProjectKind::Private, MAX, "max-linux"),
        owned("torvalds/linux", ProjectKind::Private, U2, "u2-linux"),
    ];
    for (user, id) in [
        (MAX, "yadgar:project:max-linux"),
        (U2, "yadgar:project:u2-linux"),
    ] {
        let stamp = resolved(
            Registry::loaded_from(rows.clone()),
            Access::Write,
            user,
            "torvalds/linux",
        );
        assert_eq!(stamp.expect("own").id, id);
    }
}

// ---------------------------------------------------------------------------
// The read set (OQ1).
// ---------------------------------------------------------------------------

/// PX6 criterion 8: Max's own parent and child are both in his read set; u2's
/// child under the same name is not.
#[test]
fn a_read_on_an_own_parent_holds_own_children_and_never_another_users() {
    let registry = Registry::loaded_from(vec![
        owned("group/sub", ProjectKind::Private, MAX, "sub"),
        owned("group/sub/repo", ProjectKind::Private, MAX, "repo"),
        owned("group/sub/other", ProjectKind::Private, U2, "other"),
    ]);
    let stamp = resolved(registry, Access::Read, MAX, "group/sub").expect("own");
    assert_eq!(
        stamp.project_ids(Access::Read),
        vec!["yadgar:project:sub", "yadgar:project:repo"]
    );
    assert_eq!(
        stamp.reach[1],
        (
            "yadgar:project:repo".to_string(),
            "group/sub/repo".to_string()
        )
    );
}

/// PX6 criterion 9: a write targets the resolved id only.
#[test]
fn a_write_carries_no_read_set() {
    let registry = Registry::loaded_from(vec![org("yadgarhq/docs"), org("yadgarhq/docs/a")]);
    let stamp = resolved(registry, Access::Write, MAX, "yadgarhq/docs").expect("org");
    assert_eq!(stamp.id, "yadgar:project:yadgarhq/docs");
    assert!(stamp.project_ids(Access::Write).is_empty());
}

/// The read set's rule, beside the grant rule: a descendant enters only when
/// the predicate (could the caller read it directly?) admits it, archived
/// descendants included, anchors and UNSPECIFIED rows never.
#[test]
fn the_read_set_takes_exactly_the_descendants_the_caller_could_read() {
    let mut archived = org("yadgarhq/docs/old");
    archived.status = ProjectStatus::Archived as i32;
    let loaded = Loaded::from_registered(vec![
        org("yadgarhq/docs"),
        org("yadgarhq/docs/a"),
        org("yadgarhq/docs/b"),
        archived,
        wire("yadgarhq/docs/odd", ProjectKind::Unspecified, MAX, "odd"),
        org("yadgarhq/docs-sibling"),
    ]);
    let Outcome::Resolved { at, .. } = classify(&loaded, "yadgarhq/docs", MAX) else {
        panic!("resolves");
    };
    let readable = |row: &Row| row.name != "yadgarhq/docs/b";
    let ids: Vec<String> = member::read_set(&loaded, at, MAX, readable)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(
        ids,
        vec![
            "yadgar:project:yadgarhq/docs",
            "yadgar:project:yadgarhq/docs/a",
            "yadgar:project:yadgarhq/docs/old",
        ]
    );
}

// ---------------------------------------------------------------------------
// The walk, over org rows.
// ---------------------------------------------------------------------------

#[test]
fn a_sibling_sharing_a_prefix_is_not_a_descendant() {
    let registry = registered(&["yadgarhq", "yadgarhq/docs"]);
    assert_eq!(
        outcome(&registry, "yadgarhq/docs-old"),
        Outcome::Refused(Refusal::under_anchor("yadgarhq"))
    );
}

#[test]
fn the_namespace_anchor_is_never_a_landing_site_even_when_named_exactly() {
    assert_eq!(
        outcome(&estate(), "yadgarhq"),
        Outcome::Refused(Refusal::under_anchor("yadgarhq"))
    );
}

#[test]
fn a_row_at_the_reserved_segment_catches_nothing() {
    let registry = registered(&["local"]);
    assert_eq!(
        outcome(&registry, "local/anything"),
        Outcome::Refused(Refusal::unregistered("local/anything"))
    );
}

#[test]
fn the_walk_folds_ascii_case_in_both_directions() {
    let registry = registered(&["yadgarhq", "YadgarHQ/Docs"]);
    assert_eq!(
        landed(&registry, "yadgarhq/docs/plans", ""),
        ("YadgarHQ/Docs".to_string(), false),
        "the answer is the row's spelling, never the caller's"
    );
}

/// An alias resolves to its row and its row's id.
#[test]
fn an_alias_resolves_to_its_rows_id() {
    let mut row = owned(
        "m-agahi/agahi.online",
        ProjectKind::Private,
        MAX,
        "scaleway",
    );
    row.aliases = vec!["maxagahi/scaleway".to_string()];
    let stamp = resolved(
        Registry::loaded_from(vec![row]),
        Access::Write,
        MAX,
        "maxagahi/scaleway",
    )
    .expect("the alias resolves");
    assert_eq!(stamp.id, "yadgar:project:scaleway");
    assert_eq!(stamp.name, "m-agahi/agahi.online");
    assert!(
        stamp.exact,
        "a hit at the claim itself is exact, alias or not"
    );
}

/// The grammar comes first, and its refusal never echoes the value.
#[test]
fn a_value_that_is_not_a_project_path_is_refused_before_resolution() {
    let estate = estate();
    for claimed in [
        "",
        "/yadgarhq/docs",
        "yadgarhq/docs/",
        "yadgarhq//docs",
        "yadgarhq/../docs",
        "yadgarhq/.",
        "debugging opsecrets nixos-quinyx",
        "yadgarhq/docs plans",
        "local/max/../alpha",
        "yadgar:project:0192f0a0-0000-7000-8000-000000000001",
    ] {
        assert_eq!(
            outcome(&estate, claimed),
            Outcome::Refused(Refusal::bare(Reason::Invalid)),
            "expected a grammar refusal"
        );
    }
    let at_limit = format!("yadgarhq/{}", "a".repeat(255 - 9));
    let over = format!("yadgarhq/{}", "a".repeat(255 - 8));
    assert!(is_well_formed(&at_limit));
    assert!(!is_well_formed(&over));
    let denied = resolved(estate, Access::Read, MAX, "local/sentinel/../x").expect_err("refused");
    assert!(!denied.prose.contains("sentinel"), "{}", denied.prose);
}

// ---------------------------------------------------------------------------
// The counters.
// ---------------------------------------------------------------------------

#[test]
fn every_refusal_is_answered_and_counted_under_its_reason() {
    for (claim, token) in [
        ("yadgarhq/gateway", "PROJECT_UNREGISTERED_ORG"),
        ("nobody/here", "PROJECT_UNREGISTERED_PERSONAL"),
        ("bad path", "PROJECT_INVALID"),
    ] {
        let (answer, snapshotter) = resolved_by(
            estate(),
            OrgGrants::Counting,
            Access::Write,
            MAX,
            &[],
            claim,
        );
        assert_eq!(reason(answer), token, "{claim}");
        assert_eq!(
            counted(
                snapshotter,
                "yadgar_gateway_project_refusal_total",
                ("reason", token)
            ),
            Some(1),
            "{claim}"
        );
    }
}

#[test]
fn a_resolution_is_counted_by_whether_it_was_exact() {
    for (claim, label) in [("maxagahi/nix", "exact"), ("maxagahi/nix/sub", "ancestor")] {
        let (answer, snapshotter) =
            resolved_by(estate(), OrgGrants::Counting, Access::Read, MAX, &[], claim);
        assert!(answer.is_ok(), "{claim}");
        assert_eq!(
            counted(
                snapshotter,
                "yadgar_gateway_project_resolution_total",
                ("outcome", label)
            ),
            Some(1),
            "{claim}"
        );
    }
}

#[test]
fn with_no_registry_every_scoped_call_is_an_availability_refusal() {
    let (answer, snapshotter) = resolved_by(
        Registry::never_loaded(),
        OrgGrants::Counting,
        Access::Read,
        MAX,
        &[],
        "maxagahi/nix",
    );
    assert_eq!(reason(answer), "PROJECT_REGISTRY_UNAVAILABLE");
    assert_eq!(
        counted(
            snapshotter,
            "yadgar_gateway_project_refusal_total",
            ("reason", "PROJECT_REGISTRY_UNAVAILABLE")
        ),
        Some(1)
    );
}

/// The id-to-name rendering: the row's name, or the id when unknown.
#[test]
fn an_id_is_shown_as_its_name_and_an_unknown_id_as_itself() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    rt.block_on(async {
        let validator = Validator::new(estate(), dead_channel());
        assert_eq!(validator.name_of("yadgar:project:nix"), "maxagahi/nix");
        assert_eq!(
            validator.name_of("yadgar:project:gone"),
            "yadgar:project:gone"
        );
    });
}

/// `list_projects` rows have exactly five fields, and Max sees his own kinds.
#[test]
fn the_listing_shows_name_id_status_kind_access_and_the_owned_kinds() {
    let loaded = Loaded::from_registered(vec![
        owned("maxagahi/nix", ProjectKind::Private, MAX, "nix"),
        owned("local/notes", ProjectKind::Local, MAX, "notes"),
        owned("local/theirs", ProjectKind::Local, U2, "theirs"),
    ]);
    let listed = loaded.listing(MAX, &[]);
    let rows: Vec<serde_json::Value> = listed
        .iter()
        .map(|l| serde_json::to_value(l).expect("serialises"))
        .collect();
    assert_eq!(
        rows,
        vec![
            serde_json::json!({"name": "local/notes", "id": "yadgar:project:notes", "status": "active", "kind": "local", "access": "owner"}),
            serde_json::json!({"name": "maxagahi/nix", "id": "yadgar:project:nix", "status": "active", "kind": "private", "access": "owner"}),
        ]
    );
}

/// **THE GAUGE IS PUBLISHED FROM BOOT, NOT FROM THE POLL LOOP** (ledger 601).
///
/// The load runs behind `start`, so this reads the series with no sleep at all:
/// a gauge published only on success — or only on the loop's first tick — is
/// ABSENT for the whole first interval, which is exactly the window an operator
/// is looking at it for. Absence and zero are the same observation otherwise, so
/// this asserts the value is PRESENT and is `0`.
///
/// MUTATION THIS CATCHES: delete the `gauge!(LOADED).set(0.0)` line in
/// `Registry::start` and this test reds naming a missing series.
#[test]
fn the_never_loaded_gauge_is_published_before_the_first_load_attempt() {
    retry::listen_for_logs();
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    // INSIDE the runtime, because `start` spawns — and inside the recorder,
    // because that is what this test reads.
    metrics::with_local_recorder(&recorder, || {
        rt.block_on(async {
            let registry = Registry::start(dead_channel(), Duration::from_secs(3600));
            assert!(
                registry.loaded().is_none(),
                "nothing has loaded yet, and boot was not gated on it"
            );
        });
    });

    let emitted = snapshotter.snapshot().into_vec();
    assert!(!emitted.is_empty(), "the recorder saw no metric at all");
    let value = emitted
        .iter()
        .find(|(key, _, _, _)| key.key().name() == "yadgar_gateway_project_registry_loaded")
        .map(|(_, _, _, value)| match value {
            DebugValue::Gauge(g) => g.into_inner(),
            other => panic!("the registry gauge is a gauge, got {other:?}"),
        });
    assert_eq!(
        value,
        Some(0.0),
        "the gauge must be PRESENT and zero before the first load: absent and zero are the same \
         observation to a scrape"
    );
}

/// A loaded set drops the bare reserved segment and folds case.
#[test]
fn a_loaded_set_drops_the_bare_reserved_segment_it_should_never_have_been_sent() {
    let loaded = Loaded::from_paths(
        ["yadgarhq", "local", "LOCAL", "yadgarhq/docs"]
            .iter()
            .map(|p| (*p).to_string()),
    );
    assert_eq!(loaded.len(), 2, "both spellings of the reserved root go");
    assert!(!loaded.is_empty());
    let at = loaded.at("YADGARHQ", "");
    assert_eq!(at.len(), 1);
    assert_eq!(loaded.row(at[0]).name, "yadgarhq");
    assert!(loaded.at("local", "").is_empty());
}

// ---------------------------------------------------------------------------
// The knobs. ADR-0569: one source, no compiled-in default.
// ---------------------------------------------------------------------------

#[test]
fn the_load_cadence_has_no_compiled_in_default() {
    assert!(matches!(
        poll_from_lookup(|_| None),
        Err(RetryError::Absent)
    ));
    assert!(matches!(
        poll_from_lookup(|_| Some("  ".to_string())),
        Err(RetryError::Empty)
    ));
    assert!(matches!(
        poll_from_lookup(|_| Some("often".to_string())),
        Err(RetryError::Unparsable { .. })
    ));
    assert!(matches!(
        poll_from_lookup(|_| Some("0".to_string())),
        Err(RetryError::Zero)
    ));
    assert_eq!(
        poll_from_lookup(|_| Some("60".to_string())).expect("a cadence parses"),
        Duration::from_secs(60)
    );
}

// ---------------------------------------------------------------------------
// The prose, and the fallback that composes half of it.
// ---------------------------------------------------------------------------

/// The org remediation names the repository WHEN THE DATA IS THERE, and says it
/// could not be named when it is not.
///
/// **THIS ASSERTS THE PURE FUNCTION AND NOTHING ABOUT THE WIRE.** It stays green
/// for a [`remediate::compose`] that passes `None` for the source repository for
/// ever, which is what it did before `PROTO_VERSION` v1.15.0 carried the field —
/// so the two tests below drive `compose` against a SERVED `ProjectService`
/// instead. This one is kept for what it does cover: the branch selection itself,
/// with no transport in the way.
#[test]
fn the_org_remediation_is_composed_from_data_and_degrades_without_it() {
    let composed = remediate::sentence(
        Reason::UnregisteredOrg,
        Some("yadgarhq"),
        Some("yadgarhq/estate"),
        OrgGrants::Counting,
    );
    assert!(
        composed.contains("yadgarhq/estate"),
        "the remediation names the repository whose PR flow governs the namespace: {composed}"
    );

    let degraded = remediate::sentence(
        Reason::UnregisteredOrg,
        Some("yadgarhq"),
        None,
        OrgGrants::Counting,
    );
    assert!(
        degraded.contains("yadgarhq") && degraded.contains("could not be reached"),
        "without the datum the refusal stands and only the prose degrades: {degraded}"
    );
}

// ---------------------------------------------------------------------------
// The same prose, composed OVER THE WIRE.
//
// **WHY A SERVED STUB AND NOT THE PURE FUNCTION.** Every assertion above this
// line either hands `remediate::sentence` its arguments or points the fallback at
// a closed port, so all of them stay green for a `compose` that passes `None` for
// the source repository for ever — which is exactly what it did before
// `PROTO_VERSION` v1.15.0 carried the field. A test that cannot red for the
// mutation "stop reading the answer" is not measuring the wire.
//
// **THE PATTERN IS `http::tests`'s AND THE STUB IS NECESSARILY NEW.** `stub_iam`
// there is private to that module and answers `IamService`, so nothing about it
// is shareable; what is reused is its mechanism — `TcpIncoming::bind` on port 0,
// which takes an ephemeral port and KEEPS the listener so there is no window
// between discovering the port and serving on it.
// ---------------------------------------------------------------------------

/// A `ProjectService` answering `ResolveProject` with one canned response.
///
/// `ListProjects` is refused rather than implemented: the registry these tests
/// classify against is built by `Registry::loaded_with`, so a test that reached
/// the boot load would be asserting something this stub was never built to say.
struct StubProject {
    answer: crate::pb::yadgar::project::v1::ProjectServiceResolveProjectResponse,
    /// The `x-yadgar-request-id` each `ResolveProject` arrived carrying.
    request_ids: Arc<Mutex<Vec<Option<String>>>>,
}

#[tonic::async_trait]
impl crate::pb::yadgar::project::v1::project_service_server::ProjectService for StubProject {
    owned_verbs_unimplemented!();

    async fn resolve_project(
        &self,
        req: tonic::Request<crate::pb::yadgar::project::v1::ProjectServiceResolveProjectRequest>,
    ) -> Result<
        tonic::Response<crate::pb::yadgar::project::v1::ProjectServiceResolveProjectResponse>,
        tonic::Status,
    > {
        let header = req
            .metadata()
            .get(crate::upstream::request_id::HEADER)
            .map(|v| v.to_str().expect("an ASCII header").to_string());
        self.request_ids.lock().unwrap().push(header);
        Ok(tonic::Response::new(self.answer.clone()))
    }

    async fn list_projects(
        &self,
        _: tonic::Request<crate::pb::yadgar::project::v1::ProjectServiceListProjectsRequest>,
    ) -> Result<
        tonic::Response<crate::pb::yadgar::project::v1::ProjectServiceListProjectsResponse>,
        tonic::Status,
    > {
        Err(tonic::Status::unimplemented(
            "this stub answers ResolveProject and nothing else",
        ))
    }

    // proto v1.17.0's seeder-only verb (ADR-0936). This gateway never calls it;
    // `build_server(true)` makes every stub of the trait implement it.
    async fn sync_projects(
        &self,
        _: tonic::Request<crate::pb::yadgar::project::v1::ProjectServiceSyncProjectsRequest>,
    ) -> Result<
        tonic::Response<crate::pb::yadgar::project::v1::ProjectServiceSyncProjectsResponse>,
        tonic::Status,
    > {
        Err(tonic::Status::unimplemented(
            "this stub answers ResolveProject and nothing else",
        ))
    }

    // Retired by ADR-1784 (UNIMPLEMENTED upstream); never reached from here.
    async fn register_private_project(
        &self,
        _: tonic::Request<
            crate::pb::yadgar::project::v1::ProjectServiceRegisterPrivateProjectRequest,
        >,
    ) -> Result<
        tonic::Response<
            crate::pb::yadgar::project::v1::ProjectServiceRegisterPrivateProjectResponse,
        >,
        tonic::Status,
    > {
        Err(tonic::Status::unimplemented(
            "this stub never registers a private project",
        ))
    }
}

/// Serve one `ResolveProject` answer, and return a channel pointed at it.
async fn stub_project(
    answer: crate::pb::yadgar::project::v1::ProjectServiceResolveProjectResponse,
) -> crate::upstream::ProjectUpstream {
    stub_project_recording(answer).await.0
}

/// The same stub, and the request ids its `ResolveProject` calls arrived with.
async fn stub_project_recording(
    answer: crate::pb::yadgar::project::v1::ProjectServiceResolveProjectResponse,
) -> (
    crate::upstream::ProjectUpstream,
    Arc<Mutex<Vec<Option<String>>>>,
) {
    let request_ids = Arc::new(Mutex::new(Vec::new()));
    let served = Arc::clone(&request_ids);
    let incoming = tonic::transport::server::TcpIncoming::bind(
        "127.0.0.1:0".parse().expect("a loopback address"),
    )
    .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                crate::pb::yadgar::project::v1::project_service_server::ProjectServiceServer::new(
                    StubProject {
                        answer,
                        request_ids: served,
                    },
                ),
            )
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    (
        crate::upstream::Upstream::new(channel, std::time::Duration::from_secs(30)),
        request_ids,
    )
}

/// A `ProjectService` that records the `x-yadgar-request-id` each `ListProjects`
/// arrived with and answers two pages per load.
struct ListingProject {
    request_ids: Arc<Mutex<Vec<Option<String>>>>,
}

#[tonic::async_trait]
impl crate::pb::yadgar::project::v1::project_service_server::ProjectService for ListingProject {
    owned_verbs_unimplemented!();

    async fn resolve_project(
        &self,
        _: tonic::Request<crate::pb::yadgar::project::v1::ProjectServiceResolveProjectRequest>,
    ) -> Result<
        tonic::Response<crate::pb::yadgar::project::v1::ProjectServiceResolveProjectResponse>,
        tonic::Status,
    > {
        Err(tonic::Status::unimplemented(
            "this stub answers ListProjects and nothing else",
        ))
    }

    async fn list_projects(
        &self,
        req: tonic::Request<crate::pb::yadgar::project::v1::ProjectServiceListProjectsRequest>,
    ) -> Result<
        tonic::Response<crate::pb::yadgar::project::v1::ProjectServiceListProjectsResponse>,
        tonic::Status,
    > {
        let header = req
            .metadata()
            .get(crate::upstream::request_id::HEADER)
            .map(|v| v.to_str().expect("an ASCII header").to_string());
        self.request_ids.lock().unwrap().push(header);
        // TWO PAGES PER LOAD: the first names a next token, the second ends it.
        let mut answer =
            crate::pb::yadgar::project::v1::ProjectServiceListProjectsResponse::default();
        if req.get_ref().page_token.is_empty() {
            answer.next_page_token = "page-2".to_string();
        }
        Ok(tonic::Response::new(answer))
    }

    async fn sync_projects(
        &self,
        _: tonic::Request<crate::pb::yadgar::project::v1::ProjectServiceSyncProjectsRequest>,
    ) -> Result<
        tonic::Response<crate::pb::yadgar::project::v1::ProjectServiceSyncProjectsResponse>,
        tonic::Status,
    > {
        Err(tonic::Status::unimplemented(
            "this stub answers ListProjects and nothing else",
        ))
    }

    // Retired by ADR-1784 (UNIMPLEMENTED upstream); never reached from here.
    async fn register_private_project(
        &self,
        _: tonic::Request<
            crate::pb::yadgar::project::v1::ProjectServiceRegisterPrivateProjectRequest,
        >,
    ) -> Result<
        tonic::Response<
            crate::pb::yadgar::project::v1::ProjectServiceRegisterPrivateProjectResponse,
        >,
        tonic::Status,
    > {
        Err(tonic::Status::unimplemented(
            "this stub never registers a private project",
        ))
    }
}

/// THE REGISTRY POLL STAMPS ONE FRESH `x-yadgar-request-id` PER LOAD (ledger 1254).
///
/// Every page of one load shares the id, and the next load carries another.
/// The mutations this reds: build the client over the bare channel (no header),
/// mint inside the page loop (pages differ), or mint once outside `run`'s loop
/// (loads share an id).
#[tokio::test]
async fn each_registry_poll_sends_its_own_well_formed_request_id() {
    retry::listen_for_logs();
    let request_ids = Arc::new(Mutex::new(Vec::new()));
    let served = Arc::clone(&request_ids);
    let incoming = tonic::transport::server::TcpIncoming::bind(
        "127.0.0.1:0".parse().expect("a loopback address"),
    )
    .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                crate::pb::yadgar::project::v1::project_service_server::ProjectServiceServer::new(
                    ListingProject {
                        request_ids: served,
                    },
                ),
            )
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();

    let _registry = Registry::start(
        crate::upstream::Upstream::new(channel, std::time::Duration::from_secs(30)),
        Duration::from_millis(20),
    );
    for _ in 0..200 {
        if request_ids.lock().unwrap().len() >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Arrivals are sequential: pages 1 and 2 of load one, then of load two.
    let seen = request_ids.lock().unwrap().clone();
    assert!(seen.len() >= 4, "the stub saw fewer than two full loads");
    for header in &seen[..4] {
        let id = header
            .as_deref()
            .expect("every poll carries x-yadgar-request-id");
        let parsed = uuid::Uuid::parse_str(id).expect("the id is a UUID");
        assert_eq!(parsed.get_version_num(), 7, "the id is a UUIDv7");
    }
    assert_eq!(seen[0], seen[1], "both pages of one load share one id");
    assert_eq!(seen[2], seen[3], "both pages of one load share one id");
    assert_ne!(seen[0], seen[2], "two loads must not share one id");
}

/// One `ResolveProject` answer for the anchor these tests refuse beneath.
///
/// **THE LITERAL IS EXHAUSTIVE ON PURPOSE.** A `..Default::default()` here would
/// absorb the next field the contract grows, silently, in the one fixture whose
/// job is to say what the resolver answered.
fn answered(
    resolved_path: &str,
    source_repo: &str,
) -> crate::pb::yadgar::project::v1::ProjectServiceResolveProjectResponse {
    crate::pb::yadgar::project::v1::ProjectServiceResolveProjectResponse {
        resolved_path: resolved_path.to_string(),
        exact: true,
        via_alias: false,
        status: crate::pb::yadgar::project::v1::ProjectStatus::Active as i32,
        source_repo: source_repo.to_string(),
        id: String::new(),
    }
}

/// THE REMEDIATION NAMES THE REPOSITORY THE SERVED ANSWER CARRIED.
///
/// The mutation this exists to red is "pass `None` for the third argument of
/// `sentence`" — the shape `compose` had while the contract had no field. Every
/// other assertion in this file survives it.
#[tokio::test]
async fn the_served_source_repo_reaches_the_composed_remediation() {
    let project = stub_project(answered("yadgarhq", "yadgarhq/estate")).await;
    let denied = remediate::compose(
        &project,
        Refusal::under_anchor("yadgarhq"),
        "a-request-id",
        OrgGrants::Counting,
    )
    .await;

    assert_eq!(
        denied.reason.token(),
        "PROJECT_UNREGISTERED_ORG",
        "the reason is the one the loaded set decided"
    );
    assert!(
        denied.prose.contains("yadgarhq/estate"),
        "the repository the resolver named must reach the prose: {}",
        denied.prose
    );
    assert!(
        denied.prose.contains("open a pull request against"),
        "and it is the COMPOSED branch that names it, not a coincidental substring: {}",
        denied.prose
    );
}

/// AN EMPTY `source_repo` IS ABSENT, AND THE PROSE DEGRADES RATHER THAN
/// INTERPOLATING NOTHING.
///
/// **THE DEFECT THIS EXISTS TO RED IS A ONE-LINE NAIVE FIX.** `source_repo` is a
/// bare proto3 `string` with no presence bit, so `Some(&answer.source_repo)` takes
/// the COMPOSED branch for a row that has no repository and emits "open a pull
/// request against , which governs this namespace". Both assertions below red for
/// that output: the first because the composed branch never says "could not be
/// reached", the second because the empty interpolation is inside the composed
/// branch's own literal.
///
/// The registry serves this legitimately — `ck_project_class` gives a
/// private-class row `owner_user_id` and never `source_repo` — so this is a
/// normal answer and not a malformed one.
#[tokio::test]
async fn an_empty_served_source_repo_degrades_instead_of_interpolating_nothing() {
    let project = stub_project(answered("yadgarhq", "")).await;
    let denied = remediate::compose(
        &project,
        Refusal::under_anchor("yadgarhq"),
        "a-request-id",
        OrgGrants::Counting,
    )
    .await;

    assert!(
        denied
            .prose
            .contains("the registry could not be reached to name the repository"),
        "an empty source_repo is the ABSENT case, so the degraded sentence is composed: {}",
        denied.prose
    );
    assert!(
        !denied.prose.contains("which governs this namespace"),
        "the composed branch must not be reached with nothing to interpolate: {}",
        denied.prose
    );
    assert!(
        denied.prose.contains("yadgarhq"),
        "the namespace is still named, so the caller knows who to ask: {}",
        denied.prose
    );
}

/// AN EMPTY `resolved_path` IS ABSENT TOO, and the anchor this gateway walked to
/// is what the sentence names.
///
/// The field one along from the one this change is about, and a bare proto3
/// `string` for the same reason. Without the same reading, `Some("")` reaches
/// `sentence` as the namespace and composes "The namespace  is registered" — the
/// identical empty interpolation, in the branch meant to be the safe one.
#[tokio::test]
async fn an_empty_served_resolved_path_falls_back_to_the_walked_anchor() {
    let project = stub_project(answered("", "")).await;
    let denied = remediate::compose(
        &project,
        Refusal::under_anchor("yadgarhq"),
        "a-request-id",
        OrgGrants::Counting,
    )
    .await;

    assert!(
        denied
            .prose
            .contains("The namespace yadgarhq is registered"),
        "an empty resolved_path falls back to the anchor rather than being interpolated: {}",
        denied.prose
    );
}

/// THE FALLBACK `ResolveProject` CARRIES THE CALL'S REQUEST ID (D67, ledger
/// 1248), threaded from `Validator::check` through to the dial.
///
/// **`project` DOES NOT READ THE HEADER TODAY** — it reads `request_id` only out
/// of a `Scope`, and `ResolveProject` carries none. The gateway sends it anyway,
/// so the hop is joinable the day `project` reads it, with no change here.
#[tokio::test]
async fn an_enforced_refusal_dials_resolve_project_carrying_the_request_id() {
    let (project, request_ids) =
        stub_project_recording(answered("yadgarhq", "yadgarhq/estate")).await;
    let answer = Validator::new(estate(), project)
        .check(
            "yadgarhq/gateway",
            Access::Write,
            MAX,
            &[],
            "the-id-on-this-call",
        )
        .await;

    assert!(
        answer.is_err(),
        "the anchored refusal is the one that dials"
    );
    assert_eq!(
        *request_ids.lock().unwrap(),
        vec![Some("the-id-on-this-call".to_string())],
        "exactly one ResolveProject, carrying the id `check` was handed"
    );
}

// ---------------------------------------------------------------------------
// ADR-0941: an archived project refuses writes; reads still answer.
//
// **THE REFUSAL FOLLOWS THE MODE, LIKE EVERY OTHER CLASS.** Counted and served
// under `counting`, answered under `enforcing` — so the stage-5 gate reads an
// archived write the way it reads any other would-be refusal. That is a
// judgement recorded in the PR, not a ruling ADR-0941 makes: its consequences
// say "confirm with Max".

/// PX6 criterion 4 over the wire: the org refusal names the repository the
/// anchor row declares (`yadgarhq/argocd`).
#[tokio::test]
async fn the_org_refusal_names_the_declaring_repository() {
    let project = stub_project(answered("yadgarhq", "yadgarhq/argocd")).await;
    let denied = Validator::new(estate(), project)
        .resolve("yadgarhq/never-registered", Access::Read, MAX, &[], "r")
        .await
        .expect_err("refused");
    assert_eq!(denied.reason.token(), "PROJECT_UNREGISTERED_ORG");
    assert!(denied.prose.contains("yadgarhq/argocd"), "{}", denied.prose);
}

/// The personal refusal is composed from the claim alone: it dials nothing.
#[tokio::test]
async fn the_personal_refusal_dials_nothing() {
    let (project, request_ids) = stub_project_recording(answered("x", "y")).await;
    let answer = Validator::new(estate(), project)
        .resolve("torvalds/linux", Access::Read, U2, &[], "r")
        .await;
    assert_eq!(reason(answer), "PROJECT_UNREGISTERED_PERSONAL");
    assert!(request_ids.lock().unwrap().is_empty());
}

/// ADR-1019 on the `project` path: each call STATES its deadline.
mod deadline;

/// Team grants on org rows (`plans/team-access.md` stage 8): reds 1-17 that
/// `check` alone decides.
mod grants;

/// The first load retries on a short doubling schedule, then settles on the
/// poll (ledger 1668).
mod retry;

/// A failed poll's log line names the id the poll sent (yaadgaar 275).
mod poll_failure;

/// A load that started earlier never replaces one that started later.
mod install_order;

/// `install` publishes the registry gauges (yaadgaar 1090).
mod gauges;

/// One ORG wire row with a status and aliases, for the poll tests.
fn row(path: &str, status: ProjectStatus, aliases: &[&str]) -> RegisteredPath {
    RegisteredPath {
        aliases: aliases.iter().map(|a| (*a).to_string()).collect(),
        status: status as i32,
        ..org(path)
    }
}

/// P15 (ADR-1818): every arm of the kind-to-class mapping, as literals.
/// ORG -> ORG; PRIVATE and LOCAL -> OWNED; UNSPECIFIED or a kind this build
/// does not know -> UNSPECIFIED.
#[test]
fn each_class_maps_onto_its_scope_project_class() {
    use crate::pb::yadgar::common::v1::ScopeProjectClass as S;
    for (class, want) in [
        (Class::Org, S::Org),
        (Class::Private, S::Owned),
        (Class::Local, S::Owned),
        (Class::Unspecified, S::Unspecified),
    ] {
        assert_eq!(class.project_class(), want, "{class:?}");
    }
}

/// The stamp carries the RESOLVED row's class, for a write and a read, and a
/// soft landing carries the ancestor's.
#[test]
fn a_stamp_carries_the_resolved_rows_class() {
    use crate::pb::yadgar::common::v1::ScopeProjectClass as S;
    for (claimed, want) in [
        ("yadgarhq/docs", S::Org),
        ("yadgarhq/docs/sub/dir", S::Org),
        ("maxagahi/nix", S::Owned),
        ("local/notes", S::Owned),
    ] {
        for access in [Access::Write, Access::Read] {
            let stamp = resolved(estate(), access, MAX, claimed).expect("resolves");
            assert_eq!(stamp.class, want, "{claimed} {access:?}");
        }
    }
}

/// The class comes from `RegisteredPath.kind` and NOT from the owner. An ORG
/// row that carries a non-empty `owner_user_id` is invalid data
/// (`ck_project_class` keeps the owner on PRIVATE and LOCAL rows only), but a
/// mapping that read the owner (empty gives ORG, else OWNED) would stamp it
/// OWNED. Pinned so that mutant dies.
#[test]
fn an_org_row_with_an_owner_still_stamps_org() {
    use crate::pb::yadgar::common::v1::ScopeProjectClass as S;
    let registry = Registry::loaded_from(vec![
        org("acme"),
        owned("acme/owned-org", ProjectKind::Org, MAX, "owned-org"),
    ]);
    for access in [Access::Write, Access::Read] {
        let stamp = resolved(registry.clone(), access, MAX, "acme/owned-org").expect("resolves");
        assert_eq!(stamp.class, S::Org, "{access:?}");
    }
}

/// A row whose kind is UNSPECIFIED, or a number this build does not know, is
/// refused, so no Scope is stamped from it and no class is guessed for it. The
/// row is nobody's candidate (yaadgaar 1482), so the claim lands on the seeded
/// root's anchor and is refused as an unregistered org name.
#[test]
fn a_row_of_no_known_kind_stamps_nothing() {
    for kind in [0, 99] {
        let mut row = org("acme/odd");
        row.kind = kind;
        let registry = Registry::loaded_from(vec![org("acme"), row]);
        let answer = resolved(registry, Access::Write, MAX, "acme/odd");
        assert_eq!(reason(answer), "PROJECT_UNREGISTERED_ORG", "kind {kind}");
    }
}
