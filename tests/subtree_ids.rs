//! The read set (ADR-1785 OQ1) through the public validator: a read on a name
//! covers the resolved project's id and the id of every project under that
//! name the caller could read if it claimed it directly; a write covers the
//! resolved id only.
//!
//! **THE DESCENDANT RULE IS "COULD READ IT DIRECTLY".** For an org row under
//! `orgGrants: enforcing` that is an effective grant, and grants INHERIT down
//! the tree (ADR-0962): a grant on the parent reaches every org row beneath
//! it. So an org descendant of a readable org parent is always readable; what
//! stays out is another user's row, an UNSPECIFIED row, and a sibling that only
//! shares a prefix.

use yadgar_gateway::pb::yadgar::project::v1::{
    DeclaredGrant, GrantLevel, ProjectKind, ProjectStatus, RegisteredPath,
};
use yadgar_gateway::project::{Access, OrgGrants, Registry, Stamp, Validator};

const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";
const U2: &str = "yadgar:user:0192f0a0-0000-7000-9000-000000000b0b";
const TEAM: &str = "yadgar:team:docs-writers";

fn wire(name: &str, kind: ProjectKind, owner: &str) -> RegisteredPath {
    RegisteredPath {
        id: format!("yadgar:project:{name}"),
        path: name.to_string(),
        status: ProjectStatus::Active as i32,
        owner_user_id: owner.to_string(),
        kind: kind as i32,
        ..RegisteredPath::default()
    }
}

fn granted(mut row: RegisteredPath) -> RegisteredPath {
    row.grants = vec![DeclaredGrant {
        team_id: TEAM.to_string(),
        level: GrantLevel::ReadWrite as i32,
    }];
    row
}

fn nowhere() -> yadgar_gateway::upstream::ProjectUpstream {
    yadgar_gateway::upstream::Upstream::new(
        tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
        std::time::Duration::from_secs(30),
    )
}

async fn resolve(
    rows: Vec<RegisteredPath>,
    knob: OrgGrants,
    access: Access,
    user: &str,
    claim: &str,
) -> Stamp {
    Validator::new(Registry::loaded_from(rows), nowhere())
        .with_org_grants(knob)
        .resolve(claim, access, user, &[TEAM.to_string()], "subtree")
        .await
        .unwrap_or_else(|d| panic!("{claim}: {d}"))
}

fn ids(stamp: &Stamp, access: Access) -> Vec<String> {
    stamp.project_ids(access)
}

/// PX6 criterion 8: Max's own parent and child, and not u2's child.
#[tokio::test]
async fn an_own_parent_covers_own_children_and_never_another_users() {
    let rows = vec![
        wire("group/sub", ProjectKind::Private, MAX),
        wire("group/sub/repo", ProjectKind::Private, MAX),
        wire("group/sub/other", ProjectKind::Private, U2),
    ];
    let stamp = resolve(rows, OrgGrants::Enforcing, Access::Read, MAX, "group/sub").await;
    assert_eq!(
        ids(&stamp, Access::Read),
        ["yadgar:project:group/sub", "yadgar:project:group/sub/repo"]
    );
}

/// PX6 criterion 7, as the rule reads under ADR-0962 inheritance: the
/// granted parent and its granted child are in the set; an UNSPECIFIED row and
/// a prefix-sharing sibling are not; an archived child is (its reads answer).
#[tokio::test]
async fn an_org_parent_covers_readable_org_descendants_only() {
    let mut archived = wire("yadgarhq/docs/old", ProjectKind::Org, "");
    archived.status = ProjectStatus::Archived as i32;
    let rows = vec![
        wire("yadgarhq", ProjectKind::Org, ""),
        granted(wire("yadgarhq/docs", ProjectKind::Org, "")),
        granted(wire("yadgarhq/docs/a", ProjectKind::Org, "")),
        wire("yadgarhq/docs/b", ProjectKind::Unspecified, ""),
        archived,
        wire("yadgarhq/docs-sibling", ProjectKind::Org, ""),
    ];
    let stamp = resolve(
        rows,
        OrgGrants::Enforcing,
        Access::Read,
        MAX,
        "yadgarhq/docs",
    )
    .await;
    assert_eq!(
        ids(&stamp, Access::Read),
        [
            "yadgar:project:yadgarhq/docs",
            "yadgar:project:yadgarhq/docs/a",
            "yadgar:project:yadgarhq/docs/old",
        ]
    );
}

/// Under enforcing, an org descendant with no effective grant stays out. It can
/// only exist beside a parent the caller reaches by another route: an own row.
#[tokio::test]
async fn an_ungranted_org_descendant_stays_out_under_enforcing_and_enters_under_counting() {
    let rows = || {
        vec![
            wire("lab/mine", ProjectKind::Private, MAX),
            wire("lab/mine/shared", ProjectKind::Org, ""),
            granted(wire("lab/mine/team", ProjectKind::Org, "")),
        ]
    };
    let enforcing = resolve(rows(), OrgGrants::Enforcing, Access::Read, MAX, "lab/mine").await;
    assert_eq!(
        ids(&enforcing, Access::Read),
        ["yadgar:project:lab/mine", "yadgar:project:lab/mine/team"]
    );
    let counting = resolve(rows(), OrgGrants::Counting, Access::Read, MAX, "lab/mine").await;
    assert_eq!(
        ids(&counting, Access::Read),
        [
            "yadgar:project:lab/mine",
            "yadgar:project:lab/mine/shared",
            "yadgar:project:lab/mine/team",
        ]
    );
}

/// PX6 criterion 9: a write targets the resolved id; its set is empty.
#[tokio::test]
async fn a_write_covers_the_resolved_id_only() {
    let rows = vec![
        granted(wire("yadgarhq/docs", ProjectKind::Org, "")),
        granted(wire("yadgarhq/docs/a", ProjectKind::Org, "")),
    ];
    let stamp = resolve(
        rows,
        OrgGrants::Enforcing,
        Access::Write,
        MAX,
        "yadgarhq/docs",
    )
    .await;
    assert_eq!(stamp.id, "yadgar:project:yadgarhq/docs");
    assert!(ids(&stamp, Access::Write).is_empty());
}
