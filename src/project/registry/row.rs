//! One loaded row, and its class read from `RegisteredPath.kind`.
//!
//! Split out of [`super`] for the file-size ceiling.

use crate::pb::yadgar::common::v1::ScopeProjectClass;
use crate::pb::yadgar::project::v1::{ProjectKind, ProjectStatus, RegisteredPath};

/// The class of a row, read from `RegisteredPath.kind` and NEVER from the
/// `local/` prefix (ADR-1781: a PRIVATE row is named like a repository).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Written by the seeder; reached through team grants (ADR-0962).
    Org,
    /// Owned, named like a repository (`maxagahi/nix`).
    Private,
    /// Owned, named `local/<segment>`.
    Local,
    /// `PROJECT_KIND_UNSPECIFIED`, or a value this build does not know. It
    /// ADMITS NO CALLER: no owner match, no grant (proto v2.0.0, fail closed).
    Unspecified,
}

impl Class {
    fn of(kind: i32) -> Self {
        match ProjectKind::try_from(kind) {
            Ok(ProjectKind::Org) => Self::Org,
            Ok(ProjectKind::Private) => Self::Private,
            Ok(ProjectKind::Local) => Self::Local,
            Ok(ProjectKind::Unspecified) | Err(_) => Self::Unspecified,
        }
    }

    /// The class `Scope.project_class` carries for a row of this class
    /// (ADR-1818, the mapping on `common.proto`'s `ScopeProjectClass`).
    ///
    /// Read from `RegisteredPath.kind` through `Class::of` and from nothing
    /// else: never from the name, `source_repo` or the owner.
    pub fn project_class(self) -> ScopeProjectClass {
        match self {
            Self::Org => ScopeProjectClass::Org,
            Self::Private | Self::Local => ScopeProjectClass::Owned,
            Self::Unspecified => ScopeProjectClass::Unspecified,
        }
    }

    /// Whether the row belongs to one user (PRIVATE or LOCAL).
    pub fn owned(self) -> bool {
        matches!(self, Self::Private | Self::Local)
    }

    /// The `kind` a listing and a route answer: `private` or `local` for an
    /// owned row. Org rows are listed as `root` or `project` by
    /// [`super::super::listing`].
    pub fn owned_token(self) -> Option<&'static str> {
        match self {
            Self::Private => Some("private"),
            Self::Local => Some("local"),
            Self::Org | Self::Unspecified => None,
        }
    }
}

/// One loaded ROW, as resolution, the listing and the routes read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The project URN, `yadgar:project:<uuid>`: what the gateway stamps.
    pub id: String,
    /// The row's live name, as the tier answered it.
    pub name: String,
    pub archived: bool,
    /// The stored owner: non-empty only on an owned row whose owner loaded.
    pub owner: String,
    pub class: Class,
    /// `Project.meta.version`, sent as `expect_version` on rename, archive and
    /// unarchive.
    pub version: u64,
}

impl Row {
    pub(super) fn from_registered(row: &RegisteredPath) -> Self {
        Self {
            id: row.id.clone(),
            name: row.path.clone(),
            archived: is_archived(row.status),
            owner: row.owner_user_id.clone(),
            class: Class::of(row.kind),
            version: row.version,
        }
    }

    /// Whether this row is in `user_id`'s candidate set: every org row, the
    /// caller's own owned rows. An UNSPECIFIED row is nobody's candidate
    /// (yaadgaar 1482, ADR-1898): it admits no caller, so letting it take part
    /// in name matching only made another user's bad row change this caller's
    /// answer (PROJECT_AMBIGUOUS on their own row) or disclose that it exists.
    ///
    /// EXACT BYTES for the owner, and a non-empty owner only: an owned row
    /// whose owner did not load matches nobody, and a caller who sent no user
    /// cannot match it.
    pub fn candidate_for(&self, user_id: &str) -> bool {
        match self.class {
            Class::Org => true,
            Class::Private | Class::Local => self.owned_by(user_id),
            Class::Unspecified => false,
        }
    }

    /// Whether `user_id` owns this row.
    pub fn owned_by(&self, user_id: &str) -> bool {
        self.class.owned() && !self.owner.is_empty() && self.owner == user_id
    }

    /// Whether the load left this row reachable by nobody it should reach: an
    /// owned row with no owner, or an UNSPECIFIED row that carries an owner.
    pub(super) fn ownerless(&self) -> bool {
        match self.class {
            Class::Private | Class::Local => self.owner.is_empty(),
            Class::Unspecified => !self.owner.is_empty(),
            Class::Org => false,
        }
    }
}

/// Whether a wire status is ARCHIVED.
///
/// **ONLY `PROJECT_STATUS_ARCHIVED` IS.** `UNSPECIFIED` is what a tier that
/// predates the field sends for every row; reading it as archived would refuse
/// every write in the estate.
fn is_archived(status: i32) -> bool {
    status == ProjectStatus::Archived as i32
}
