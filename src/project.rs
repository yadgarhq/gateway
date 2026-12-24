//! The claimed project name, resolved to a project ID for one caller
//! (ADR-1781, ADR-1784, ADR-1785; plans/projects-refactor-2026-12-22.md).
//!
//! `attest` says of `project_id`: "CLAIMED, and legitimately so". The claim is
//! a NAME — a per-caller label such as `maxagahi/nix`, `group/sub/repo` or
//! `local/notes`. Every store keeps the project's ID (R1), so this module turns
//! the name into the id of a row the caller may reach, or refuses the call.
//! No code path forwards a raw claim downstream.
//!
//! **ALWAYS ENFORCED (OQ2).** Counting mode is gone: a name that resolves to
//! nothing cannot be stored by anybody, so every refusal is answered.
//!
//! **THE CANDIDATE SET IS PER CALLER.** Every org row plus the caller's own
//! private and local rows ([`registry::Row::candidate_for`]). Other users' rows
//! are never candidates, so another user's project names stay undisclosed and
//! the caller is told to create its own (`PROJECT_UNREGISTERED_PERSONAL`).
//!
//! **A READ COVERS A SET OF IDS (OQ1).** The resolved row's id plus the id of
//! every row under its name that the caller could read directly
//! ([`member::read_set`]). A write targets the resolved id only.
//!
//! **TWO OBSERVABLES.** [`REFUSALS`] counts refusals by reason; [`RESOLUTIONS`]
//! counts resolutions by whether the claim had a row of its own.

mod account;
mod classify;
mod create;
mod grants;
mod listing;
mod member;
mod poll;
mod refusal;
mod registry;
mod remediate;
mod retry;

pub use account::{account_segment, is_canonical_user_id};
pub use classify::{classify, is_well_formed, Outcome};
pub use create::{ChangeError, Changed, Kind as CreateKind, OwnedVerb};
pub use grants::{
    Level, OrgGrants, OrgGrantsError, Shadow, GRANT_SHADOW, ORG_GRANTS,
    ORG_ROWS_WITHOUT_EFFECTIVE_GRANT,
};
pub use listing::Listed;
pub use poll::{poll_from_env, poll_from_lookup, RetryError, POLL};
pub use refusal::{Denied, Reason, Refusal};
pub use registry::{Class, Loaded, Registry, Row, LOADED, PRIVATE_WITHOUT_OWNER};

/// Every refusal, by reason.
pub const REFUSALS: &str = "yadgar_gateway_project_refusal_total";

/// Every successful resolution, by whether the claim had a row of its own:
/// `outcome` is `exact` or `ancestor` (D52's soft landing).
pub const RESOLUTIONS: &str = "yadgar_gateway_project_resolution_total";

/// Whether a call reads or writes, as far as ADR-0941 and OQ1 are concerned.
///
/// **THE DEFAULT IS `Write`**, because forgetting must not let a write into an
/// archived project, nor widen a write to a set of ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Access {
    Read,
    #[default]
    Write,
}

/// What a resolution stamps on the call.
///
/// `id` replaces the claim in `Scope.project_id`. `name` is the row's live
/// name, which is what the caller is shown (never the id). `exact` is false on
/// a soft landing. `reach` is the read set, each id with its name, the resolved
/// row first: it fills `Scope.project_ids` on a read, and names a descendant's
/// rows in a tool result. `class` is the resolved row's class: it fills
/// `Scope.project_class` (ADR-1818).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub id: String,
    pub name: String,
    pub exact: bool,
    pub reach: Vec<(String, String)>,
    pub class: crate::pb::yadgar::common::v1::ScopeProjectClass,
}

impl Stamp {
    /// The ids `Scope.project_ids` carries for this access: the read set for a
    /// read, nothing for a write (a write targets `project_id` only).
    pub fn project_ids(&self, access: Access) -> Vec<String> {
        match access {
            Access::Read => self.reach.iter().map(|(id, _)| id.clone()).collect(),
            Access::Write => Vec::new(),
        }
    }
}

/// The registry, the org-grant knob, and the channel to `project`.
///
/// Held on [`crate::http::AppState`]: the loaded set is process state.
pub struct Validator {
    registry: Registry,
    /// Whether an org-row grant miss is refused or only shadow-counted.
    org_grants: OrgGrants,
    /// The `project` logic tier: the fallback rpc on the refusal path, and the
    /// four owned-row verbs ([`create`]).
    project: crate::upstream::ProjectUpstream,
}

impl Validator {
    pub fn new(registry: Registry, project: crate::upstream::ProjectUpstream) -> Self {
        Self {
            registry,
            org_grants: OrgGrants::default(),
            project,
        }
    }

    /// This validator with the `orgGrants` knob set (ADR-0963 (4)). Without it
    /// a validator judges as the shipped chart does: `counting`.
    #[must_use]
    pub fn with_org_grants(self, org_grants: OrgGrants) -> Self {
        Self { org_grants, ..self }
    }

    pub fn org_grants(&self) -> OrgGrants {
        self.org_grants
    }

    /// The rows the caller may reach (`list_projects`, §8), or `None` while
    /// the registry has never loaded.
    pub fn listing(&self, user_id: &str, team_ids: &[String]) -> Option<Vec<Listed>> {
        Some(self.registry.loaded()?.listing(user_id, team_ids))
    }

    /// The caller's name for a project id: the row's live name, or the id
    /// itself when this replica's load holds no such row.
    pub fn name_of(&self, id: &str) -> String {
        self.registry
            .loaded()
            .and_then(|l| l.name_of(id).map(str::to_string))
            .unwrap_or_else(|| id.to_string())
    }

    /// [`Self::resolve`], discarding the stamp.
    ///
    /// # Errors
    ///
    /// As [`Self::resolve`].
    pub async fn check(
        &self,
        claimed: &str,
        access: Access,
        user_id: &str,
        team_ids: &[String],
        request_id: &str,
    ) -> Result<(), Denied> {
        let resolved = self.resolve(claimed, access, user_id, team_ids, request_id);
        resolved.await.map(drop)
    }

    /// Resolve one claimed name for one caller, count the outcome, and answer
    /// the stamp or the refusal.
    ///
    /// Every path increments exactly one series. `user_id` is the attested
    /// caller (the owner an owned row is matched against); `team_ids` are its
    /// teams from iam only; `request_id` is carried to `project` if a refusal
    /// dials it (ledger 1248).
    ///
    /// # Errors
    ///
    /// Once per refusal class.
    pub async fn resolve(
        &self,
        claimed: &str,
        access: Access,
        user_id: &str,
        team_ids: &[String],
        request_id: &str,
    ) -> Result<Stamp, Denied> {
        let Some(loaded) = self.registry.loaded() else {
            return Err(self
                .refuse(Refusal::bare(Reason::RegistryUnavailable), request_id)
                .await);
        };
        let (at, exact) = match classify(&loaded, claimed, user_id) {
            Outcome::Resolved { at, exact } => (at, exact),
            Outcome::Refused(refusal) => return Err(self.refuse(refusal, request_id).await),
        };
        let row = loaded.row(at);
        let org = || self.org_gate(&loaded, row, access, team_ids);
        match member::verdict(row, exact, access, org) {
            member::Verdict::Refuse(reason) => {
                Err(self.refuse(Refusal::bare(reason), request_id).await)
            }
            member::Verdict::Resolution { exact } => {
                metrics::counter!(
                    RESOLUTIONS,
                    "outcome" => if exact { "exact" } else { "ancestor" },
                )
                .increment(1);
                let readable = |child: &Row| self.org_readable(&loaded, child, team_ids);
                Ok(Stamp {
                    id: row.id.clone(),
                    name: row.name.clone(),
                    exact,
                    reach: member::read_set(&loaded, at, user_id, readable),
                    class: row.class.project_class(),
                })
            }
        }
    }

    /// Whether a descendant org row enters a read set: the caller could read
    /// it if claimed directly. Under `counting` every org row is readable.
    fn org_readable(&self, loaded: &Loaded, row: &Row, team_ids: &[String]) -> bool {
        match self.org_grants {
            OrgGrants::Counting => true,
            OrgGrants::Enforcing => loaded.effective(&row.name, team_ids).is_some(),
        }
    }

    /// The grant step on an ORG row (§3 steps 1-2), as this knob judges it.
    ///
    /// Under `enforcing` the miss is a refusal reason. Under `counting` it is
    /// one [`GRANT_SHADOW`] increment and no reason.
    fn org_gate(
        &self,
        loaded: &Loaded,
        row: &Row,
        access: Access,
        team_ids: &[String],
    ) -> Option<Reason> {
        let shadow = match loaded.effective(&row.name, team_ids) {
            None => Shadow::NoGrant,
            Some(Level::Read) if access == Access::Write => Shadow::ReadOnly,
            Some(_) => return None,
        };
        match self.org_grants {
            OrgGrants::Enforcing => Some(match shadow {
                Shadow::NoGrant => Reason::NotMember,
                Shadow::ReadOnly => Reason::ReadOnly,
            }),
            OrgGrants::Counting => {
                metrics::counter!(GRANT_SHADOW, "verdict" => shadow.token()).increment(1);
                None
            }
        }
    }

    /// Count one refusal and compose what the caller is told.
    async fn refuse(&self, refusal: Refusal, request_id: &str) -> Denied {
        metrics::counter!(REFUSALS, "reason" => refusal.reason.token()).increment(1);
        remediate::compose(&self.project, refusal, request_id, self.org_grants).await
    }
}

#[cfg(test)]
mod tests;
