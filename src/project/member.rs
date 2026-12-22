//! Who may reach a resolved row, and which ids a read reaches beneath it
//! (ADR-0947, ADR-0962, ADR-1781, ADR-1785 OQ1).
//!
//! Split out of [`super`] for the file-size ceiling. [`super::classify`] decides
//! WHICH row a claim lands on; this decides whether the CALLER may reach it,
//! and, for a read, the set of ids the read covers.
//!
//! **THE CLASS IS `RegisteredPath.kind`.** An owned row in the caller's
//! candidate set is the caller's own ([`super::registry::Row::candidate_for`]),
//! so it is admitted. An org row is admitted by its team grants (the `org`
//! hook). An UNSPECIFIED row admits nobody.
//!
//! **NO SUBTREE-OWNER RULE.** Before ADR-1781 a read reached every row beneath
//! the claimed path in task-db, so a foreign private row beneath the caller's
//! own had to refuse the call. A read now reaches an explicit SET OF IDS
//! ([`read_set`]), and another user's rows are never candidates, so they never
//! enter it.

use super::registry::{Class, Loaded, Row};
use super::{Access, Reason};

/// What one resolved claim comes to, before anything is counted.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Served as a resolution; `exact` is the `outcome` label.
    Resolution { exact: bool },
    /// Counted under this reason and answered.
    Refuse(Reason),
}

/// Decide one resolved claim for one caller.
///
/// **ORDER (ADR-0963 (2)):** the class first (UNSPECIFIED admits nobody), then
/// the grant step on an org row, then archived. A caller with no grant learns
/// nothing about archive state.
pub(super) fn verdict(
    row: &Row,
    exact: bool,
    access: Access,
    org: impl FnOnce() -> Option<Reason>,
) -> Verdict {
    match row.class {
        Class::Unspecified => return Verdict::Refuse(Reason::NotMember),
        Class::Org => {
            if let Some(reason) = org() {
                return Verdict::Refuse(reason);
            }
        }
        // In the candidate set only when the caller owns it.
        Class::Private | Class::Local => {}
    }
    if row.archived && access == Access::Write {
        return Verdict::Refuse(Reason::Archived);
    }
    Verdict::Resolution { exact }
}

/// The ids a read on the row at `at` covers, each with its name: the row
/// itself first, then every candidate row whose LIVE name lies beneath it that
/// the caller could read if it claimed that row directly (OQ1).
///
/// - Owned rows: the caller's own only (candidates).
/// - Org rows: whoever `org_readable` admits — a grant under `orgGrants:
///   enforcing`, every org row under `counting`.
/// - Archived rows are included: their reads answer (ADR-0941).
/// - Anchors cannot lie beneath a row, and UNSPECIFIED rows admit nobody.
pub(super) fn read_set(
    loaded: &Loaded,
    at: usize,
    user_id: &str,
    org_readable: impl Fn(&Row) -> bool,
) -> Vec<(String, String)> {
    let row = loaded.row(at);
    let mut out = vec![(row.id.clone(), row.name.clone())];
    for below in loaded.beneath(&row.name) {
        let child = loaded.row(below);
        let readable = match child.class {
            Class::Org => org_readable(child),
            Class::Private | Class::Local => child.owned_by(user_id),
            Class::Unspecified => false,
        };
        if readable && !out.iter().any(|(id, _)| *id == child.id) {
            out.push((child.id.clone(), child.name.clone()));
        }
    }
    out
}
