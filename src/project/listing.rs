//! The per-user project listing behind the `list_projects` tool (ADR-0962
//! ruling 8, ADR-0963 (8), `plans/team-access.md` §8).
//!
//! **A VIEW COMPUTED PER CALL, NOT A FILTER ON THE LOAD.** The load stays
//! unfiltered (`registry.rs`); this reads it with the caller's attested user
//! and teams, and answers only the rows the caller may reach:
//!
//! - every org row where the effective level is non-empty, with that level;
//! - every owned (PRIVATE or LOCAL) row whose stored owner is the caller, as
//!   `owner`, with `kind` `private` or `local`.
//!
//! **THE GRANT RULE APPLIES EVEN WHILE `orgGrants` IS `counting`.** This is a
//! new surface and it refuses nothing, so it brings no surprise refusal; it
//! only hides what the caller cannot reach.

use super::grants::GrantIndex;
use super::registry::{Class, Row};

/// One entry the caller may reach.
///
/// **EXACTLY FIVE FIELDS (PX6):** `name`, `id`, `status`, `kind`, `access`.
/// `kind` is `root` or `project` for an org row, `private` or `local` for an
/// owned one. `name` is the caller's label for the row; `id` is its URN.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Listed {
    pub name: String,
    pub id: String,
    pub status: &'static str,
    pub kind: &'static str,
    pub access: &'static str,
}

/// The rows `user_id` (with `team_ids`) may reach, sorted by folded name, then
/// id, so a page boundary is stable.
pub(super) fn list(
    rows: &[Row],
    grants: &GrantIndex,
    user_id: &str,
    team_ids: &[String],
) -> Vec<Listed> {
    let mut out: Vec<(String, Listed)> = rows
        .iter()
        .filter_map(|row| {
            let (kind, access) = match row.class {
                Class::Org => {
                    let level = grants.effective(&row.name, team_ids)?.token();
                    let kind = if row.name.contains('/') {
                        "project"
                    } else {
                        "root"
                    };
                    (kind, level)
                }
                Class::Private | Class::Local => {
                    row.owned_by(user_id).then_some(())?;
                    (row.class.owned_token()?, "owner")
                }
                // ADMITS NOBODY, so it is listed to nobody.
                Class::Unspecified => return None,
            };
            let status = if row.archived { "archived" } else { "active" };
            Some((
                row.name.to_ascii_lowercase(),
                Listed {
                    name: row.name.clone(),
                    id: row.id.clone(),
                    status,
                    kind,
                    access,
                },
            ))
        })
        .collect();
    out.sort_by(|a, b| (&a.0, &a.1.id).cmp(&(&b.0, &b.1.id)));
    out.into_iter().map(|(_, l)| l).collect()
}
