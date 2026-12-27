//! How the memory and wiki answers show tags, visibilities and times.
//!
//! Moved here from `memory/view.rs` by wiki W6, with no change of behaviour,
//! so both modules' answers name a tag by the same rule.
//!
//! **TAGS ARE NAMES WHERE THE MODULE SENT THEM.** A record stores tag ids
//! (ADR-1796), and each read answer carries `tag_rows`, one row per id plus
//! each ALIAS row's target (ADR-1799). An id is shown as its row's name, or as
//! its alias target's name; an id with no row is shown as the id. A read fails
//! open (MO18, ADR-1800): when the module could not reach `tag`, `tag_rows` is
//! empty, the ids are shown as ids, and `warnings` says why.

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::pb::yadgar::common::v1::Visibility;
use crate::pb::yadgar::tag::v1::{ResolvedTag, Tag, TagStatus};

/// An enum's own name, lowercased, its prefix stripped.
fn tag_status(status: i32) -> String {
    TagStatus::try_from(status)
        .map(|s| {
            s.as_str_name()
                .trim_start_matches("TAG_STATUS_")
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|_| "unspecified".into())
}

pub(super) fn visibility(v: i32) -> String {
    Visibility::try_from(v)
        .map(|s| {
            s.as_str_name()
                .trim_start_matches("VISIBILITY_")
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|_| "unspecified".into())
}

pub(super) fn time(t: Option<prost_types::Timestamp>) -> Value {
    t.map_or(Value::Null, |t| Value::String(t.to_string()))
}

/// Each tag of a write as the module resolved it, with its status. A tag name
/// new to the vocabulary comes back `proposed`.
pub(super) fn resolved(tags: &[ResolvedTag]) -> Vec<Value> {
    tags.iter()
        .map(|t| {
            json!({
                "submitted": t.submitted,
                "canonical": t.canonical,
                "status": tag_status(t.status),
                "substituted": t.substituted,
                "id": t.id,
            })
        })
        .collect()
}

/// Tag ids to names, from the `tag_rows` one answer carried.
pub(super) struct Names(HashMap<String, Tag>);

impl Names {
    pub(super) fn of(rows: Vec<Tag>) -> Self {
        Self(
            rows.into_iter()
                .map(|t| (t.meta.as_ref().map(|m| m.id.clone()).unwrap_or_default(), t))
                .collect(),
        )
    }

    /// The name an id is read as: an ALIAS row is followed to its target once.
    fn name(&self, id: &str) -> String {
        let Some(row) = self.0.get(id) else {
            return id.to_string();
        };
        if row.status == TagStatus::Alias as i32 {
            if let Some(target) = self.0.get(&row.canonical_urn) {
                return target.name.clone();
            }
        }
        row.name.clone()
    }

    pub(super) fn names(&self, ids: &[String]) -> Vec<String> {
        ids.iter().map(|id| self.name(id)).collect()
    }
}

/// Add `warnings` to an answer when the module sent any.
pub(super) fn warned(mut content: Value, warnings: Vec<String>) -> Value {
    if !warnings.is_empty() {
        content["warnings"] = warnings.into();
    }
    content
}
