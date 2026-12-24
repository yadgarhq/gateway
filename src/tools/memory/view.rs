//! A memory as a CLIENT sees it, and the answers the memory tools give.
//!
//! Built by hand rather than serialised from the generated types, for
//! [`super::super::TaskView`]'s reason: the generated structs carry wire shapes
//! (`Option` around every message, enums as `i32`).
//!
//! **TAGS ARE NAMES WHERE THE MODULE SENT THEM.** A record stores tag ids
//! (ADR-1796), and each read answer carries `tag_rows`, one row per id plus each
//! ALIAS row's target (ADR-1799). An id is shown as its row's name, or as its
//! alias target's name; an id with no row is shown as the id. The read fails
//! open (MO18): when the module could not reach `tag`, `tag_rows` is empty, the
//! ids are shown as ids, and `warnings` says why.
//!
//! **`find_memories` NAMES ITS PROJECT** (#687, option A, as the plan's M6
//! criterion states it): the answer carries the attested scope's
//! `project_id`. A created, edited or read memory also carries the
//! `project_id` its `Meta` holds; `remove_memory`'s answer carries none.

use std::collections::HashMap;

use serde_json::{json, Map, Value};

use super::super::Output;
use crate::pb::yadgar::common::v1::{Meta, Visibility};
use crate::pb::yadgar::memory::v1::{Memory, MemorySummary};
use crate::pb::yadgar::memoryapi::v1::{
    BatchReadMemoriesResponse, FindMemoriesResponse, ReadMemoryResponse,
};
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

fn visibility(v: i32) -> String {
    Visibility::try_from(v)
        .map(|s| {
            s.as_str_name()
                .trim_start_matches("VISIBILITY_")
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|_| "unspecified".into())
}

fn time(t: Option<prost_types::Timestamp>) -> Value {
    t.map_or(Value::Null, |t| Value::String(t.to_string()))
}

/// A write's answer: the record's id, version and project, and each tag as
/// the module resolved it, with its status. A tag name new to the vocabulary
/// comes back `proposed`.
pub(super) fn created(meta: Meta, tags: &[ResolvedTag]) -> Value {
    json!({
        "id": meta.id,
        "version": meta.version,
        "project_id": meta.project_id,
        "tags": tags.iter().map(|t| json!({
            "submitted": t.submitted,
            "canonical": t.canonical,
            "status": tag_status(t.status),
            "substituted": t.substituted,
            "id": t.id,
        })).collect::<Vec<_>>(),
    })
}

/// Tag ids to names, from the `tag_rows` one answer carried.
struct Names(HashMap<String, Tag>);

impl Names {
    fn of(rows: Vec<Tag>) -> Self {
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

    fn names(&self, ids: &[String]) -> Vec<String> {
        ids.iter().map(|id| self.name(id)).collect()
    }
}

/// One memory, every field the tools expose.
fn memory(m: Memory, names: &Names) -> Value {
    let meta = m.meta.unwrap_or_default();
    let mut out = Map::new();
    out.insert("id".into(), meta.id.into());
    out.insert("version".into(), meta.version.into());
    out.insert("project_id".into(), meta.project_id.into());
    out.insert("visibility".into(), visibility(meta.visibility).into());
    if !meta.team_id.is_empty() {
        out.insert("team_id".into(), meta.team_id.into());
    }
    out.insert("content".into(), m.content.into());
    out.insert("tags".into(), names.names(&m.tags).into());
    out.insert("is_anchor".into(), m.is_anchor.into());
    for (key, value) in [
        ("source_path", m.source_path),
        ("provenance_agent", m.provenance_agent),
        ("anchor_reason", m.anchor_reason),
    ] {
        if let Some(value) = value {
            out.insert(key.into(), value.into());
        }
    }
    if m.valid_until.is_some() {
        out.insert("valid_until".into(), time(m.valid_until));
    }
    out.insert("created_at".into(), time(meta.created_at));
    out.insert("updated_at".into(), time(meta.updated_at));
    Value::Object(out)
}

/// Add `warnings` to an answer when the module sent any.
fn warned(mut content: Value, warnings: Vec<String>) -> Value {
    if !warnings.is_empty() {
        content["warnings"] = warnings.into();
    }
    content
}

/// `read_memory` with one `id`.
pub(super) fn one(resp: ReadMemoryResponse) -> Output {
    let names = Names::of(resp.tag_rows);
    let content = resp.memory.map_or(json!({}), |m| memory(m, &names));
    Output {
        content: warned(content, resp.warnings),
        rows: 1,
    }
}

/// `read_memory` with `ids`. Sparse and unordered, as the module sends it:
/// match by id.
pub(super) fn many(resp: BatchReadMemoriesResponse) -> Output {
    let names = Names::of(resp.tag_rows);
    let rows = resp.memories.len() as u32;
    let memories: Vec<Value> = resp
        .memories
        .into_iter()
        .map(|m| memory(m, &names))
        .collect();
    Output {
        content: warned(json!({ "memories": memories }), resp.warnings),
        rows,
    }
}

/// One `find_memories` row: no `content`, which a listing never carries.
fn summary(s: MemorySummary, names: &Names) -> Value {
    json!({
        "id": s.id,
        "version": s.version,
        "tags": names.names(&s.tags),
        "is_anchor": s.is_anchor,
        "updated_at": time(s.updated_at),
    })
}

/// `find_memories`' answer, with the scope's project (#687, option A).
pub(super) fn found(resp: FindMemoriesResponse, project_id: &str) -> Output {
    let names = Names::of(resp.tag_rows);
    let rows = resp.memories.len() as u32;
    let memories: Vec<Value> = resp
        .memories
        .into_iter()
        .map(|s| summary(s, &names))
        .collect();
    Output {
        content: warned(
            json!({
                "project_id": project_id,
                "memories": memories,
                "next_page_token": resp.next_page_token,
            }),
            resp.warnings,
        ),
        rows,
    }
}
