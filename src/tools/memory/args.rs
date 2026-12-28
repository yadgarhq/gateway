//! The requests the memory tools build from a caller's arguments.
//!
//! Pure functions, so the request BUILT is what a test can pin. Every refusal
//! here is a [`ToolError::Invalid`], and it comes before any upstream call.
//!
//! **AN UNKNOWN ARGUMENT IS REFUSED, NOT IGNORED.** Each schema says
//! `additionalProperties: false`, and [`only`] holds the call to it: a
//! misspelt field (`contents`, `tag`) would otherwise be dropped, and the
//! caller would believe it was stored.

use std::str::FromStr as _;

use prost_types::{FieldMask, Timestamp};
use serde_json::{Map, Value};

pub(super) use super::super::fields::VISIBILITIES;
use super::super::fields::{
    boolean, expect_version, idempotency, only, optional_string, page_size, present,
    required_string, string, strings, visibility,
};
use super::super::ToolError;
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::memoryapi::v1::{
    BatchReadMemoriesRequest, CreateMemoryRequest, EditMemoryRequest, FindMemoriesRequest,
    ReadMemoryRequest, RemoveMemoryRequest, SubmitMemoryRequest,
};

/// The most ids one `read_memory` may name: `BatchReadMemoriesRequest.ids`
/// says "at most 500", and memory-db refuses more. Refused here first, so a
/// caller learns it before any upstream is called.
pub const BATCH_MAX: usize = 500;

/// The fields `edit_memory` may name, in the order the mask lists them. They
/// are the paths `EditMemoryRequest.update_mask` allows.
pub(super) const EDITABLE: [&str; 7] = [
    "content",
    "tags",
    "source_path",
    "provenance_agent",
    "is_anchor",
    "anchor_reason",
    "valid_until",
];

/// `valid_until`, an RFC 3339 time such as `2027-01-31T00:00:00Z`.
fn valid_until(fields: &Map<String, Value>) -> Result<Option<Timestamp>, ToolError> {
    optional_string(fields, "valid_until")?
        .map(|t| {
            Timestamp::from_str(&t).map_err(|_| {
                ToolError::Invalid(
                    "`valid_until` must be an RFC 3339 time, e.g. 2027-01-31T00:00:00Z".into(),
                )
            })
        })
        .transpose()
}

/// `create_memory`'s request. `mint` is called only when the caller sent no key.
pub(super) fn create(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<CreateMemoryRequest, ToolError> {
    let fields = only(
        args,
        &[
            "content",
            "tags",
            "source_path",
            "provenance_agent",
            "is_anchor",
            "anchor_reason",
            "valid_until",
            "visibility",
            "team_id",
            "idempotency_key",
        ],
    )?;
    Ok(CreateMemoryRequest {
        idempotency: idempotency(fields, mint)?,
        scope: Some(scope),
        content: content(fields)?,
        tags: strings(fields, "tags")?,
        source_path: optional_string(fields, "source_path")?,
        provenance_agent: optional_string(fields, "provenance_agent")?,
        is_anchor: boolean(fields, "is_anchor")?,
        valid_until: valid_until(fields)?,
        visibility: visibility(fields)? as i32,
        team_id: optional_string(fields, "team_id")?.unwrap_or_default(),
        anchor_reason: optional_string(fields, "anchor_reason")?,
    })
}

/// The memory text, required and not blank: memory refuses it too, but the
/// gateway answers first, so the refusal never costs an upstream call.
fn content(fields: &Map<String, Value>) -> Result<String, ToolError> {
    let text = required_string(fields, "content")?;
    if text.trim().is_empty() {
        return Err(ToolError::Invalid("`content` must not be empty".into()));
    }
    Ok(text)
}

/// The queued form of a `create_memory` request (queue QU8): every field of
/// `CreateMemoryRequest`, at the same number, moved field by field.
/// `SubmitMemoryRequest` carries the same fields so its bytes decode as a
/// `CreateMemoryRequest` at the sink; a field dropped here would be dropped
/// from the stored memory.
pub(super) fn submit(c: CreateMemoryRequest) -> SubmitMemoryRequest {
    SubmitMemoryRequest {
        idempotency: c.idempotency,
        scope: c.scope,
        content: c.content,
        tags: c.tags,
        source_path: c.source_path,
        provenance_agent: c.provenance_agent,
        is_anchor: c.is_anchor,
        valid_until: c.valid_until,
        visibility: c.visibility,
        team_id: c.team_id,
        anchor_reason: c.anchor_reason,
    }
}

/// Which read RPC a `read_memory` call is.
pub(super) enum Read {
    One(ReadMemoryRequest),
    Many(BatchReadMemoriesRequest),
}

/// `read_memory`: `id` calls `ReadMemory`, `ids` calls `BatchReadMemories`.
/// Both, neither, an empty `ids` or more than [`BATCH_MAX`] is refused here.
pub(super) fn read(scope: Scope, args: &Value) -> Result<Read, ToolError> {
    let fields = only(args, &["id", "ids"])?;
    match (present(fields, "id"), present(fields, "ids")) {
        (Some(id), None) => Ok(Read::One(ReadMemoryRequest {
            scope: Some(scope),
            id: string(id, "id")?,
        })),
        (None, Some(ids)) => {
            let ids = ids
                .as_array()
                .ok_or_else(|| ToolError::Invalid("`ids` must be an array of strings".into()))?
                .iter()
                .map(|id| string(id, "ids"))
                .collect::<Result<Vec<_>, _>>()?;
            if ids.is_empty() || ids.len() > BATCH_MAX {
                return Err(ToolError::Invalid(format!(
                    "`ids` must hold 1 to {BATCH_MAX} ids, not {}",
                    ids.len()
                )));
            }
            Ok(Read::Many(BatchReadMemoriesRequest {
                scope: Some(scope),
                ids,
            }))
        }
        (Some(_), Some(_)) => Err(ToolError::Invalid("give `id` or `ids`, not both".into())),
        (None, None) => Err(ToolError::Invalid("`id` or `ids` is required".into())),
    }
}

/// `find_memories`: `page_size` is forwarded as sent, 0 when absent; the
/// module decides what 0 means (ADR-0569: no second default here).
pub(super) fn find(scope: Scope, args: &Value) -> Result<FindMemoriesRequest, ToolError> {
    let fields = only(args, &["page_size", "page_token"])?;
    let page_size = page_size(fields)?;
    Ok(FindMemoriesRequest {
        scope: Some(scope),
        page_size,
        page_token: optional_string(fields, "page_token")?.unwrap_or_default(),
    })
}

/// `edit_memory`'s request. **THE MASK IS THE SET OF FIELDS THE CALL NAMES**,
/// in [`EDITABLE`]'s order: a field the caller did not send is never written.
///
/// A NULL on an optional field (`source_path`, `provenance_agent`,
/// `anchor_reason`, `valid_until`) NAMES it with no value, which clears it:
/// the proto's "a masked optional field left unset clears it". This is the
/// only way to clear one. `content`, `tags` and `is_anchor` are not optional,
/// so a null on one of them is refused rather than read as a value.
pub(super) fn edit(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<EditMemoryRequest, ToolError> {
    let mut allowed = vec!["id", "expect_version", "idempotency_key"];
    allowed.extend(EDITABLE);
    let fields = only(args, &allowed)?;
    let paths: Vec<String> = EDITABLE
        .iter()
        .filter(|f| fields.contains_key(**f))
        .map(|f| (*f).to_string())
        .collect();
    if paths.is_empty() {
        return Err(ToolError::Invalid(format!(
            "name at least one field to change: {}",
            EDITABLE.join(", ")
        )));
    }
    for field in ["content", "tags", "is_anchor"] {
        if fields.get(field).is_some_and(Value::is_null) {
            return Err(ToolError::Invalid(format!(
                "`{field}` cannot be null; send a value or leave it out"
            )));
        }
    }
    Ok(EditMemoryRequest {
        idempotency: idempotency(fields, mint)?,
        scope: Some(scope),
        id: required_string(fields, "id")?,
        expect_version: expect_version(fields)?,
        content: optional_string(fields, "content")?.unwrap_or_default(),
        tags: strings(fields, "tags")?,
        source_path: optional_string(fields, "source_path")?,
        provenance_agent: optional_string(fields, "provenance_agent")?,
        is_anchor: boolean(fields, "is_anchor")?,
        valid_until: valid_until(fields)?,
        update_mask: Some(FieldMask { paths }),
        anchor_reason: optional_string(fields, "anchor_reason")?,
    })
}

/// `remove_memory`'s request.
pub(super) fn remove(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<RemoveMemoryRequest, ToolError> {
    let fields = only(args, &["id", "expect_version", "idempotency_key"])?;
    Ok(RemoveMemoryRequest {
        idempotency: idempotency(fields, mint)?,
        scope: Some(scope),
        id: required_string(fields, "id")?,
        expect_version: expect_version(fields)?,
    })
}
