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

use super::super::ToolError;
use crate::pb::yadgar::common::v1::{Idempotency, Scope, Visibility};
use crate::pb::yadgar::memoryapi::v1::{
    BatchReadMemoriesRequest, CreateMemoryRequest, EditMemoryRequest, FindMemoriesRequest,
    ReadMemoryRequest, RemoveMemoryRequest,
};

/// The most ids one `read_memory` may name: `BatchReadMemoriesRequest.ids`
/// says "at most 500", and memory-db refuses more. Refused here first, so a
/// caller learns it before any upstream is called.
pub const BATCH_MAX: usize = 500;

/// The longest key the module accepts: memoryapi's "a key longer than 255
/// characters" is INVALID_ARGUMENT. The same bound as `create_task`'s.
const IDEMPOTENCY_KEY_MAX: usize = 255;

/// The highest `page_size` the proto can carry (`int32`). The module caps it
/// at 500; this gateway forwards what the caller asked for and adds no cap.
const PAGE_SIZE_MAX: u64 = i32::MAX as u64;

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

/// The visibilities a caller may name, in the spelling the schema offers.
pub(super) const VISIBILITIES: [&str; 4] = ["private", "team", "project", "org"];

/// The arguments as an object, refusing any key outside `allowed`.
fn only<'a>(args: &'a Value, allowed: &[&str]) -> Result<&'a Map<String, Value>, ToolError> {
    static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);
    let fields = match args {
        Value::Object(fields) => fields,
        // `arguments` absent: the HTTP layer sends `{}`, a direct call may not.
        Value::Null => &EMPTY,
        _ => return Err(ToolError::Invalid("the arguments must be an object".into())),
    };
    if let Some(extra) = fields.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(ToolError::Invalid(format!(
            "`{extra}` is not an argument of this tool; it takes {}",
            allowed
                .iter()
                .map(|a| format!("`{a}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    Ok(fields)
}

/// A field that is present and not null.
fn present<'a>(fields: &'a Map<String, Value>, field: &str) -> Option<&'a Value> {
    fields.get(field).filter(|v| !v.is_null())
}

fn string(value: &Value, field: &str) -> Result<String, ToolError> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| ToolError::Invalid(format!("`{field}` must be a string")))
}

fn optional_string(fields: &Map<String, Value>, field: &str) -> Result<Option<String>, ToolError> {
    present(fields, field).map(|v| string(v, field)).transpose()
}

fn required_string(fields: &Map<String, Value>, field: &str) -> Result<String, ToolError> {
    string(
        present(fields, field)
            .ok_or_else(|| ToolError::Invalid(format!("`{field}` is required")))?,
        field,
    )
}

fn boolean(fields: &Map<String, Value>, field: &str) -> Result<bool, ToolError> {
    present(fields, field)
        .map(|v| {
            v.as_bool()
                .ok_or_else(|| ToolError::Invalid(format!("`{field}` must be true or false")))
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

fn tags(fields: &Map<String, Value>) -> Result<Vec<String>, ToolError> {
    let Some(value) = present(fields, "tags") else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .ok_or_else(|| ToolError::Invalid("`tags` must be an array of strings".into()))?
        .iter()
        .map(|t| {
            t.as_str()
                .map(str::to_string)
                .ok_or_else(|| ToolError::Invalid("`tags` must be an array of strings".into()))
        })
        .collect()
}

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

fn visibility(fields: &Map<String, Value>) -> Result<Visibility, ToolError> {
    let Some(name) = optional_string(fields, "visibility")? else {
        return Ok(Visibility::Unspecified);
    };
    VISIBILITIES
        .contains(&name.as_str())
        .then(|| Visibility::from_str_name(&format!("VISIBILITY_{}", name.to_ascii_uppercase())))
        .flatten()
        .ok_or_else(|| {
            ToolError::Invalid(format!(
                "`visibility` must be one of {}",
                VISIBILITIES.join(", ")
            ))
        })
}

/// The caller's key, or one this gateway mints. An empty, over-long or
/// non-printable key is refused, for `create_task`'s reasons.
fn idempotency(
    fields: &Map<String, Value>,
    mint: impl FnOnce() -> String,
) -> Result<Option<Idempotency>, ToolError> {
    let key = match optional_string(fields, "idempotency_key")? {
        None => mint(),
        Some(key)
            if key.is_empty()
                || key.len() > IDEMPOTENCY_KEY_MAX
                || !key.bytes().all(|b| b.is_ascii_graphic()) =>
        {
            return Err(ToolError::Invalid(format!(
                "`idempotency_key` must be 1 to {IDEMPOTENCY_KEY_MAX} printable ASCII \
                 characters with no spaces"
            )))
        }
        Some(key) => key,
    };
    Ok(Some(Idempotency { key }))
}

/// `expect_version`, required: 0 is a version no row holds, not a wildcard.
fn expect_version(fields: &Map<String, Value>) -> Result<u64, ToolError> {
    present(fields, "expect_version")
        .ok_or_else(|| ToolError::Invalid("`expect_version` is required".into()))?
        .as_u64()
        .ok_or_else(|| ToolError::Invalid("`expect_version` must be a non-negative integer".into()))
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
        content: required_string(fields, "content")?,
        tags: tags(fields)?,
        source_path: optional_string(fields, "source_path")?,
        provenance_agent: optional_string(fields, "provenance_agent")?,
        is_anchor: boolean(fields, "is_anchor")?,
        valid_until: valid_until(fields)?,
        visibility: visibility(fields)? as i32,
        team_id: optional_string(fields, "team_id")?.unwrap_or_default(),
        anchor_reason: optional_string(fields, "anchor_reason")?,
    })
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
    let page_size = present(fields, "page_size")
        .map(|v| {
            v.as_u64()
                .filter(|n| *n <= PAGE_SIZE_MAX)
                .map(|n| n as i32)
                .ok_or_else(|| {
                    ToolError::Invalid("`page_size` must be a non-negative integer".into())
                })
        })
        .transpose()?
        .unwrap_or(0);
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
        tags: tags(fields)?,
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
