//! The requests the block tools build from a caller's arguments.
//!
//! Pure functions, so the request BUILT is what a test can pin. Every refusal
//! here is a [`ToolError::Invalid`], and it comes before any upstream call.
//!
//! **AN UNKNOWN ARGUMENT IS REFUSED, NOT IGNORED**, as on the memory tools:
//! each schema says `additionalProperties: false`, and [`only`] holds the call
//! to it. So an `idempotency_key` on `edit_block` or `remove_block` is refused,
//! not dropped.
//!
//! **NO SECOND DEFAULT HERE** (ADR-0569): an absent `byte_cap` is sent as 0,
//! which the module reads as its own default, and an absent `page_size` as 0.

use prost_types::FieldMask;
use serde_json::{Map, Value};

use super::super::ToolError;
use crate::pb::yadgar::blockapi::v1::{
    CreateBlockRequest, EditBlockRequest, FindBlocksRequest, ReadBlocksRequest, RemoveBlockRequest,
};
use crate::pb::yadgar::common::v1::{Idempotency, Scope};

/// The longest key the module accepts, as on `create_task` and the memory
/// tools.
const IDEMPOTENCY_KEY_MAX: usize = 255;

/// The fields `edit_block` may name, in the order the mask lists them: the
/// paths `EditBlockRequest.mask` allows. The name is immutable.
pub(super) const EDITABLE: [&str; 2] = ["content", "byte_cap"];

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
        let takes: Vec<String> = allowed.iter().map(|a| format!("`{a}`")).collect();
        return Err(ToolError::Invalid(format!(
            "`{extra}` is not an argument of this tool; it takes {}",
            takes.join(", ")
        )));
    }
    Ok(fields)
}

/// A field that is present and not null.
fn present<'a>(fields: &'a Map<String, Value>, field: &str) -> Option<&'a Value> {
    fields.get(field).filter(|v| !v.is_null())
}

fn string(fields: &Map<String, Value>, field: &str) -> Result<Option<String>, ToolError> {
    present(fields, field)
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| ToolError::Invalid(format!("`{field}` must be a string")))
        })
        .transpose()
}

fn required(fields: &Map<String, Value>, field: &str) -> Result<String, ToolError> {
    string(fields, field)?.ok_or_else(|| ToolError::Invalid(format!("`{field}` is required")))
}

/// A non-negative integer no larger than `max`, or 0 when absent.
fn number(fields: &Map<String, Value>, field: &str, max: u64) -> Result<u64, ToolError> {
    present(fields, field)
        .map(|v| {
            v.as_u64().filter(|n| *n <= max).ok_or_else(|| {
                ToolError::Invalid(format!("`{field}` must be an integer from 0 to {max}"))
            })
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

fn byte_cap(fields: &Map<String, Value>) -> Result<u32, ToolError> {
    number(fields, "byte_cap", u64::from(u32::MAX)).map(|n| n as u32)
}

/// `expect_version`, required: 0 is a version no row holds, not a wildcard.
fn expect_version(fields: &Map<String, Value>) -> Result<u64, ToolError> {
    present(fields, "expect_version")
        .ok_or_else(|| ToolError::Invalid("`expect_version` is required".into()))?
        .as_u64()
        .ok_or_else(|| ToolError::Invalid("`expect_version` must be a non-negative integer".into()))
}

/// The caller's key, or one this gateway mints. An empty, over-long or
/// non-printable key is refused, for `create_task`'s reasons.
fn idempotency(
    fields: &Map<String, Value>,
    mint: impl FnOnce() -> String,
) -> Result<Option<Idempotency>, ToolError> {
    let key = match string(fields, "idempotency_key")? {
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

/// `create_block`'s request. `mint` is called only when the caller sent no key.
pub(super) fn create(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<CreateBlockRequest, ToolError> {
    let fields = only(args, &["name", "content", "byte_cap", "idempotency_key"])?;
    Ok(CreateBlockRequest {
        idempotency: idempotency(fields, mint)?,
        scope: Some(scope),
        name: required(fields, "name")?,
        byte_cap: byte_cap(fields)?,
        content: required(fields, "content")?,
    })
}

/// `read_blocks` takes no argument: the set resolved for the attested scope.
pub(super) fn read(scope: Scope, args: &Value) -> Result<ReadBlocksRequest, ToolError> {
    only(args, &[])?;
    Ok(ReadBlocksRequest { scope: Some(scope) })
}

/// `find_blocks`: `page_size` and `page_token` are forwarded as sent.
pub(super) fn find(scope: Scope, args: &Value) -> Result<FindBlocksRequest, ToolError> {
    let fields = only(args, &["page_size", "page_token"])?;
    Ok(FindBlocksRequest {
        scope: Some(scope),
        page_size: number(fields, "page_size", i32::MAX as u64)? as i32,
        page_token: string(fields, "page_token")?.unwrap_or_default(),
    })
}

/// `edit_block`'s request. **THE MASK IS THE SET OF FIELDS THE CALL NAMES**,
/// in [`EDITABLE`]'s order; naming none is refused. Always a fresh key.
pub(super) fn edit(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<EditBlockRequest, ToolError> {
    let fields = only(args, &["id", "expect_version", "content", "byte_cap"])?;
    let paths: Vec<String> = EDITABLE
        .iter()
        .filter(|f| present(fields, f).is_some())
        .map(|f| (*f).to_string())
        .collect();
    if paths.is_empty() {
        return Err(ToolError::Invalid(format!(
            "name at least one field to change: {}",
            EDITABLE.join(", ")
        )));
    }
    Ok(EditBlockRequest {
        idempotency: Some(Idempotency { key: mint() }),
        scope: Some(scope),
        id: required(fields, "id")?,
        expect_version: expect_version(fields)?,
        mask: Some(FieldMask { paths }),
        content: string(fields, "content")?.unwrap_or_default(),
        byte_cap: byte_cap(fields)?,
    })
}

/// `remove_block`'s request. Always a fresh key.
pub(super) fn remove(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<RemoveBlockRequest, ToolError> {
    let fields = only(args, &["id", "expect_version"])?;
    Ok(RemoveBlockRequest {
        idempotency: Some(Idempotency { key: mint() }),
        scope: Some(scope),
        id: required(fields, "id")?,
        expect_version: expect_version(fields)?,
    })
}
