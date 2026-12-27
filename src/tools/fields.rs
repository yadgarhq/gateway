//! The argument readers the memory and wiki tools share.
//!
//! Moved here from `memory/args.rs` by wiki W6, with no change of behaviour,
//! so that the second module's tools read their arguments by the same rules
//! as the first's. Pure functions; every refusal is a [`ToolError::Invalid`],
//! and it comes before any upstream call.
//!
//! **AN UNKNOWN ARGUMENT IS REFUSED, NOT IGNORED.** Each schema says
//! `additionalProperties: false`, and [`only`] holds the call to it: a
//! misspelt field (`contents`, `tag`) would otherwise be dropped, and the
//! caller would believe it was stored.

use serde_json::{Map, Value};

use super::ToolError;
use crate::pb::yadgar::common::v1::{Idempotency, Visibility};

/// The longest key a module accepts: "a key longer than 255 characters" is
/// INVALID_ARGUMENT in memoryapi and wikiapi alike. The same bound as
/// `create_task`'s.
const IDEMPOTENCY_KEY_MAX: usize = 255;

/// The highest `page_size` the proto can carry (`int32`). The module caps it;
/// this gateway forwards what the caller asked for and adds no cap.
const PAGE_SIZE_MAX: u64 = i32::MAX as u64;

/// The visibilities a caller may name, in the spelling the schema offers.
pub(super) const VISIBILITIES: [&str; 4] = ["private", "team", "project", "org"];

/// The arguments as an object, refusing any key outside `allowed`.
pub(super) fn only<'a>(
    args: &'a Value,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, ToolError> {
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
pub(super) fn present<'a>(fields: &'a Map<String, Value>, field: &str) -> Option<&'a Value> {
    fields.get(field).filter(|v| !v.is_null())
}

pub(super) fn string(value: &Value, field: &str) -> Result<String, ToolError> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| ToolError::Invalid(format!("`{field}` must be a string")))
}

pub(super) fn optional_string(
    fields: &Map<String, Value>,
    field: &str,
) -> Result<Option<String>, ToolError> {
    present(fields, field).map(|v| string(v, field)).transpose()
}

pub(super) fn required_string(
    fields: &Map<String, Value>,
    field: &str,
) -> Result<String, ToolError> {
    string(
        present(fields, field)
            .ok_or_else(|| ToolError::Invalid(format!("`{field}` is required")))?,
        field,
    )
}

pub(super) fn boolean(fields: &Map<String, Value>, field: &str) -> Result<bool, ToolError> {
    present(fields, field)
        .map(|v| {
            v.as_bool()
                .ok_or_else(|| ToolError::Invalid(format!("`{field}` must be true or false")))
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

/// An array of strings, or empty when the field is absent or null.
pub(super) fn strings(fields: &Map<String, Value>, field: &str) -> Result<Vec<String>, ToolError> {
    let Some(value) = present(fields, field) else {
        return Ok(Vec::new());
    };
    let refused = || ToolError::Invalid(format!("`{field}` must be an array of strings"));
    value
        .as_array()
        .ok_or_else(refused)?
        .iter()
        .map(|t| t.as_str().map(str::to_string).ok_or_else(refused))
        .collect()
}

pub(super) fn visibility(fields: &Map<String, Value>) -> Result<Visibility, ToolError> {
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
pub(super) fn idempotency(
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
pub(super) fn expect_version(fields: &Map<String, Value>) -> Result<u64, ToolError> {
    present(fields, "expect_version")
        .ok_or_else(|| ToolError::Invalid("`expect_version` is required".into()))?
        .as_u64()
        .ok_or_else(|| ToolError::Invalid("`expect_version` must be a non-negative integer".into()))
}

/// `page_size`, forwarded as sent, 0 when absent; the module decides what 0
/// means (ADR-0569: no second default here).
pub(super) fn page_size(fields: &Map<String, Value>) -> Result<i32, ToolError> {
    present(fields, "page_size")
        .map(|v| {
            v.as_u64()
                .filter(|n| *n <= PAGE_SIZE_MAX)
                .map(|n| n as i32)
                .ok_or_else(|| {
                    ToolError::Invalid("`page_size` must be a non-negative integer".into())
                })
        })
        .transpose()
        .map(Option::unwrap_or_default)
}
