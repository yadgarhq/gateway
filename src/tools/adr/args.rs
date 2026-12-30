//! The requests the adr tools build from a caller's arguments.
//!
//! Pure functions, so the request BUILT is what a test can pin. Every refusal
//! here is a [`ToolError::Invalid`], and it comes before any upstream call. The
//! readers are the shared ones in [`super::super::fields`]: an unknown argument
//! is refused, not ignored.
//!
//! **NO SECOND VALIDATOR HERE.** `adr` checks the record (S6: the title after
//! trim, blank fields, the calendar date, the subsystem, the 1 MiB bound), and
//! this gateway forwards what the caller sent. The checks here are the ones a
//! schema states and the wire cannot carry otherwise: the shape of each
//! argument, the two statuses a create may name, the two visibilities a writer
//! may set (AO15), and the `title` bound the schema publishes.
//!
//! **ONE DEFAULT, THE PLAN'S**: `find_adrs` with no `statuses` asks for the
//! binding set, PROPOSED and ACCEPTED (§ S7). An absent `page_size` is sent as
//! 0, which `adr` reads as its own default (ADR-0569).

use prost_types::FieldMask;
use serde_json::{Map, Value};

use super::super::fields::{
    expect_version, idempotency, only, optional_string, page_size, present, required_string,
    strings,
};
use super::super::ToolError;
use crate::pb::yadgar::adr::v1::AdrStatus;
use crate::pb::yadgar::adrapi::v1::{
    adr_ref::Key, AdrFields, AdrRef, CreateAdrRequest, EditAdrRequest, FindAdrsRequest,
    ReadAdrRequest, TransitionAdrRequest,
};
use crate::pb::yadgar::common::v1::{Idempotency, Scope, Visibility};

/// The most code points a title may hold (adr-db's bound, § S7).
pub(super) const TITLE_MAX: usize = 256;

/// The statuses a create may name (`AdrFields.status`: PROPOSED or ACCEPTED).
pub(super) const CREATE_STATUSES: [&str; 2] = ["proposed", "accepted"];

/// Every status, in the order the proto numbers them: what `find_adrs` takes.
pub(super) const STATUSES: [&str; 4] = ["proposed", "accepted", "superseded", "rejected"];

/// The moves `transition_adr` offers: PROPOSED to ACCEPTED or to REJECTED.
/// SUPERSEDED is reached only through a superseding record (plan "Behaviour").
pub(super) const TARGETS: [&str; 2] = ["accepted", "rejected"];

/// The visibilities a writer may set (AO15). TEAM and ORG are refused.
pub(super) const VISIBILITIES: [&str; 2] = ["private", "project"];

/// The required text fields of a create, in the schema's order.
pub(super) const REQUIRED: [&str; 7] = [
    "title",
    "decided_on",
    "context",
    "decision",
    "rationale",
    "consequences",
    "revisit_trigger",
];

/// The fields `edit_adr` may name, in the order the mask lists them: the paths
/// `UpdateAdr`'s mask allows (plan "Behaviour"). `status` moves through
/// `transition_adr`, and `visibility` is fixed at create.
pub(super) const EDITABLE: [&str; 11] = [
    "title",
    "decided_on",
    "context",
    "decision",
    "rationale",
    "alternatives_rejected",
    "consequences",
    "revisit_trigger",
    "subsystem",
    "supersedes",
    "legacy_supersedes",
];

/// One status name, from `allowed`, as the proto value.
fn status(name: &str, field: &str, allowed: &[&str]) -> Result<AdrStatus, ToolError> {
    allowed
        .contains(&name)
        .then(|| AdrStatus::from_str_name(&format!("ADR_STATUS_{}", name.to_ascii_uppercase())))
        .flatten()
        .ok_or_else(|| {
            ToolError::Invalid(format!("`{field}` must be one of {}", allowed.join(", ")))
        })
}

/// `visibility`: unset when absent, else PRIVATE or PROJECT (AO15).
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

/// One record reference: an integer is a number, a string a URN.
fn reference(value: &Value, field: &str) -> Result<AdrRef, ToolError> {
    let key = match value {
        Value::String(id) => Key::Id(id.clone()),
        Value::Number(n) => Key::Number(
            n.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| {
                    ToolError::Invalid(format!(
                        "`{field}` numbers must fit an unsigned 32-bit integer"
                    ))
                })?,
        ),
        _ => {
            return Err(ToolError::Invalid(format!(
                "`{field}` holds record numbers or URNs"
            )))
        }
    };
    Ok(AdrRef { key: Some(key) })
}

/// `supersedes`: each entry a number or a URN; empty when absent.
fn supersedes(fields: &Map<String, Value>) -> Result<Vec<AdrRef>, ToolError> {
    let Some(value) = present(fields, "supersedes") else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .ok_or_else(|| ToolError::Invalid("`supersedes` must be an array".into()))?
        .iter()
        .map(|v| reference(v, "supersedes"))
        .collect()
}

/// The record a read, edit or transition names: exactly one of `id` and
/// `number`.
fn target(fields: &Map<String, Value>) -> Result<AdrRef, ToolError> {
    match (present(fields, "id"), present(fields, "number")) {
        (Some(_), Some(_)) => Err(ToolError::Invalid("give `id` or `number`, not both".into())),
        (None, None) => Err(ToolError::Invalid("`id` or `number` is required".into())),
        (Some(v), None) if v.is_string() => reference(v, "id"),
        (Some(_), None) => Err(ToolError::Invalid("`id` must be a string".into())),
        (None, Some(v)) if v.is_number() => reference(v, "number"),
        (None, Some(_)) => Err(ToolError::Invalid("`number` must be an integer".into())),
    }
}

/// `title`, at most [`TITLE_MAX`] code points, when present.
fn title(fields: &Map<String, Value>) -> Result<String, ToolError> {
    let title = optional_string(fields, "title")?.unwrap_or_default();
    if title.chars().count() > TITLE_MAX {
        return Err(ToolError::Invalid(format!(
            "`title` holds at most {TITLE_MAX} characters"
        )));
    }
    Ok(title)
}

/// Every content field the call named, read into one `AdrFields`. A field the
/// call did not name is its zero value, which an edit mask leaves unread.
fn content(fields: &Map<String, Value>) -> Result<AdrFields, ToolError> {
    let text = |f: &str| optional_string(fields, f).map(Option::unwrap_or_default);
    Ok(AdrFields {
        title: title(fields)?,
        status: AdrStatus::Unspecified as i32,
        decided_on: text("decided_on")?,
        context: text("context")?,
        decision: text("decision")?,
        rationale: text("rationale")?,
        alternatives_rejected: strings(fields, "alternatives_rejected")?,
        consequences: text("consequences")?,
        revisit_trigger: text("revisit_trigger")?,
        subsystem: text("subsystem")?,
        supersedes: supersedes(fields)?,
        legacy_supersedes: strings(fields, "legacy_supersedes")?,
        visibility: Visibility::Unspecified as i32,
    })
}

/// `create_adr`'s request. `mint` is called only when the caller sent no key.
pub(super) fn create(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<CreateAdrRequest, ToolError> {
    let mut allowed = vec!["status", "visibility", "idempotency_key"];
    allowed.extend(EDITABLE);
    let fields = only(args, &allowed)?;
    for field in REQUIRED {
        required_string(fields, field)?;
    }
    let status = status(
        &required_string(fields, "status")?,
        "status",
        &CREATE_STATUSES,
    )?;
    let mut adr = content(fields)?;
    adr.status = status as i32;
    adr.visibility = visibility(fields)? as i32;
    Ok(CreateAdrRequest {
        idempotency: idempotency(fields, mint)?,
        scope: Some(scope),
        fields: Some(adr),
    })
}

/// `read_adr`: one record, by `id` or `number`.
pub(super) fn read(scope: Scope, args: &Value) -> Result<ReadAdrRequest, ToolError> {
    let fields = only(args, &["id", "number"])?;
    Ok(ReadAdrRequest {
        scope: Some(scope),
        adr: Some(target(fields)?),
    })
}

/// `find_adrs`: the named statuses, or the binding set when none is named.
pub(super) fn find(scope: Scope, args: &Value) -> Result<FindAdrsRequest, ToolError> {
    let fields = only(args, &["statuses", "page_size", "page_token"])?;
    let named = strings(fields, "statuses")?;
    let statuses = if named.is_empty() {
        vec![AdrStatus::Proposed as i32, AdrStatus::Accepted as i32]
    } else {
        named
            .iter()
            .map(|n| status(n, "statuses", &STATUSES).map(|s| s as i32))
            .collect::<Result<_, _>>()?
    };
    Ok(FindAdrsRequest {
        scope: Some(scope),
        statuses,
        page_size: page_size(fields)?,
        page_token: optional_string(fields, "page_token")?.unwrap_or_default(),
    })
}

/// `edit_adr`'s request. **THE MASK IS THE SET OF FIELDS THE CALL NAMES**, in
/// [`EDITABLE`]'s order; naming none is refused. Always a fresh key.
pub(super) fn edit(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<EditAdrRequest, ToolError> {
    let mut allowed = vec!["id", "number", "expect_version"];
    allowed.extend(EDITABLE);
    let fields = only(args, &allowed)?;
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
    Ok(EditAdrRequest {
        idempotency: Some(Idempotency { key: mint() }),
        scope: Some(scope),
        adr: Some(target(fields)?),
        expect_version: expect_version(fields)?,
        fields: Some(content(fields)?),
        update_mask: Some(FieldMask { paths }),
    })
}

/// `transition_adr`'s request. Always a fresh key.
pub(super) fn transition(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<TransitionAdrRequest, ToolError> {
    let fields = only(args, &["id", "number", "expect_version", "to"])?;
    let to = status(&required_string(fields, "to")?, "to", &TARGETS)?;
    Ok(TransitionAdrRequest {
        idempotency: Some(Idempotency { key: mint() }),
        scope: Some(scope),
        adr: Some(target(fields)?),
        expect_version: expect_version(fields)?,
        to: to as i32,
    })
}
