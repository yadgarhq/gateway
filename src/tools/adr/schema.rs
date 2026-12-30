//! The adr tools' descriptions and `inputSchema`s.
//!
//! Kept beside [`super::args`], which enforces them, so the two change
//! together. Every schema says `additionalProperties: false`.

use serde_json::{json, Map, Value};

use super::args::{CREATE_STATUSES, EDITABLE, STATUSES, TARGETS, TITLE_MAX, VISIBILITIES};

pub(super) const CREATE: &str = concat!(
    "Create a decision record (ADR) in the caller's project. The record is yours. \
     status is proposed or accepted. supersedes names accepted records you own, by \
     number or URN: an accepted record supersedes them at once, a proposed one when it \
     is accepted. visibility is private or project; omit it for the project's \
     default. The answer carries id, version, project_id, number and \
     superseded_numbers.\n",
    // The one-line pointer every `create_*` tool carries (ADR-1640), last.
    "Where a capture belongs: see the capture-routing block."
);

pub(super) const READ: &str = "Read one decision record by its URN (id) or its number. \
     A number answers only in the caller's project. The answer is the whole record: its \
     fields, status, visibility, the URNs it supersedes and is superseded by, and \
     fields_sha256, the hex SHA-256 of its fields.";

pub(super) const FIND: &str = "List the decision records you can read in the caller's \
     project, as summary rows with no prose: id, version, number, title, status, \
     decided_on, subsystem and the numbers each supersedes and is superseded by. With no \
     statuses, the answer holds proposed and accepted records, the binding set. Page with \
     page_size and the previous answer's next_page_token.";

pub(super) const EDIT: &str = "Change a proposed decision record you own. Send only the \
     fields to change; the change applies to exactly those. Status moves through \
     transition_adr, and visibility is fixed at create. Refused if the record's version \
     is not expect_version: re-read, then retry with the version you see.";

pub(super) const TRANSITION: &str = "Move a proposed decision record you own to accepted \
     or rejected. Accepting it supersedes the records it names. Refused if the record's \
     version is not expect_version. The answer carries from, the status before the move, \
     and superseded_numbers.";

fn text(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

fn texts(description: &str) -> Value {
    json!({ "type": "array", "items": { "type": "string" }, "description": description })
}

/// The content fields create and edit share, keyed by name.
fn content() -> Map<String, Value> {
    let mut out = Map::new();
    out.insert(
        "title".into(),
        json!({ "type": "string", "maxLength": TITLE_MAX, "description": "One-line title" }),
    );
    out.insert(
        "decided_on".into(),
        text("Calendar date of the decision, YYYY-MM-DD"),
    );
    out.insert("context".into(), text("What prompted the decision"));
    out.insert("decision".into(), text("The rule decided"));
    out.insert("rationale".into(), text("Why this rule"));
    out.insert(
        "alternatives_rejected".into(),
        texts("Options considered and not chosen"),
    );
    out.insert(
        "consequences".into(),
        text("What follows from the decision"),
    );
    out.insert("revisit_trigger".into(), text("What would reopen it"));
    out.insert(
        "subsystem".into(),
        text("Optional subsystem name, e.g. gateway"),
    );
    out.insert(
        "supersedes".into(),
        json!({
            "type": "array",
            "items": { "type": ["integer", "string"] },
            "description": "Records this one replaces: numbers, or URNs",
        }),
    );
    out.insert(
        "legacy_supersedes".into(),
        texts("Ledger ADR ids this one replaces, e.g. ADR-0803"),
    );
    out
}

/// The record a read, edit or transition names: `id` or `number`, not both.
fn target() -> Map<String, Value> {
    let mut out = Map::new();
    out.insert(
        "id".into(),
        text("URN, e.g. yadgar:adr:0192...; or give number"),
    );
    out.insert(
        "number".into(),
        json!({ "type": "integer", "minimum": 1, "description": "The record's number; or give id" }),
    );
    out
}

fn expect_version() -> Value {
    json!({
        "type": "integer",
        "minimum": 0,
        "description": "The version last read; refused if it moved",
    })
}

pub(super) fn create() -> Value {
    let mut properties = content();
    properties.insert(
        "status".into(),
        json!({ "type": "string", "enum": CREATE_STATUSES }),
    );
    properties.insert(
        "visibility".into(),
        json!({
            "type": "string",
            "enum": VISIBILITIES,
            "description": "Who reads it: you alone, or every member of the project. Omit for \
                            the project's default",
        }),
    );
    properties.insert(
        "idempotency_key".into(),
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": 255,
            "pattern": "^[!-~]+$",
            "description": "Makes a retry safe: the same key with the same arguments returns \
                            the first call's answer; the same key with different arguments is \
                            refused. Omit it and the gateway uses a fresh key per call",
        }),
    );
    json!({
        "type": "object",
        "properties": properties,
        "required": [
            "title",
            "status",
            "decided_on",
            "context",
            "decision",
            "rationale",
            "consequences",
            "revisit_trigger",
        ],
        "additionalProperties": false,
    })
}

pub(super) fn read() -> Value {
    json!({ "type": "object", "properties": target(), "additionalProperties": false })
}

pub(super) fn find() -> Value {
    json!({
        "type": "object",
        "properties": {
            "statuses": {
                "type": "array",
                "items": { "type": "string", "enum": STATUSES },
                "description": "Only records in one of these statuses; omit for proposed and \
                                accepted",
            },
            "page_size": { "type": "integer", "minimum": 0, "description": "Rows per page" },
            "page_token": {
                "type": "string",
                "description": "The next_page_token a previous call answered",
            },
        },
        "additionalProperties": false,
    })
}

pub(super) fn edit() -> Value {
    let mut properties = target();
    properties.insert("expect_version".into(), expect_version());
    properties.extend(content());
    debug_assert!(EDITABLE.iter().all(|f| properties.contains_key(*f)));
    json!({
        "type": "object",
        "properties": properties,
        "required": ["expect_version"],
        "additionalProperties": false,
    })
}

pub(super) fn transition() -> Value {
    let mut properties = target();
    properties.insert("expect_version".into(), expect_version());
    properties.insert("to".into(), json!({ "type": "string", "enum": TARGETS }));
    json!({
        "type": "object",
        "properties": properties,
        "required": ["expect_version", "to"],
        "additionalProperties": false,
    })
}
