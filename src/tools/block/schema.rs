//! The block tools' descriptions and `inputSchema`s.
//!
//! Kept beside [`super::args`], which enforces them, so the two change
//! together. Every schema says `additionalProperties: false`.

use serde_json::{json, Value};

pub(super) const CREATE: &str = concat!(
    "Create a block: a named piece of context, at most byte_cap bytes, that your \
     client loads at session start. The block is yours, in the caller's project. \
     The answer carries id, version and project_id. A name taken by a governed \
     block, or by your own live block, is refused. Over the budget of 10 blocks and \
     16,384 bytes of byte_cap per project, the refusal starts BLOCK_BUDGET:.\n",
    // The one-line pointer every `create_*` tool carries (ADR-1640).
    "Where a capture belongs: see the capture-routing block."
);

pub(super) const READ: &str = "Read the blocks your client loads for the caller's \
     project: the resolved set, SYSTEM first, then ORG, TEAM and USER, each with its \
     name, level and whole content. A name that two of your teams define is left out \
     and listed under `ambiguous` with those teams. Takes no arguments.";

pub(super) const FIND: &str = "List the blocks you own, and the TEAM, ORG and SYSTEM \
     blocks you can see, across projects. Each row carries id, version, name, level, \
     project, byte_cap, content_bytes and shadowed (a higher level holds the name), \
     never content. Page with `page_size` and the previous answer's \
     `next_page_token`.";

pub(super) const EDIT: &str = "Change a block you own. Send the whole new content, the \
     new byte_cap, or both; there is no partial edit. The name cannot change. Refused \
     if the block's version is not expect_version: re-read, then retry with the version \
     you see. A seeded block is refused with a message starting SEEDED_READ_ONLY:, and \
     a byte_cap over the budget with BLOCK_BUDGET:.";

pub(super) const REMOVE: &str = "Remove a block you own. Refused if the block's version \
     is not expect_version. A seeded block is refused with a message starting \
     SEEDED_READ_ONLY:.";

fn content() -> Value {
    json!({ "type": "string", "minLength": 1, "description": "The whole content" })
}

fn byte_cap() -> Value {
    json!({
        "type": "integer",
        "minimum": 1,
        "maximum": 8192,
        "description": "The most bytes the content may hold. Omit for the module's default",
    })
}

fn target() -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    out.insert(
        "id".into(),
        json!({ "type": "string", "description": "URN, e.g. yadgar:block:0192..." }),
    );
    out.insert(
        "expect_version".into(),
        json!({
            "type": "integer",
            "minimum": 0,
            "description": "The version last read; refused if it moved",
        }),
    );
    out
}

pub(super) fn create() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "pattern": "^[a-z][a-z0-9_-]{0,63}$",
                "description": "Lower-case name, unique among your blocks in the project",
            },
            "content": content(),
            "byte_cap": byte_cap(),
            "idempotency_key": {
                "type": "string",
                "minLength": 1,
                "maxLength": 255,
                "pattern": "^[!-~]+$",
                "description": "Makes a retry safe: the same key with the same arguments \
                                returns the first call's answer; the same key with different \
                                arguments is refused. Omit it and the gateway uses a fresh key \
                                per call",
            },
        },
        "required": ["name", "content"],
        "additionalProperties": false,
    })
}

pub(super) fn read() -> Value {
    json!({ "type": "object", "properties": {}, "additionalProperties": false })
}

pub(super) fn find() -> Value {
    json!({
        "type": "object",
        "properties": {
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
    properties.insert("content".into(), content());
    properties.insert("byte_cap".into(), byte_cap());
    debug_assert!(super::args::EDITABLE
        .iter()
        .all(|f| properties.contains_key(*f)));
    json!({
        "type": "object",
        "properties": properties,
        "required": ["id", "expect_version"],
        "additionalProperties": false,
    })
}

pub(super) fn remove() -> Value {
    json!({
        "type": "object",
        "properties": target(),
        "required": ["id", "expect_version"],
        "additionalProperties": false,
    })
}
