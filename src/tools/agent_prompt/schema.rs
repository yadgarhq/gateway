//! The agent-prompt tools' descriptions and `inputSchema`s.
//!
//! Kept beside [`super::args`], which enforces them, so the two change
//! together. Every schema says `additionalProperties: false`.

use serde_json::{json, Map, Value};

use super::args::{EDITABLE, KINDS};

pub(super) const CREATE: &str = concat!(
    "Create an agent prompt: a named PATTERN (a dispatch prompt, which may \
     compose disciplines) or DISCIPLINE (a rule a pattern composes). The prompt \
     is yours, a USER prompt; a SYSTEM, ORG or team prompt of the same kind and \
     name shadows it. The answer carries id, version and level.\n",
    // The one-line pointer every `create_*` tool carries (ADR-1640, AO9).
    "Where a capture belongs: see the capture-routing block."
);

pub(super) const READ: &str = "Read one agent prompt whole: by id (optionally at a \
     version), or by name and kind (pattern when kind is omitted), resolved SYSTEM \
     first, then ORG, your teams and you. The answer carries the content, level, \
     version and content_sha256. A name with no prompt is refused with a message \
     starting UNRESOLVED_NAME:, and a name two of your teams define with \
     AMBIGUOUS_LEVEL:; read one team's prompt by its id.";

pub(super) const FIND: &str = "List the agent prompts you can see, of one kind or \
     every kind, optionally by name prefix. Each row carries id, name, level, kind, \
     purpose, version, content_bytes and shadowed (a higher level holds the name), \
     never content. Page with `page_size` and the previous answer's \
     `next_page_token`.";

pub(super) const VERSIONS: &str = "List the past versions of one agent prompt, newest \
     first. Each row carries version, updated_by and created_at, never content; read \
     one with read_agent_prompt and its id and version.";

pub(super) const EDIT: &str = "Change an agent prompt you own: its purpose, its whole \
     content, the disciplines it composes, or several. The kind and name cannot \
     change. Refused if the prompt's version is not expect_version: re-read, then \
     retry with the version you see. That refusal can start with VERSION_MISMATCH:. \
     A seeded prompt cannot be edited or removed; the refusal can start with \
     SEEDED_READ_ONLY: or be a plain refusal.";

pub(super) const REMOVE: &str = "Remove an agent prompt you own. Refused if the \
     prompt's version is not expect_version. That refusal can start with \
     VERSION_MISMATCH:. A seeded prompt cannot be edited or removed; the refusal \
     can start with SEEDED_READ_ONLY: or be a plain refusal.";

pub(super) const COMPOSE: &str = "Compose the prelude to put before a dispatch prompt: \
     the contract, the disciplines the pattern composes, then the pattern, resolved \
     for you. The answer is the prelude text, as the module wrote it. A pattern with \
     no prompt is refused with a message starting UNRESOLVED_NAME:, a discipline it \
     composes that has none with UNRESOLVED_DISCIPLINE:, and a name two of your \
     teams define with AMBIGUOUS_LEVEL:.";

fn kind(description: &str) -> Value {
    json!({ "type": "string", "enum": KINDS, "description": description })
}

fn id() -> Value {
    json!({ "type": "string", "description": "URN, e.g. yadgar:agent-prompt:0192..." })
}

fn composes() -> Value {
    json!({
        "type": "array",
        "items": { "type": "string" },
        "description": "The names of the disciplines a pattern composes. A discipline \
                        composes none",
    })
}

fn page(properties: &mut Map<String, Value>) {
    properties.insert(
        "page_size".into(),
        json!({ "type": "integer", "minimum": 0, "description": "Rows per page" }),
    );
    properties.insert(
        "page_token".into(),
        json!({ "type": "string", "description": "The next_page_token a previous call answered" }),
    );
}

fn target() -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("id".into(), id());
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

fn object(properties: Map<String, Value>, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

pub(super) fn create() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": kind("pattern or discipline"),
            "name": { "type": "string", "minLength": 1, "description": "The prompt's name" },
            "purpose": {
                "type": "string",
                "minLength": 1,
                "description": "One line: what the prompt is for",
            },
            "content": { "type": "string", "minLength": 1, "description": "The whole prompt" },
            "composes": composes(),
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
        "required": ["kind", "name", "purpose", "content"],
        "additionalProperties": false,
    })
}

pub(super) fn read() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": id(),
            "version": {
                "type": "integer",
                "minimum": 0,
                "description": "With id only: the version to read. Omit for the current one",
            },
            "name": { "type": "string", "description": "The prompt's name, instead of id" },
            "kind": kind("With name only: pattern (the default) or discipline"),
        },
        "additionalProperties": false,
    })
}

pub(super) fn find() -> Value {
    let mut properties = Map::new();
    properties.insert("kind".into(), kind("Omit for every kind"));
    properties.insert(
        "name_prefix".into(),
        json!({ "type": "string", "description": "Only names that start with this" }),
    );
    page(&mut properties);
    object(properties, &[])
}

pub(super) fn versions() -> Value {
    let mut properties = Map::new();
    properties.insert("id".into(), id());
    page(&mut properties);
    object(properties, &["id"])
}

pub(super) fn edit() -> Value {
    let mut properties = target();
    properties.insert(
        "purpose".into(),
        json!({ "type": "string", "minLength": 1, "description": "The new purpose" }),
    );
    properties.insert(
        "content".into(),
        json!({ "type": "string", "minLength": 1, "description": "The whole new content" }),
    );
    properties.insert("composes".into(), composes());
    debug_assert!(EDITABLE.iter().all(|f| properties.contains_key(*f)));
    object(properties, &["id", "expect_version"])
}

pub(super) fn remove() -> Value {
    object(target(), &["id", "expect_version"])
}

pub(super) fn compose() -> Value {
    json!({
        "type": "object",
        "properties": {
            "pattern": { "type": "string", "minLength": 1, "description": "The pattern's name" },
            "task_topic": {
                "type": "string",
                "maxLength": 256,
                "description": "A short description of the task, at most 256 characters",
            },
        },
        "required": ["pattern"],
        "additionalProperties": false,
    })
}
