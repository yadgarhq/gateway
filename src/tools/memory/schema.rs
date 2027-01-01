//! The memory tools' descriptions and `inputSchema`s.
//!
//! Kept beside [`super::args`], which enforces them, so the two change
//! together. Every schema says `additionalProperties: false`, and
//! `args::only` refuses the same keys at call time.

use serde_json::{json, Value};

use super::args::{BATCH_MAX, EDITABLE, VISIBILITIES};

/// ADR-1639 MQ4, stated on both tools that write tags. A macro because
/// `concat!` takes literals only.
macro_rules! proposed_tags {
    () => {
        "A new tag name on a PRIVATE or TEAM memory becomes a PROPOSED tag that \
         administrators see; they never see the memory."
    };
}

pub(super) const CREATE: &str = concat!(
    "Create a memory in the caller's project: a working fact or gotcha worth keeping \
     across sessions. The id and version are assigned by the module. The answer carries \
     id, version, project_id and each tag as resolved, with its status (canonical, \
     proposed, alias or retired). Tags are names. ",
    proposed_tags!(),
    " Without `visibility`, a memory in an organisation project is PROJECT and any other \
     is PRIVATE; TEAM needs `team_id`. content, anchor_reason and tags are scanned for \
     secrets: a match is refused with a message starting SECRET_DETECTED:, and a scan \
     that cannot finish with SECRET_SCAN_INCOMPLETE:. Nothing is stored either way.\n",
    // The one-line pointer every `create_*` tool carries (ADR-1640).
    "Where a capture belongs: see the capture-routing block."
);

/// `create_memory`'s description where the deployment queues it (queue QU8,
/// ADR-1701): the answer is the job, and a refusal arrives later as a notice.
pub(super) const CREATE_QUEUED: &str = concat!(
    "Create a memory in the caller's project: a working fact or gotcha worth keeping \
     across sessions. The write is queued: the answer is {\"queued\":true,\"job_id\",\
     \"idempotency_key\"}, and the id is assigned when the job is applied. A write the \
     module refuses later comes back on a later answer as a notice that names the \
     idempotency_key. If the notice's reason is GAVE_UP, or the answer to this call was \
     lost, send the same arguments again under the same idempotency_key. For any other \
     reason nothing was stored: fix the content and create the memory again under a new \
     key. A DIFFERENT_REQUEST refusal means a different payload holds the key until its \
     claim expires, so use a new key for the new request. If the notice or answer names \
     a target_urn, read the target by it. Tags are names. ",
    proposed_tags!(),
    " Without `visibility`, a memory in an organisation project is PROJECT and any other \
     is PRIVATE; TEAM needs `team_id`. content, anchor_reason and tags are scanned for \
     secrets: a match is refused with a message starting SECRET_DETECTED:, and a scan \
     that cannot finish with SECRET_SCAN_INCOMPLETE:. Nothing is stored either way.\n",
    "Where a capture belongs: see the capture-routing block."
);

/// The queued `create_memory`'s `idempotency_key` text (ADR-1860): the queue
/// holds the key only while the job is pending (queue-db intake replays a
/// pending row; settle deletes it). The synchronous tools keep
/// [`idempotency_key`]'s text: there the claim commits with the row.
pub(super) const IDEMPOTENCY_QUEUED: &str = "Makes a retry safe. While the queued job is \
     pending, the same key with the same arguments returns the same job_id, and with \
     different arguments it is refused. Once the job settles, a resend under the same key \
     is a new job with a new job_id. Omit it and the gateway uses a fresh key per call";

pub(super) const READ: &str = "Read memories by id. Send `id` for one memory, or `ids` for up \
     to 500; not both. A batch answer is sparse and unordered: match by id. An id that \
     is deleted, expired or out of reach is not found. Tags are shown as names; when \
     tag names cannot be read, tags are ids and `warnings` says so.";

pub(super) const FIND: &str = "List the memories visible to the caller in the caller's \
     project, oldest first (by id, a UUIDv7 timestamp). Each row carries id, version, tags, is_anchor and \
     updated_at, never content: use read_memory for content. The answer carries the \
     project_id it lists. Page with `page_size` and the previous answer's \
     `next_page_token`.";

pub(super) const EDIT: &str = concat!(
    "Change a memory. Only the fields sent are written: the fields named are the update \
     mask. Send at least one of content, tags, source_path, provenance_agent, is_anchor, \
     anchor_reason or valid_until. null on source_path, provenance_agent, anchor_reason \
     or valid_until clears it. Setting is_anchor to false also clears anchor_reason. \
     Refused if the memory's version is not expect_version: re-read, then retry with the \
     version you see. ",
    proposed_tags!(),
    " Changed content, anchor_reason and tags are scanned for secrets: a match is \
     refused with a message starting SECRET_DETECTED:, and a scan that cannot finish \
     with SECRET_SCAN_INCOMPLETE:. Nothing is written either way."
);

pub(super) const REMOVE: &str = "Remove a memory. Only its owner may remove it; the removal \
     is soft. Refused if the memory's version is not expect_version.";

fn idempotency_key() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 255,
        "pattern": "^[!-~]+$",
        "description": "Makes a retry safe: the same key with the same arguments \
                        returns the first call's answer; the same key with different \
                        arguments is refused. Omit it and the gateway uses a fresh key \
                        per call",
    })
}

/// The fields a create and an edit share.
fn fields() -> serde_json::Map<String, Value> {
    let nullable =
        |description: &str| json!({ "type": ["string", "null"], "description": description });
    let mut out = serde_json::Map::new();
    out.insert(
        "content".into(),
        json!({ "type": "string", "description": "The memory itself" }),
    );
    out.insert(
        "tags".into(),
        json!({
            "type": "array",
            "items": { "type": "string" },
            "description": "Tag names, resolved through the tag vocabulary",
        }),
    );
    out.insert(
        "source_path".into(),
        nullable("A real file path the memory is about, used only for staleness detection"),
    );
    out.insert(
        "provenance_agent".into(),
        nullable("Which agent produced the memory"),
    );
    out.insert(
        "is_anchor".into(),
        json!({ "type": "boolean", "description": "Exempt from heat decay" }),
    );
    out.insert(
        "anchor_reason".into(),
        nullable("Why the memory is an anchor, at most 1024 bytes"),
    );
    out.insert(
        "valid_until".into(),
        nullable("RFC 3339 time after which the memory is hidden, e.g. 2027-01-31T00:00:00Z"),
    );
    out.insert("idempotency_key".into(), idempotency_key());
    debug_assert!(EDITABLE.iter().all(|f| out.contains_key(*f)));
    out
}

pub(super) fn create() -> Value {
    let mut properties = fields();
    // An edit may leave content out; a create may not send it empty.
    properties.insert(
        "content".into(),
        json!({ "type": "string", "minLength": 1, "description": "The memory itself" }),
    );
    properties.insert(
        "visibility".into(),
        json!({
            "type": "string",
            "enum": VISIBILITIES,
            "description": "Who may read it. Omit for the project's default",
        }),
    );
    properties.insert(
        "team_id".into(),
        json!({ "type": "string", "description": "The team, with visibility team only" }),
    );
    json!({
        "type": "object",
        "properties": properties,
        "required": ["content"],
        "additionalProperties": false,
    })
}

pub(super) fn read() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": { "type": "string", "description": "URN, e.g. yadgar:memory:0192..." },
            "ids": {
                "type": "array",
                "items": { "type": "string" },
                "minItems": 1,
                "maxItems": BATCH_MAX,
                "description": "Up to 500 ids, instead of id",
            },
        },
        "additionalProperties": false,
    })
}

pub(super) fn find() -> Value {
    json!({
        "type": "object",
        "properties": {
            "page_size": {
                "type": "integer",
                "minimum": 0,
                "description": "Maximum rows; 0 or absent lets the module choose",
            },
            "page_token": { "type": "string", "description": "The previous next_page_token" },
        },
        "additionalProperties": false,
    })
}

fn version() -> Value {
    json!({
        "type": "integer",
        "minimum": 0,
        "description": "The version last read; the write is refused if it moved",
    })
}

pub(super) fn edit() -> Value {
    let mut properties = fields();
    properties.insert(
        "id".into(),
        json!({ "type": "string", "description": "URN, e.g. yadgar:memory:0192..." }),
    );
    properties.insert("expect_version".into(), version());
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
        "properties": {
            "id": { "type": "string", "description": "URN, e.g. yadgar:memory:0192..." },
            "expect_version": version(),
            "idempotency_key": idempotency_key(),
        },
        "required": ["id", "expect_version"],
        "additionalProperties": false,
    })
}
