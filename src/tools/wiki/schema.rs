//! The wiki tools' descriptions and `inputSchema`s.
//!
//! Kept beside [`super::args`], which enforces them, so the two change
//! together. Every schema says `additionalProperties: false`, and the
//! argument readers refuse the same keys at call time.

use serde_json::{json, Map, Value};

use super::super::fields::VISIBILITIES;
use super::args::{BATCH_MAX, EDITABLE};

/// The secret-scan sentence both writing tools carry (ADR-1672, WO3).
macro_rules! scanned {
    () => {
        "name, title, content, category, tags, links and a patch's new text are scanned \
         for secrets: a match is refused with a message starting SECRET_DETECTED:, and a \
         scan that cannot finish with SECRET_SCAN_INCOMPLETE:. Nothing is written either \
         way. Content over 65,536 bytes is written, and the answer carries a LARGE_PAGE: \
         warning."
    };
}

/// `create_wiki_page`'s `idempotency_key` text (ADR-1860): the queue holds the
/// key only while the job is pending (queue-db intake replays a pending row;
/// settle deletes it).
const IDEMPOTENCY_QUEUED: &str = "Makes a retry safe. While the queued job is pending, the \
     same key with the same arguments returns the same job_id, and with different arguments \
     it is refused. Once the job settles, a resend under the same key is a new job with a \
     new job_id. Omit it and the gateway uses a fresh key per call";

pub(super) const CREATE: &str = concat!(
    "Create a wiki page in the caller's project: curated, durable knowledge such as a \
     convention, a runbook or how a mechanism works. The write is queued: the answer is \
     {\"queued\":true,\"job_id\",\"idempotency_key\"} and any warnings, and the id is \
     assigned when the job is applied. A write the module refuses later comes back on a \
     later answer as a notice that names the idempotency_key. If the notice's reason is \
     GAVE_UP, or the answer to this call was lost, send the same arguments again under \
     the same idempotency_key. For any other reason nothing was stored: fix the content \
     and create the page again under a new key. A DIFFERENT_REQUEST refusal means a \
     different payload holds the key until its claim expires, so use a new key for the \
     new request. If the notice or answer names a target_urn, read the target by it. Without `visibility`, a page in an organisation \
     project is PROJECT: the project's teams can read it unless you set visibility to \
     private. In any other project it is PRIVATE. TEAM needs `team_id`. ",
    scanned!(),
    "\n",
    // The one-line pointer every `create_*` tool carries (ADR-1640, ADR-1671).
    "Where a capture belongs: see the capture-routing block."
);

pub(super) const READ: &str = "Read wiki pages by id. Send `id` for one page, with \
     `version` for an older version of it, or `ids` for up to 500 current pages; not both. \
     The whole body is returned, unless `anchor` is sent: with `id`, a search hit's \
     `anchor` reads that section of the current version, and the answer carries id, \
     version, anchor, heading_path and content; not with `version` or `ids`. A batch \
     answer is sparse and unordered: match by id. An id that is deleted, unknown or out \
     of reach is not found. Tags are shown as names; when tag names cannot be read, tags \
     are ids and `warnings` says so.";

pub(super) const FIND: &str = "List the wiki pages visible to the caller in the caller's \
     project, oldest first. `name` matches a page name exactly; `tags` keeps only pages \
     that carry every tag named. Each row carries id, version, name, title, category, \
     tags, visibility, content_bytes and updated_at, never content: use read_wiki_page \
     for content. The answer carries the project_id it lists. Page with `page_size` and \
     the previous answer's `next_page_token`.";

pub(super) const VERSIONS: &str = "List the versions of one wiki page, newest first. Each \
     row carries version, title, updated_by, created_at and content_bytes; read one with \
     read_wiki_page and `version`. Page with `page_size` and the previous answer's \
     `next_page_token`.";

pub(super) const EDIT: &str = concat!(
    "Change a wiki page. Only the fields sent are written: the fields named are the \
     update mask. Send at least one of name, title, content, category, tags, links or \
     patch; not content and patch together, nor tags and patch. To change part of the \
     body, send `patch`: a literal replace of every occurrence of `old` by `new`, refused \
     unless `old` occurs exactly expect_count times. expect_body_sha256 is the SHA-256 of \
     the sent content, or with a patch of the stored body, as 64 lowercase hex \
     characters; patch.expect_new_sha256 is that of `new`. Refused if the page's version \
     is not expect_version. Every call is a new request: there is no idempotency key. A \
     refusal a program can act on starts with a reason token and a colon: \
     VERSION_MISMATCH (re-read, then retry with the version you see), \
     PATCH_COUNT_MISMATCH, PATCH_RESULT_TOO_LARGE, BODY_SHA256_MISMATCH or \
     PATCH_NEW_SHA256_MISMATCH. ",
    scanned!()
);

pub(super) const REMOVE: &str = "Remove a wiki page. Only its owner may remove it; the \
     removal is soft. Refused if the page's version is not expect_version. Every call is \
     a new request: there is no idempotency key.";

fn string(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

fn strings(description: &str) -> Value {
    json!({ "type": "array", "items": { "type": "string" }, "description": description })
}

fn id() -> Value {
    string("URN, e.g. yadgar:wiki:0192...")
}

fn paging(properties: &mut Map<String, Value>) {
    properties.insert(
        "page_size".into(),
        json!({
            "type": "integer",
            "minimum": 0,
            "description": "Maximum rows; 0 or absent lets the module choose",
        }),
    );
    properties.insert("page_token".into(), string("The previous next_page_token"));
}

/// The page fields a create and an edit share.
fn fields() -> Map<String, Value> {
    let mut out = Map::new();
    out.insert(
        "name".into(),
        string("Display name, not unique; at most 255 characters"),
    );
    out.insert(
        "title".into(),
        string("What a reader sees; 1 to 256 characters"),
    );
    out.insert(
        "content".into(),
        string("The page body, markdown, at most 1 MiB"),
    );
    out.insert(
        "category".into(),
        string("Free text, at most 64 characters"),
    );
    out.insert(
        "tags".into(),
        strings("Tag names, resolved through the tag vocabulary; at most 32"),
    );
    out.insert(
        "links".into(),
        strings("Outbound references as yadgar URNs; at most 100"),
    );
    out
}

pub(super) fn create() -> Value {
    let mut properties = fields();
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
        string("The team, with visibility team only"),
    );
    properties.insert(
        "idempotency_key".into(),
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": 255,
            "pattern": "^[!-~]+$",
            "description": IDEMPOTENCY_QUEUED,
        }),
    );
    json!({
        "type": "object",
        "properties": properties,
        "required": ["title", "content"],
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
                "description": "With id: the version to read; 0 or absent reads the current one",
            },
            "ids": {
                "type": "array",
                "items": { "type": "string" },
                "minItems": 1,
                "maxItems": BATCH_MAX,
                "description": "Up to 500 ids, instead of id",
            },
            "anchor": {
                "type": "string",
                "minLength": 1,
                "description": "With id: a search hit's anchor; reads that section of the current version",
            },
        },
        "additionalProperties": false,
    })
}

pub(super) fn find() -> Value {
    let mut properties = Map::new();
    properties.insert("name".into(), string("An exact page name"));
    properties.insert(
        "tags".into(),
        strings("Tag names; a page must carry every one"),
    );
    paging(&mut properties);
    json!({ "type": "object", "properties": properties, "additionalProperties": false })
}

pub(super) fn versions() -> Value {
    let mut properties = Map::new();
    properties.insert("id".into(), id());
    paging(&mut properties);
    json!({
        "type": "object",
        "properties": properties,
        "required": ["id"],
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

fn sha256(description: &str) -> Value {
    json!({ "type": "string", "pattern": "^[0-9a-f]{64}$", "description": description })
}

pub(super) fn edit() -> Value {
    let mut properties = fields();
    properties.insert(
        "patch".into(),
        json!({
            "type": "object",
            "properties": {
                "old": string("Exact text to find; no regex, no normalisation"),
                "new": string("Replacement; empty deletes"),
                "expect_count": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "How many times `old` occurs; refused otherwise",
                },
                "expect_new_sha256": sha256("SHA-256 of the exact bytes of `new`"),
            },
            "required": ["old", "new", "expect_count"],
            "additionalProperties": false,
            "description": "Literal replace inside the stored body, instead of `content`",
        }),
    );
    properties.insert("id".into(), id());
    properties.insert("expect_version".into(), version());
    properties.insert(
        "expect_body_sha256".into(),
        sha256("SHA-256 of the sent content, or with `patch` of the stored body"),
    );
    debug_assert!(EDITABLE.iter().all(|f| properties.contains_key(*f)));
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
        "properties": { "id": id(), "expect_version": version() },
        "required": ["id", "expect_version"],
        "additionalProperties": false,
    })
}
