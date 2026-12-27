//! The answers the agent-prompt tools give.
//!
//! Built by hand rather than serialised from the generated types, for
//! [`super::super::TaskView`]'s reason: the generated structs carry wire shapes
//! (`Option` around every message, enums as `i32`, digests as raw bytes).
//!
//! **NO HANDLE** (D77): every answer is the whole answer, never a handle to a
//! cached one. `find_agent_prompts` and `find_agent_prompt_versions` rows
//! carry no content: use `read_agent_prompt`.

use serde_json::{json, Value};

use super::super::tags::time;
use super::super::Output;
use crate::pb::yadgar::agentprompt::v1::{
    AgentPrompt, AgentPromptSummary, AgentPromptVersionSummary, Kind,
};
use crate::pb::yadgar::agentpromptapi::v1::{
    ComposePreludeResponse, FindAgentPromptsResponse, ListAgentPromptVersionsResponse,
};
use crate::pb::yadgar::common::v1::{Level, Meta};

/// An enum value's own name, lowercased, its prefix stripped.
fn named(name: Option<&str>, prefix: &str) -> String {
    name.map(|n| n.trim_start_matches(prefix).to_ascii_lowercase())
        .unwrap_or_else(|| "unspecified".into())
}

fn level(level: i32) -> String {
    named(
        Level::try_from(level).ok().map(|l| l.as_str_name()),
        "LEVEL_",
    )
}

fn kind(kind: i32) -> String {
    named(Kind::try_from(kind).ok().map(|k| k.as_str_name()), "KIND_")
}

/// 32 raw bytes as 64 lowercase hex characters, what `sha256sum` prints.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `create_agent_prompt`'s answer: the id, the version and the level.
///
/// **THE LEVEL IS `user`, STATED, NOT READ**: `CreateAgentPromptResponse`
/// carries only `Meta`, and the API makes every write a USER row (ADR-1618,
/// ADR-1683: "a write makes a USER row").
pub(super) fn created(meta: Meta) -> Output {
    Output {
        content: json!({ "id": meta.id, "version": meta.version, "level": "user" }),
        rows: 1,
    }
}

/// `edit_agent_prompt`'s answer: the id and the new version.
pub(super) fn edited(meta: Meta) -> Output {
    Output {
        content: json!({ "id": meta.id, "version": meta.version }),
        rows: 1,
    }
}

/// `read_agent_prompt`: the prompt whole, its content untruncated.
pub(super) fn read(p: AgentPrompt) -> Output {
    let meta = p.meta.unwrap_or_default();
    Output {
        content: json!({
            "id": meta.id,
            "version": meta.version,
            "level": level(p.level),
            "kind": kind(p.kind),
            "name": p.name,
            "purpose": p.purpose,
            "composes": p.composes,
            "content": p.content,
            "content_bytes": p.content_bytes,
            "content_sha256": hex(&p.content_sha256),
        }),
        rows: 1,
    }
}

fn summary(s: AgentPromptSummary) -> Value {
    json!({
        "id": s.id,
        "name": s.name,
        "level": level(s.level),
        "kind": kind(s.kind),
        "purpose": s.purpose,
        "version": s.version,
        "content_bytes": s.content_bytes,
        "shadowed": s.shadowed,
    })
}

/// A listing's rows under `key`, then the next page token when there is one.
fn paged(key: &str, rows: Vec<Value>, next_page_token: String) -> Output {
    let count = rows.len() as u32;
    let mut content = json!({ key: rows });
    if !next_page_token.is_empty() {
        content["next_page_token"] = next_page_token.into();
    }
    Output {
        content,
        rows: count,
    }
}

/// `find_agent_prompts`: the summaries.
pub(super) fn found(resp: FindAgentPromptsResponse) -> Output {
    let rows = resp.prompts.into_iter().map(summary).collect();
    paged("prompts", rows, resp.next_page_token)
}

fn version(v: AgentPromptVersionSummary) -> Value {
    json!({
        "version": v.version,
        "updated_by": v.updated_by,
        "created_at": time(v.created_at),
    })
}

/// `find_agent_prompt_versions`: the versions, newest first as the module
/// sent them.
pub(super) fn versions(resp: ListAgentPromptVersionsResponse) -> Output {
    let rows = resp.versions.into_iter().map(version).collect();
    paged("versions", rows, resp.next_page_token)
}

/// `compose_agent_prelude`: **THE TEXT, BYTE FOR BYTE, AND NOTHING AFTER IT.**
/// The content is a JSON string, which `http::call::shape` sends as the text
/// item as it is, not as JSON. The parts are not answered: the prelude names
/// what it composed.
pub(super) fn composed(resp: ComposePreludeResponse) -> Output {
    let rows = resp.parts.len() as u32;
    Output {
        content: Value::String(resp.text),
        rows,
    }
}
