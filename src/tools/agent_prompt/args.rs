//! The requests the agent-prompt tools build from a caller's arguments.
//!
//! Pure functions, so the request BUILT is what a test can pin. Every refusal
//! here is a [`ToolError::Invalid`], and it comes before any upstream call. The
//! readers are the shared ones in [`super::super::fields`]: an unknown argument
//! is refused, not ignored.
//!
//! **NO SECOND DEFAULT HERE** (ADR-0569): an absent `page_size` is sent as 0,
//! which the module reads as its own default. The one default this module
//! states is the plan's: `read_agent_prompt` by name with no `kind` reads a
//! PATTERN.

use prost_types::FieldMask;
use serde_json::{Map, Value};

use super::super::fields::{
    expect_version, idempotency, only, optional_string, page_size, present, required_string,
    strings,
};
use super::super::ToolError;
use crate::pb::yadgar::agentprompt::v1::Kind;
use crate::pb::yadgar::agentpromptapi::v1::{
    read_agent_prompt_request::Key, ByName, ComposePreludeRequest, CreateAgentPromptRequest,
    EditAgentPromptRequest, FindAgentPromptsRequest, ListAgentPromptVersionsRequest,
    ReadAgentPromptRequest, RemoveAgentPromptRequest,
};
use crate::pb::yadgar::common::v1::{Idempotency, Scope};

/// The kinds a caller may name, in the spelling the schema offers.
pub(super) const KINDS: [&str; 2] = ["pattern", "discipline"];

/// The fields `edit_agent_prompt` may name, in the order the mask lists them:
/// the paths `EditAgentPromptRequest.mask` allows. The kind and the name are
/// immutable.
pub(super) const EDITABLE: [&str; 3] = ["purpose", "content", "composes"];

/// `kind`, or `None` when the caller sent none.
fn kind(fields: &Map<String, Value>) -> Result<Option<Kind>, ToolError> {
    let Some(name) = optional_string(fields, "kind")? else {
        return Ok(None);
    };
    KINDS
        .contains(&name.as_str())
        .then(|| Kind::from_str_name(&format!("KIND_{}", name.to_ascii_uppercase())))
        .flatten()
        .map(Some)
        .ok_or_else(|| ToolError::Invalid(format!("`kind` must be one of {}", KINDS.join(", "))))
}

/// `create_agent_prompt`'s request. `mint` is called only when the caller sent
/// no key.
pub(super) fn create(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<CreateAgentPromptRequest, ToolError> {
    let fields = only(
        args,
        &[
            "kind",
            "name",
            "purpose",
            "content",
            "composes",
            "idempotency_key",
        ],
    )?;
    let kind = kind(fields)?.ok_or_else(|| ToolError::Invalid("`kind` is required".into()))?;
    Ok(CreateAgentPromptRequest {
        idempotency: idempotency(fields, mint)?,
        scope: Some(scope),
        kind: kind as i32,
        name: required_string(fields, "name")?,
        purpose: required_string(fields, "purpose")?,
        content: required_string(fields, "content")?,
        composes: strings(fields, "composes")?,
    })
}

/// `read_agent_prompt`: exactly one of `id` and `name`. `version` only with
/// `id`; `kind` only with `name`, PATTERN when absent.
pub(super) fn read(scope: Scope, args: &Value) -> Result<ReadAgentPromptRequest, ToolError> {
    let fields = only(args, &["id", "name", "kind", "version"])?;
    let version = present(fields, "version")
        .map(|v| {
            v.as_u64().ok_or_else(|| {
                ToolError::Invalid("`version` must be a non-negative integer".into())
            })
        })
        .transpose()?;
    let key = match (
        optional_string(fields, "id")?,
        optional_string(fields, "name")?,
    ) {
        (Some(_), Some(_)) => {
            return Err(ToolError::Invalid("give `id` or `name`, not both".into()))
        }
        (None, None) => return Err(ToolError::Invalid("`id` or `name` is required".into())),
        (Some(id), None) => {
            if present(fields, "kind").is_some() {
                return Err(ToolError::Invalid(
                    "`kind` goes with `name`, not `id`".into(),
                ));
            }
            Key::Id(id)
        }
        (None, Some(name)) => {
            if version.is_some() {
                return Err(ToolError::Invalid(
                    "`version` goes with `id`, not `name`".into(),
                ));
            }
            Key::ByName(ByName {
                kind: kind(fields)?.unwrap_or(Kind::Pattern) as i32,
                name,
            })
        }
    };
    Ok(ReadAgentPromptRequest {
        scope: Some(scope),
        key: Some(key),
        version: version.unwrap_or_default(),
    })
}

/// `find_agent_prompts`: no `kind` is every kind (the proto's zero value).
pub(super) fn find(scope: Scope, args: &Value) -> Result<FindAgentPromptsRequest, ToolError> {
    let fields = only(args, &["kind", "name_prefix", "page_size", "page_token"])?;
    Ok(FindAgentPromptsRequest {
        scope: Some(scope),
        kind: kind(fields)?.map_or(0, |k| k as i32),
        name_prefix: optional_string(fields, "name_prefix")?.unwrap_or_default(),
        page_size: page_size(fields)?,
        page_token: optional_string(fields, "page_token")?.unwrap_or_default(),
    })
}

/// `find_agent_prompt_versions`: `id` is required.
pub(super) fn versions(
    scope: Scope,
    args: &Value,
) -> Result<ListAgentPromptVersionsRequest, ToolError> {
    let fields = only(args, &["id", "page_size", "page_token"])?;
    Ok(ListAgentPromptVersionsRequest {
        scope: Some(scope),
        id: required_string(fields, "id")?,
        page_size: page_size(fields)?,
        page_token: optional_string(fields, "page_token")?.unwrap_or_default(),
    })
}

/// `edit_agent_prompt`'s request. **THE MASK IS THE SET OF FIELDS THE CALL
/// NAMES**, in [`EDITABLE`]'s order; naming none is refused. Always a fresh
/// key.
pub(super) fn edit(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<EditAgentPromptRequest, ToolError> {
    let fields = only(
        args,
        &["id", "expect_version", "purpose", "content", "composes"],
    )?;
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
    Ok(EditAgentPromptRequest {
        idempotency: Some(Idempotency { key: mint() }),
        scope: Some(scope),
        id: required_string(fields, "id")?,
        expect_version: expect_version(fields)?,
        mask: Some(FieldMask { paths }),
        purpose: optional_string(fields, "purpose")?.unwrap_or_default(),
        content: optional_string(fields, "content")?.unwrap_or_default(),
        composes: strings(fields, "composes")?,
    })
}

/// `remove_agent_prompt`'s request. Always a fresh key.
pub(super) fn remove(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<RemoveAgentPromptRequest, ToolError> {
    let fields = only(args, &["id", "expect_version"])?;
    Ok(RemoveAgentPromptRequest {
        idempotency: Some(Idempotency { key: mint() }),
        scope: Some(scope),
        id: required_string(fields, "id")?,
        expect_version: expect_version(fields)?,
    })
}

/// `compose_agent_prelude`: `pattern` is required; no `task_topic` is empty.
pub(super) fn compose(scope: Scope, args: &Value) -> Result<ComposePreludeRequest, ToolError> {
    let fields = only(args, &["pattern", "task_topic"])?;
    Ok(ComposePreludeRequest {
        scope: Some(scope),
        pattern: required_string(fields, "pattern")?,
        task_topic: optional_string(fields, "task_topic")?.unwrap_or_default(),
    })
}
