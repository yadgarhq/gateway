//! The seven agent-prompt tools (agent-prompt AP6, ADR-1684):
//! `create_agent_prompt`, `read_agent_prompt`, `find_agent_prompts`,
//! `find_agent_prompt_versions`, `edit_agent_prompt`, `remove_agent_prompt`
//! and `compose_agent_prelude`.
//!
//! **A SEAM, not a cut at a line count.** Every tool here reaches one upstream,
//! `agent-prompt`'s `AgentPromptService` (`yadgar.agentpromptapi.v1`), and none
//! reaches another module. Membership, labels, the bucket each spends and the
//! catalogue order stay with [`super::SERVED`] and [`super::module_for`]; this
//! module holds the names, the schemas, the requests and the answers.
//!
//! **NO `agent_dispatch_prelude`** (ADR-1684): the engine's tool is not carried
//! over and has no alias. A call of it is the unknown-tool error.
//!
//! **ONLY `create_agent_prompt` TAKES A CALLER'S KEY.** `edit_agent_prompt` and
//! `remove_agent_prompt` send a fresh key per call, as `edit_task` does: a
//! retry of an applied change is refused on `expect_version`.
//!
//! **EVERY RPC RUNS UNDER ONE DEADLINE** of the chart's
//! `agentPrompt.requestTimeoutSeconds`, through [`super::bounded`], which sends
//! it as `grpc-timeout` (ADR-1019), as the other module tools do.
//!
//! **REQUIRED** (ADR-1851 step 3): the boot refuses a missing
//! `AGENT_PROMPT_HOST`, so every deployment offers all seven
//! (`super::offered`). An `agent-prompt` that does not answer costs these tools
//! a tool error (the dial is lazy, ADR-0532).

use serde_json::Value;

use super::{bounded, Output, ToolError};
use crate::pb::yadgar::agentpromptapi::v1::agent_prompt_service_client::AgentPromptServiceClient;
use crate::pb::yadgar::common::v1::Scope;
use crate::upstream::AgentPromptUpstream;

mod args;
mod schema;
mod view;

/// The seven names (ADR-1684, ADR-1640: the standard verbs, no alias).
pub const CREATE_AGENT_PROMPT: &str = "create_agent_prompt";
pub const READ_AGENT_PROMPT: &str = "read_agent_prompt";
pub const FIND_AGENT_PROMPTS: &str = "find_agent_prompts";
pub const FIND_AGENT_PROMPT_VERSIONS: &str = "find_agent_prompt_versions";
pub const EDIT_AGENT_PROMPT: &str = "edit_agent_prompt";
pub const REMOVE_AGENT_PROMPT: &str = "remove_agent_prompt";
pub const COMPOSE_AGENT_PRELUDE: &str = "compose_agent_prelude";

/// The seven, in catalogue order. [`super::SERVED`] lists the same names; this
/// array lets [`super::module_for`] and [`super::definition`] name the set once.
pub(super) const TOOLS: [&str; 7] = [
    CREATE_AGENT_PROMPT,
    READ_AGENT_PROMPT,
    FIND_AGENT_PROMPTS,
    FIND_AGENT_PROMPT_VERSIONS,
    EDIT_AGENT_PROMPT,
    REMOVE_AGENT_PROMPT,
    COMPOSE_AGENT_PRELUDE,
];

/// One agent-prompt tool's catalogue entry: its title, description and
/// `inputSchema`. The name is stamped by [`super::definition`].
pub(super) fn definition(name: &str) -> (&'static str, &'static str, Value) {
    match name {
        CREATE_AGENT_PROMPT => ("Create an agent prompt", schema::CREATE, schema::create()),
        READ_AGENT_PROMPT => ("Read an agent prompt", schema::READ, schema::read()),
        FIND_AGENT_PROMPTS => ("Find agent prompts", schema::FIND, schema::find()),
        FIND_AGENT_PROMPT_VERSIONS => (
            "Find an agent prompt's versions",
            schema::VERSIONS,
            schema::versions(),
        ),
        EDIT_AGENT_PROMPT => ("Edit an agent prompt", schema::EDIT, schema::edit()),
        REMOVE_AGENT_PROMPT => ("Remove an agent prompt", schema::REMOVE, schema::remove()),
        COMPOSE_AGENT_PRELUDE => (
            "Compose a dispatch prelude",
            schema::COMPOSE,
            schema::compose(),
        ),
        _ => ("", "", Value::Null),
    }
}

/// Call one agent-prompt tool.
///
/// Every argument check runs BEFORE the client is used, so a refused call
/// reaches no upstream. The scope is the attested one, forwarded unchanged.
pub(super) async fn call(
    upstream: &AgentPromptUpstream,
    scope: Scope,
    name: &str,
    args: &Value,
) -> Result<Output, ToolError> {
    let deadline = yadgar_dial::Deadline::after(upstream.timeout());
    let who = (scope.request_id.clone(), name);
    let mut client = AgentPromptServiceClient::new(crate::upstream::request_id::carrying(
        upstream.channel(),
        &scope.request_id,
    ));
    let up = upstream;
    match name {
        CREATE_AGENT_PROMPT => {
            let request = args::create(scope, args, crate::idempotency_key)?;
            let resp = bounded(up, deadline, &who, request, |r| {
                client.create_agent_prompt(r)
            })
            .await?
            .into_inner();
            Ok(view::created(resp.meta.unwrap_or_default()))
        }
        READ_AGENT_PROMPT => {
            let request = args::read(scope, args)?;
            let resp = bounded(up, deadline, &who, request, |r| client.read_agent_prompt(r))
                .await?
                .into_inner();
            Ok(view::read(resp.prompt.unwrap_or_default()))
        }
        FIND_AGENT_PROMPTS => {
            let request = args::find(scope, args)?;
            let resp = bounded(up, deadline, &who, request, |r| {
                client.find_agent_prompts(r)
            })
            .await?
            .into_inner();
            Ok(view::found(resp))
        }
        FIND_AGENT_PROMPT_VERSIONS => {
            let request = args::versions(scope, args)?;
            let resp = bounded(up, deadline, &who, request, |r| {
                client.list_agent_prompt_versions(r)
            })
            .await?
            .into_inner();
            Ok(view::versions(resp))
        }
        EDIT_AGENT_PROMPT => {
            let request = args::edit(scope, args, crate::idempotency_key)?;
            let resp = bounded(up, deadline, &who, request, |r| client.edit_agent_prompt(r))
                .await?
                .into_inner();
            Ok(view::edited(resp.meta.unwrap_or_default()))
        }
        REMOVE_AGENT_PROMPT => {
            let request = args::remove(scope, args, crate::idempotency_key)?;
            let id = request.id.clone();
            bounded(up, deadline, &who, request, |r| {
                client.remove_agent_prompt(r)
            })
            .await?;
            Ok(Output {
                content: serde_json::json!({ "id": id, "removed": true }),
                rows: 1,
            })
        }
        COMPOSE_AGENT_PRELUDE => {
            let request = args::compose(scope, args)?;
            let resp = bounded(up, deadline, &who, request, |r| client.compose_prelude(r))
                .await?
                .into_inner();
            Ok(view::composed(resp))
        }
        other => Err(ToolError::Unknown(other.to_string())),
    }
}
