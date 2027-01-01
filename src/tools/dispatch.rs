//! The per-module ROUTING: which module answers a tool's catalogue entry, and
//! which module's `call` a `tools/call` reaches.
//!
//! Its own file since yaadgaar #793, when `tools.rs` stood at 499 of its 500
//! lines and five more module stages each owed it a dispatch arm. Each module
//! keeps its own names, catalogue entries and calls in its own file
//! ([`super::task`], [`super::memory`], [`super::wiki`], [`super::block`],
//! [`super::agent_prompt`], [`super::adr`]); a new module adds one arm to each function here
//! and one field to [`Hops`]. Membership stays with [`super::SERVED`], and the
//! module a name belongs to with [`super::module_for`].

use serde_json::{json, Value};

use super::{
    adr, agent_prompt, block, is_served, list, memory, module_for, named, recall, task, wiki,
    MemoryHop, Output, ToolError, CREATE_BLOCK, CREATE_MEMORY, CREATE_TASK, EDIT_BLOCK,
    EDIT_MEMORY, EDIT_TASK, FIND_BLOCKS, FIND_MEMORIES, FIND_TASKS, LIST_PROJECTS, READ_BLOCKS,
    READ_MEMORY, READ_TASK, REMOVE_BLOCK, REMOVE_MEMORY, TRANSITION_TASK,
};
use crate::pb::yadgar::common::v1::Scope;
use crate::upstream::{
    AdrUpstream, AgentPromptUpstream, BlockUpstream, TaskUpstream, WikiUpstream,
};

/// One catalogue entry.
///
/// The name is stamped from the argument rather than repeated in each arm, so a
/// member of [`super::SERVED`] always appears under its own name. A member with
/// no arm here is a defect, and it surfaces as a MISSING SCHEMA rather than a
/// missing entry — `every_tool_declares_an_object_input_schema` fails, and
/// nothing panics in a request path.
pub(super) fn definition(name: &str) -> Value {
    let (title, description, input_schema) = match name {
        CREATE_TASK | READ_TASK | FIND_TASKS | EDIT_TASK | TRANSITION_TASK => {
            task::definition(name)
        }
        LIST_PROJECTS => list::definition(),
        CREATE_MEMORY | READ_MEMORY | FIND_MEMORIES | EDIT_MEMORY | REMOVE_MEMORY => {
            memory::definition(name)
        }
        name if wiki::TOOLS.contains(&name) => wiki::definition(name),
        CREATE_BLOCK | READ_BLOCKS | FIND_BLOCKS | EDIT_BLOCK | REMOVE_BLOCK => {
            block::definition(name)
        }
        name if agent_prompt::TOOLS.contains(&name) => agent_prompt::definition(name),
        name if adr::TOOLS.contains(&name) => adr::definition(name),
        recall::RECALL => recall::definition(),
        // Unreachable for a member of `SERVED`, and deliberately not a panic.
        _ => ("", "", Value::Null),
    };
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": input_schema,
    })
}

/// Every hop a tool reaches, as one deployment configured it.
///
/// A struct rather than one argument per hop, so a module added later adds a
/// field here rather than a ninth positional argument to [`call`]. `wiki` and
/// `adr` are `None` where the deployment configured none, and their tools are
/// then unknown (ADR-1851). [`MemoryHop::queued`] routes
/// `create_memory` (queue QU8).
#[derive(Clone, Copy)]
pub struct Hops<'a> {
    pub task: &'a TaskUpstream,
    pub memory: MemoryHop<'a>,
    pub wiki: Option<&'a WikiUpstream>,
    pub block: &'a BlockUpstream,
    pub agent_prompt: &'a AgentPromptUpstream,
    pub adr: Option<&'a AdrUpstream>,
    /// `None` where the deployment configured no recall (ADR-1851).
    pub recall: Option<&'a recall::Recall>,
}

/// Call one tool.
///
/// Returns the `content` payload for a successful `tools/call` result. Telemetry
/// is NOT emitted here: the record's bytes and words must measure the OUTWARD
/// JSON, which only exists once the HTTP layer has serialised the whole
/// response — measuring here would count the protobuf on the wrong side of the
/// boundary, which is the mistake D67 was written to avoid.
///
/// `reach` is the read set with the caller's names, the resolved project first
/// (ADR-1785 OQ1): `find_tasks` names a descendant's rows from it, and a by-id
/// write is checked against it ([`super::child`]).
///
/// `memory` is reached only by the five memory tools, `wiki` only by the six
/// wiki tools, `block` only by the five block tools, `agent_prompt` only by
/// the seven agent-prompt tools and `adr` only by the five adr tools:
/// [`module_for`] names the upstream.
pub async fn call(
    hops: Hops<'_>,
    scope: Scope,
    name: &str,
    args: &Value,
    reach: &[(String, String)],
) -> Result<Output, ToolError> {
    // ADR-0492'S MEMBERSHIP GATE, AND IT IS THE FIRST STATEMENT IN THE FUNCTION
    // deliberately. Nothing below dispatches for a name outside `SERVED`, and
    // the `_ =>` arm at the bottom would refuse it anyway — but this is
    // where a reader is told that the array governs CALLABILITY, which is
    // ADR-0492's actual property and the one the catalogue does not carry.
    //
    // Like the other two guards, its being the only route in is a review
    // obligation. See [`is_served`].
    if !is_served(name) {
        return Err(ToolError::Unknown(name.to_string()));
    }
    match module_for(name) {
        Some("task") => task::call(hops.task, scope, name, args, reach).await,
        Some("memory") => memory::call(hops.memory, scope, name, args)
            .await
            .map(|out| named(out, reach)),
        Some("wiki") => {
            let wiki = hops
                .wiki
                .ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            wiki::call(wiki, hops.memory.queued, scope, name, args)
                .await
                .map(|out| named(out, reach))
        }
        Some("block") => block::call(hops.block, scope, name, args)
            .await
            .map(|out| named(out, reach)),
        Some("agent-prompt") => agent_prompt::call(hops.agent_prompt, scope, name, args).await,
        Some("adr") => {
            let adr = hops
                .adr
                .ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            adr::call(adr, scope, name, args)
                .await
                .map(|out| named(out, reach))
        }
        Some("recall") => {
            let recall = hops
                .recall
                .ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            recall::call(recall, scope, args).await
        }
        // `list_projects` is served by the gateway itself (`http::listing`)
        // and never reaches here; any other name is not a tool.
        _ => Err(ToolError::Unknown(name.to_string())),
    }
}
