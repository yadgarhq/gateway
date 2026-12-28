//! The MCP tools this gateway exposes, and their dispatch to module services.
//!
//! **A tool is named as the CALLER names it**, not as the gRPC method is named.
//! D67 rolls up per `tool`, and the number a person tunes is "what did
//! `create_task` cost me" — so the label has to be the string the client sent.

use serde_json::{json, Value};

use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::taskapi::v1::{
    read_task_request::Key, task_service_client::TaskServiceClient, ReadTaskRequest,
};
use crate::upstream::{AgentPromptUpstream, BlockUpstream, TaskUpstream, WikiUpstream};

mod agent_prompt;
mod block;
mod bounded;
mod change;
mod child;
mod create;
mod fields;
mod find;
mod list;
mod memory;
mod offer;
pub(crate) mod reason;
mod tags;
mod view;
mod wiki;

pub use agent_prompt::{
    COMPOSE_AGENT_PRELUDE, CREATE_AGENT_PROMPT, EDIT_AGENT_PROMPT, FIND_AGENT_PROMPTS,
    FIND_AGENT_PROMPT_VERSIONS, READ_AGENT_PROMPT, REMOVE_AGENT_PROMPT,
};
pub use block::{CREATE_BLOCK, EDIT_BLOCK, FIND_BLOCKS, READ_BLOCKS, REMOVE_BLOCK};
use bounded::bounded;
pub use memory::{queued_catalogue, Hop as MemoryHop};
pub use offer::{offered, offered_definitions, Optional};
use view::status_name;
pub use view::TaskView;
pub use wiki::{
    CREATE_WIKI_PAGE, EDIT_WIKI_PAGE, FIND_WIKI_PAGES, FIND_WIKI_PAGE_VERSIONS, READ_WIKI_PAGE,
    REMOVE_WIKI_PAGE,
};

/// A tool's name, as a bounded value.
///
/// `&'static str` because it becomes a METRIC LABEL, and a metric label must come
/// from a closed set — the cardinality rule D67 exists to enforce. Accepting an
/// arbitrary caller string here would put one series per invented tool name into
/// Prometheus.
pub const CREATE_TASK: &str = "create_task";
pub const READ_TASK: &str = "read_task";
pub const FIND_TASKS: &str = "find_tasks";
pub const EDIT_TASK: &str = "edit_task";
pub const TRANSITION_TASK: &str = "transition_task";
/// The per-user project listing (ADR-0963 (8), `plans/team-access.md` §8).
/// THE ONE TOOL EXEMPT FROM `X-Yadgar-Project`: it names no project, so it is
/// attested without a workspace and never reaches the project validator. It is served by the
/// gateway itself from the loaded registry, so it never reaches [`call`]
/// either — see `http::listing`.
pub const LIST_PROJECTS: &str = "list_projects";
/// The five memory tools (memory M6). The names are RULED (ADR-1640): the
/// standard `create_/read_/find_/edit_/remove_` verbs, with NO alias. The
/// engine's `memorize`, `forget`, `memory_get` and `memory_update` are not tool
/// names, and a call of one is the unknown-tool error. Each reaches `memory`
/// through [`memory::call`].
pub const CREATE_MEMORY: &str = "create_memory";
pub const READ_MEMORY: &str = "read_memory";
pub const FIND_MEMORIES: &str = "find_memories";
pub const EDIT_MEMORY: &str = "edit_memory";
pub const REMOVE_MEMORY: &str = "remove_memory";

/// EVERY tool this gateway serves, stated ONCE.
///
/// **ADR-0492: an administrative verb is never a member.** Its rule is about
/// CALLABILITY, not advertisement — "an MCP tool is callable by the agent, and
/// therefore callable by anything that can influence the agent's context" — and
/// the catalogue is not what makes a verb callable. `tools_call`
/// (`http.rs:1051`) never reads [`definitions`]; it gates on [`label_for`] and
/// [`module_for`] and dispatches through [`call`]'s own match. Those were four
/// independent literals, so a verb wired into three of them was fully callable,
/// absent from `tools/list`, and green on every check that existed.
/// `create_project` is NOT a member (ADR-1784, R4): only a human creates a
/// project, through the CLI and `POST /project/create`, so no agent's catalogue
/// names it.
///
/// This array is the MEMBERSHIP AUTHORITY, not a payload source. [`module_for`],
/// [`definitions`] and [`call`] each keep their own per-tool body — no array of
/// names yields a module string, a JSON schema, or a dispatch — but each gates
/// on membership here first, so a name outside this array reaches none of them.
/// **Adding a tool anywhere is adding it HERE.**
///
/// **CO-CHANGE (ledger 1550): the client's rules ship in the binary and name
/// these tools.** `yadgarhq/yadgar` `src/install/rules.rs` and
/// `assets/rules.md` list the served tool names. Adding, removing or renaming a
/// member here changes what those rules must say — change them in the same
/// release, or a rename recreates ledger 1543.
/// The six wiki tools (wiki W6, ADR-1671) and the seven agent-prompt tools
/// (agent-prompt AP6, ADR-1684) are members whether or not the deployment
/// configured their module: membership is what the code serves, and
/// [`offered`] is what one deployment advertises (ADR-1851).
pub const SERVED: [&str; 29] = [
    CREATE_TASK,
    READ_TASK,
    FIND_TASKS,
    EDIT_TASK,
    TRANSITION_TASK,
    LIST_PROJECTS,
    CREATE_MEMORY,
    READ_MEMORY,
    FIND_MEMORIES,
    EDIT_MEMORY,
    REMOVE_MEMORY,
    CREATE_WIKI_PAGE,
    READ_WIKI_PAGE,
    FIND_WIKI_PAGES,
    FIND_WIKI_PAGE_VERSIONS,
    EDIT_WIKI_PAGE,
    REMOVE_WIKI_PAGE,
    CREATE_BLOCK,
    READ_BLOCKS,
    FIND_BLOCKS,
    EDIT_BLOCK,
    REMOVE_BLOCK,
    CREATE_AGENT_PROMPT,
    READ_AGENT_PROMPT,
    FIND_AGENT_PROMPTS,
    FIND_AGENT_PROMPT_VERSIONS,
    EDIT_AGENT_PROMPT,
    REMOVE_AGENT_PROMPT,
    COMPOSE_AGENT_PRELUDE,
];

/// Whether `name` is a tool this gateway serves.
///
/// **THE GUARD BEING THE ONLY ROUTE INTO EACH FUNCTION BELOW IS A REVIEW
/// OBLIGATION, NOT AN ASSERTED ONE**, and it is stated here rather than left to
/// be discovered.
/// `the_served_set_is_the_task_tools_list_projects_and_the_module_tools`
/// bounds the ARRAY; nothing bounds the derivation. A `match` arm added AHEAD
/// of one of these calls makes a verb reachable with the array untouched, and
/// the tests catch it only if the verb happens to be one they probe by name.
/// Read the diff.
fn is_served(name: &str) -> bool {
    SERVED.contains(&name)
}

/// Resolve a caller-supplied name to the bounded label, or refuse it.
///
/// A lookup in [`SERVED`] rather than a match of its own, because the answer IS
/// the name — every arm this replaced read `CREATE_TASK => Some(CREATE_TASK)`.
/// `.copied()` turns the `&&'static str` the iterator yields into the
/// `&'static str` a metric label needs.
pub fn label_for(name: &str) -> Option<&'static str> {
    SERVED.iter().find(|&&served| served == name).copied()
}

/// Whether a tool writes. Decides `CallRecord.kind`, and a wrong answer here
/// makes read and write traffic indistinguishable in the roll-ups.
///
/// **FAIL CLOSED: THE READS ARE THE LIST.** A tool added to [`SERVED`] and not
/// classified here is a write, so it spends the write bucket and reports as
/// write traffic until somebody says otherwise. The opposite default would let
/// a new writing tool pass as a read.
pub fn is_write(name: &str) -> bool {
    !matches!(
        name,
        READ_TASK
            | FIND_TASKS
            | LIST_PROJECTS
            | READ_MEMORY
            | FIND_MEMORIES
            | READ_WIKI_PAGE
            | FIND_WIKI_PAGES
            | FIND_WIKI_PAGE_VERSIONS
            | READ_BLOCKS
            | FIND_BLOCKS
            | READ_AGENT_PROMPT
            | FIND_AGENT_PROMPTS
            | FIND_AGENT_PROMPT_VERSIONS
            | COMPOSE_AGENT_PRELUDE
    )
}

/// The MODULE a tool belongs to, as a bounded value.
///
/// D74 keys a token bucket on `(user, module, kind)`, so this is the second half
/// of that key — and it is `&'static str` from a closed set for the same reason
/// [`label_for`] is: an arbitrary caller string here would put one bucket, and
/// one metric series, per invented name.
///
/// It is a real mapping since memory M6: the five memory tools are `memory`'s,
/// so their reads spend `memory.read` and their writes `memory.write`, and
/// neither spends `task`'s. [`call`] routes on the same answer, so the bucket a
/// call spends and the upstream it reaches cannot disagree.
pub fn module_for(name: &str) -> Option<&'static str> {
    // ADR-0492's membership gate, FIRST. The body below is this function's own
    // and stays so — `"task"` is a string no array of tool names produces — but
    // a name outside `SERVED` never reaches it.
    if !is_served(name) {
        return None;
    }
    match name {
        CREATE_TASK | READ_TASK | FIND_TASKS | EDIT_TASK | TRANSITION_TASK => Some("task"),
        // Its own D74 bucket, so listing never spends `task`'s; an unconfigured
        // `project.read` pair takes the configured fallback (`Limits::effective`).
        LIST_PROJECTS => Some("project"),
        CREATE_MEMORY | READ_MEMORY | FIND_MEMORIES | EDIT_MEMORY | REMOVE_MEMORY => Some("memory"),
        name if wiki::TOOLS.contains(&name) => Some("wiki"),
        CREATE_BLOCK | READ_BLOCKS | FIND_BLOCKS | EDIT_BLOCK | REMOVE_BLOCK => Some("block"),
        name if agent_prompt::TOOLS.contains(&name) => Some("agent-prompt"),
        _ => None,
    }
}

/// The `tools/list` payload.
///
/// `inputSchema` is REQUIRED and must be a valid JSON Schema object — not null,
/// not absent. Clients drive argument collection from it.
///
/// The NAME LIST is [`SERVED`], iterated in order; the descriptions and schemas
/// are [`definition`]'s, per tool. So the catalogue cannot advertise a name the
/// membership authority does not carry, and cannot silently drop one it does.
pub fn definitions() -> Value {
    Value::Array(SERVED.iter().map(|&name| definition(name)).collect())
}

/// One catalogue entry.
///
/// The name is stamped from the argument rather than repeated in each arm, so a
/// member of [`SERVED`] always appears under its own name. A member with no arm
/// here is a defect, and it surfaces as a MISSING SCHEMA rather than a missing
/// entry — `every_tool_declares_an_object_input_schema` fails, and nothing
/// panics in a request path.
fn definition(name: &str) -> Value {
    let (title, description, input_schema) = match name {
        CREATE_TASK => (
            "Create a task",
            "Create a task in the caller's project. \
             The id, number and version are assigned by the module.",
            create::schema(),
        ),
        READ_TASK => (
            "Read a task",
            "Read one task by its id or by its per-project number.",
            json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "URN, e.g. yadgar:task:0192..." },
                    "number": { "type": "integer", "description": "Per-project task number" },
                },
            }),
        ),
        FIND_TASKS => (
            "Find tasks",
            "List tasks visible to the caller, oldest first (by id, a UUIDv7 \
             timestamp; task-db runs 2 replicas, so ids are ordered to the \
             millisecond across replicas, not strictly by number). \
             Filter by status with `statuses`; ask for `fields: \"summary\"` to \
             leave out bodies, tags and links, or `fields: \"index\"` for \
             number, status and title only. A listing reaches the caller's \
             project and the projects below it, but edit_task and \
             transition_task resolve a number in the caller's exact project \
             only. So an index row from another project carries its \
             `project_id`: to edit or move that task, use its id (from \
             `fields: \"summary\"`), or work from that project.",
            find::schema(),
        ),
        EDIT_TASK => (
            "Edit a task",
            "Change a task's title, body, or both. Name the task by id or by \
             number, not both. Only the fields sent are written; send at least \
             one. Status is changed with transition_task, never here. Refused if \
             the task's version is not expect_version, or if the body does not \
             match expect_body_sha256. To change part of a body, send `patch` \
             instead of `body`: a literal (not regex) replace of every \
             occurrence of `old` by `new`, refused unless `old` occurs exactly \
             expect_count times (counted non-overlapping, left to right). With \
             a patch, expect_body_sha256 is the hash of the pre-edit body as \
             read, and patch.expect_new_sha256 is the hash of `new`. `old` and \
             `new` are at most 65536 bytes each. A refusal a program can act on \
             starts with a reason token and a colon: VERSION_MISMATCH (re-read, \
             then retry with the version you see), PATCH_COUNT_MISMATCH, \
             PATCH_RESULT_TOO_LARGE, BODY_SHA256_MISMATCH or \
             PATCH_NEW_SHA256_MISMATCH. Any other refusal carries no token.",
            change::edit_schema(),
        ),
        TRANSITION_TASK => (
            "Transition a task",
            "Move a task to another status. Name the task by id or by number, \
             not both. The module decides which moves are legal. Refused if the \
             task's version is not expect_version.",
            json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "URN, e.g. yadgar:task:0192..." },
                    "number": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Per-project task number, instead of id",
                    },
                    "expect_version": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "The version last read; the move is refused if it moved",
                    },
                    "to": {
                        "type": "string",
                        "enum": change::TARGETS,
                        "description": "The status to move to",
                    },
                },
                "required": ["expect_version", "to"],
            }),
        ),
        LIST_PROJECTS => list::definition(),
        CREATE_MEMORY | READ_MEMORY | FIND_MEMORIES | EDIT_MEMORY | REMOVE_MEMORY => {
            memory::definition(name)
        }
        name if wiki::TOOLS.contains(&name) => wiki::definition(name),
        CREATE_BLOCK | READ_BLOCKS | FIND_BLOCKS | EDIT_BLOCK | REMOVE_BLOCK => {
            block::definition(name)
        }
        name if agent_prompt::TOOLS.contains(&name) => agent_prompt::definition(name),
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

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    /// The caller's fault: bad arguments. Becomes a tool-level failure
    /// (`isError: true`) rather than a protocol error, because the request was
    /// well-formed MCP — it is the tool that could not run.
    #[error("{0}")]
    Invalid(String),

    /// The upstream module's fault, or the network's, or a refusal the module
    /// answered. Rendered by [`reason::upstream_text`].
    #[error("{}", reason::upstream_text(.0))]
    Upstream(#[from] tonic::Status),

    #[error("unknown tool: {0}")]
    Unknown(String),
}

/// The `content` payload for one tool call, and how many records it carried.
///
/// **The row count is returned rather than dropped**, which is the whole reason
/// this is a pair. `CallRecord.rows_returned` was `0` on every gateway call while
/// `find_tasks` knew `resp.tasks.len()` and discarded it — so D67 could say what
/// a call cost in bytes and never how much it fetched, and "twenty tasks" and
/// "one task" were indistinguishable in the roll-ups.
pub struct Output {
    pub content: Value,
    pub rows: u32,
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
/// write is checked against it ([`child`]).
///
/// `memory` is reached only by the five memory tools, `wiki` only by the six
/// wiki tools, `block` only by the five block tools and `agent_prompt` only by
/// the seven agent-prompt tools: [`module_for`] names the upstream. `wiki` and
/// `agent_prompt` are `None` where the deployment configured none, and their
/// tools are then unknown (ADR-1851). [`MemoryHop::queued`] routes
/// `create_memory` (queue QU8).
///
#[allow(clippy::too_many_arguments)] // One per hop the tools reach, then the call.
pub async fn call(
    task: &TaskUpstream,
    memory: MemoryHop<'_>,
    wiki: Option<&WikiUpstream>,
    block: &BlockUpstream,
    agent_prompt: Option<&AgentPromptUpstream>,
    scope: Scope,
    name: &str,
    args: &Value,
    reach: &[(String, String)],
) -> Result<Output, ToolError> {
    // ADR-0492'S MEMBERSHIP GATE, AND IT IS THE FIRST STATEMENT IN THE FUNCTION
    // deliberately. Nothing below dispatches for a name outside `SERVED`, and
    // the `other =>` arm at the bottom would refuse it anyway — but this is
    // where a reader is told that the array governs CALLABILITY, which is
    // ADR-0492's actual property and the one the catalogue does not carry.
    //
    // Like the other two guards, its being the only route in is a review
    // obligation. See [`is_served`].
    if !is_served(name) {
        return Err(ToolError::Unknown(name.to_string()));
    }
    match module_for(name) {
        Some("memory") => return memory::call(memory, scope, name, args).await,
        Some("wiki") => {
            let wiki = wiki.ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            return wiki::call(wiki, memory.queued, scope, name, args).await;
        }
        Some("block") => return block::call(block, scope, name, args).await,
        Some("agent-prompt") => {
            let hop = agent_prompt.ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            return agent_prompt::call(hop, scope, name, args).await;
        }
        _ => {}
    }

    // ONE DEADLINE FOR THE CALL, built before its own work (ADR-1019): the
    // chart's `task.requestTimeoutSeconds`, which `bounded` also SENDS.
    let deadline = yadgar_dial::Deadline::after(task.timeout());
    // The request id and tool `bounded` logs, read before `scope` moves.
    let who = (scope.request_id.clone(), name);
    let mut client = TaskServiceClient::new(crate::upstream::request_id::carrying(
        task.channel(),
        &scope.request_id,
    ));

    match name {
        CREATE_TASK => {
            let request = create::request(scope, args, crate::idempotency_key)?;
            let resp = bounded(task, deadline, &who, request, |r| client.create_task(r))
                .await?
                .into_inner();
            let meta = resp.meta.unwrap_or_default();
            Ok(Output {
                content: json!({ "id": meta.id, "number": resp.number, "version": meta.version }),
                // One task created is one row written.
                rows: 1,
            })
        }

        READ_TASK => {
            // Exactly one key, and saying so is the contract: the proto models it
            // as a oneof, so sending both is not expressible and sending neither
            // has no meaning.
            let key = match (
                args.get("id").and_then(Value::as_str),
                args.get("number").and_then(Value::as_u64),
            ) {
                (Some(id), None) => Key::Id(id.to_string()),
                (None, Some(n)) => Key::Number(n as u32),
                (Some(_), Some(_)) => {
                    return Err(ToolError::Invalid("give `id` or `number`, not both".into()))
                }
                (None, None) => {
                    return Err(ToolError::Invalid("`id` or `number` is required".into()))
                }
            };
            let request = ReadTaskRequest {
                scope: Some(scope),
                key: Some(key),
            };
            let resp = bounded(task, deadline, &who, request, |r| client.read_task(r))
                .await?
                .into_inner();
            Ok(Output {
                content: serde_json::to_value(TaskView::full(resp.task)).unwrap_or(Value::Null),
                rows: 1,
            })
        }

        FIND_TASKS => {
            let scope_project = scope.project_id.clone();
            let (request, fields) = find::request(scope, args)?;
            let resp = bounded(task, deadline, &who, request, |r| client.find_tasks(r))
                .await?
                .into_inner();
            Ok(find::output(resp, fields, &scope_project, reach))
        }

        EDIT_TASK | TRANSITION_TASK => {
            child::refuse_child_row(&mut client, task, deadline, &scope, args, reach).await?;
            if name == EDIT_TASK {
                change::edit(&mut client, task, deadline, scope, args).await
            } else {
                change::transition(&mut client, task, deadline, scope, args).await
            }
        }

        other => Err(ToolError::Unknown(other.to_string())),
    }
}

#[cfg(test)]
mod tests;
