//! The MCP tools this gateway exposes, and their dispatch to module services.
//!
//! **A tool is named as the CALLER names it**, not as the gRPC method is named.
//! D67 rolls up per `tool`, and the number a person tunes is "what did
//! `create_task` cost me" — so the label has to be the string the client sent.
//!
//! Each module's names, catalogue entries and calls are in that module's own
//! file; the routing between them is [`dispatch`]'s (yaadgaar #793).

use serde_json::Value;

mod adr;
mod agent_prompt;
mod block;
mod bounded;
mod change;
mod child;
mod create;
mod dispatch;
mod fields;
mod find;
pub mod handle;
mod list;
mod memory;
mod offer;
pub(crate) mod reason;
mod recall;
mod tags;
mod task;
mod view;
mod wiki;

pub use adr::{CREATE_ADR, EDIT_ADR, FIND_ADRS, READ_ADR, TRANSITION_ADR};
pub use agent_prompt::{
    COMPOSE_AGENT_PRELUDE, CREATE_AGENT_PROMPT, EDIT_AGENT_PROMPT, FIND_AGENT_PROMPTS,
    FIND_AGENT_PROMPT_VERSIONS, READ_AGENT_PROMPT, REMOVE_AGENT_PROMPT,
};
pub use block::{CREATE_BLOCK, EDIT_BLOCK, FIND_BLOCKS, READ_BLOCKS, REMOVE_BLOCK};
use bounded::bounded;
use dispatch::definition;
pub use dispatch::{call, Hops};
pub use memory::{queued_catalogue, Hop as MemoryHop};
pub use offer::{offered, offered_definitions, Optional};
pub use recall::{Recall, RECALL};
pub use task::{CREATE_TASK, EDIT_TASK, FIND_TASKS, READ_TASK, TRANSITION_TASK};
pub use view::TaskView;
use view::{name_of, named, naming, status_name};
pub use wiki::{
    CREATE_WIKI_PAGE, EDIT_WIKI_PAGE, FIND_WIKI_PAGES, FIND_WIKI_PAGE_VERSIONS, READ_WIKI_PAGE,
    REMOVE_WIKI_PAGE,
};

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
/// these tools.** `yadgarhq/yadgar` `assets/rules.md` names the served tools,
/// and the test fixture `GATEWAY_TOOLS` in `src/install/rules/tests.rs` lists
/// them (no `rules.rs` list exists). Adding, removing or renaming a
/// member here changes what those rules must say — change them in the same
/// release, or a rename recreates ledger 1543.
/// The six wiki tools (wiki W6, ADR-1671), the five adr tools (adr S7,
/// ADR-1640) and `recall` (recall R5, D77) are members whether or not the
/// deployment configured their module: membership is what the code serves, and [`offered`] is what one
/// deployment advertises (ADR-1851).
pub const SERVED: [&str; 35] = [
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
    CREATE_ADR,
    READ_ADR,
    FIND_ADRS,
    EDIT_ADR,
    TRANSITION_ADR,
    RECALL,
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
            | READ_ADR
            | FIND_ADRS
            | RECALL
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
        name if adr::TOOLS.contains(&name) => Some("adr"),
        // Its own D74 bucket, `recall.read`: a query and an expansion each
        // spend one token (D77: "Expansion is rate limited").
        RECALL => Some("recall"),
        _ => None,
    }
}

/// The `tools/list` payload.
///
/// `inputSchema` is REQUIRED and must be a valid JSON Schema object — not null,
/// not absent. Clients drive argument collection from it.
///
/// The NAME LIST is [`SERVED`], iterated in order; the descriptions and schemas
/// are [`definition`]'s, per tool, routed in [`dispatch`]. So the catalogue
/// cannot advertise a name the membership authority does not carry, and cannot
/// silently drop one it does.
pub fn definitions() -> Value {
    Value::Array(SERVED.iter().map(|&name| definition(name)).collect())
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

#[cfg(test)]
mod tests;
