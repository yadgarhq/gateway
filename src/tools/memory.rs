//! The five memory tools (memory M6): `create_memory`, `read_memory`,
//! `find_memories`, `edit_memory` and `remove_memory`.
//!
//! **A SEAM, not a cut at a line count.** Every tool here reaches one upstream,
//! `memory`'s `MemoryService` (`yadgar.memoryapi.v1`), and none reaches `task`.
//! Membership, labels, the bucket each spends and the catalogue order stay with
//! [`super::SERVED`] and [`super::module_for`]; this module holds the schemas,
//! the requests and the answers.
//!
//! **NO ALIAS TOOLS** (ADR-1640). `memorize`, `forget`, `memory_get`,
//! `memory_update` and `recall_memory` are not names here or in `SERVED`.
//!
//! **`create_memory` IS SYNCHRONOUS** (MO4 (a)): it calls `CreateMemory` and
//! answers with the id and each tag's status. The queue plan's QU8 moves it to
//! `SubmitMemory` (ADR-1701).
//!
//! **EVERY RPC RUNS UNDER ONE DEADLINE** of the chart's
//! `memory.requestTimeoutSeconds`, through [`super::bounded`], which sends it
//! as `grpc-timeout` (ADR-1019), as the task tools do.

use serde_json::Value;

use super::{
    bounded, Output, ToolError, CREATE_MEMORY, EDIT_MEMORY, FIND_MEMORIES, READ_MEMORY,
    REMOVE_MEMORY,
};
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::memoryapi::v1::memory_service_client::MemoryServiceClient;
use crate::upstream::MemoryUpstream;

mod args;
mod schema;
mod view;

/// One memory tool's catalogue entry: its title, description and
/// `inputSchema`. The name is stamped by [`super::definition`].
pub(super) fn definition(name: &str) -> (&'static str, &'static str, Value) {
    match name {
        CREATE_MEMORY => ("Create a memory", schema::CREATE, schema::create()),
        READ_MEMORY => ("Read memories", schema::READ, schema::read()),
        FIND_MEMORIES => ("Find memories", schema::FIND, schema::find()),
        EDIT_MEMORY => ("Edit a memory", schema::EDIT, schema::edit()),
        REMOVE_MEMORY => ("Remove a memory", schema::REMOVE, schema::remove()),
        _ => ("", "", Value::Null),
    }
}

/// Call one memory tool.
///
/// Every argument check runs BEFORE the client is used, so a refused call
/// reaches no upstream. The scope is the attested one, forwarded unchanged.
pub(super) async fn call(
    memory: &MemoryUpstream,
    scope: Scope,
    name: &str,
    args: &Value,
) -> Result<Output, ToolError> {
    let deadline = yadgar_dial::Deadline::after(memory.timeout());
    let who = (scope.request_id.clone(), name);
    let mut client = MemoryServiceClient::new(crate::upstream::request_id::carrying(
        memory.channel(),
        &scope.request_id,
    ));
    match name {
        CREATE_MEMORY => {
            let request = args::create(scope, args, crate::idempotency_key)?;
            let resp = bounded(memory, deadline, &who, request, |r| client.create_memory(r))
                .await?
                .into_inner();
            Ok(Output {
                content: view::created(resp.meta.unwrap_or_default(), &resp.tags),
                rows: 1,
            })
        }
        READ_MEMORY => match args::read(scope, args)? {
            args::Read::One(request) => {
                let resp = bounded(memory, deadline, &who, request, |r| client.read_memory(r))
                    .await?
                    .into_inner();
                Ok(view::one(resp))
            }
            args::Read::Many(request) => {
                let resp = bounded(memory, deadline, &who, request, |r| {
                    client.batch_read_memories(r)
                })
                .await?
                .into_inner();
                Ok(view::many(resp))
            }
        },
        FIND_MEMORIES => {
            let project_id = scope.project_id.clone();
            let request = args::find(scope, args)?;
            let resp = bounded(memory, deadline, &who, request, |r| client.find_memories(r))
                .await?
                .into_inner();
            Ok(view::found(resp, &project_id))
        }
        EDIT_MEMORY => {
            let request = args::edit(scope, args, crate::idempotency_key)?;
            let resp = bounded(memory, deadline, &who, request, |r| client.edit_memory(r))
                .await?
                .into_inner();
            Ok(Output {
                content: view::created(resp.meta.unwrap_or_default(), &resp.tags),
                rows: 1,
            })
        }
        REMOVE_MEMORY => {
            let request = args::remove(scope, args, crate::idempotency_key)?;
            let id = request.id.clone();
            bounded(memory, deadline, &who, request, |r| client.remove_memory(r)).await?;
            Ok(Output {
                content: serde_json::json!({ "id": id, "removed": true }),
                rows: 1,
            })
        }
        other => Err(ToolError::Unknown(other.to_string())),
    }
}
