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
//! **`create_memory` IS QUEUED WHERE THE DEPLOYMENT HAS A QUEUE** (queue QU8,
//! ADR-1701 QQ3): it calls `SubmitMemory` and answers
//! `{"queued":true,"job_id":J,"idempotency_key":K}`; a refusal reaches the
//! caller later as a notice. With no queue (ADR-1851 step 1, [`Hop::queued`]
//! false) it calls `CreateMemory` and answers with the id and each tag's
//! status (MO4 (a)), as before QU8.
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

/// The memory hop as one deployment configured it: the upstream, and whether
/// `create_memory` is queued. `queued` is whether the deployment configured a
/// queue (`QUEUE_HOST`), so the notice that reports a refused queued write
/// can reach the caller.
#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub upstream: &'a MemoryUpstream,
    pub queued: bool,
}

/// The `tools/list` catalogue for a deployment that queues `create_memory`:
/// `definitions` with that tool's description stating the queued answer, and
/// its `idempotency_key` text stating that the key is held only while the job
/// is pending (ADR-1860).
pub fn queued_catalogue(mut definitions: Value) -> Value {
    let create = definitions
        .as_array_mut()
        .and_then(|tools| tools.iter_mut().find(|t| t["name"] == CREATE_MEMORY));
    if let Some(tool) = create {
        tool["description"] = Value::from(schema::CREATE_QUEUED);
        tool["inputSchema"]["properties"]["idempotency_key"]["description"] =
            Value::from(schema::IDEMPOTENCY_QUEUED);
    }
    definitions
}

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
    hop: Hop<'_>,
    scope: Scope,
    name: &str,
    args: &Value,
) -> Result<Output, ToolError> {
    let memory = hop.upstream;
    let deadline = yadgar_dial::Deadline::after(memory.timeout());
    let who = (scope.request_id.clone(), name);
    let mut client = MemoryServiceClient::new(crate::upstream::request_id::carrying(
        memory.channel(),
        &scope.request_id,
    ));
    match name {
        CREATE_MEMORY if hop.queued => {
            let request = args::submit(args::create(scope, args, crate::idempotency_key)?);
            let key = request.idempotency.clone().unwrap_or_default().key;
            let resp = bounded(memory, deadline, &who, request, |r| client.submit_memory(r))
                .await?
                .into_inner();
            Ok(Output {
                content: view::queued(&resp.job_id, &key),
                rows: 1,
            })
        }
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
