//! The five task tools: `create_task`, `read_task`, `find_tasks`, `edit_task`
//! and `transition_task`.
//!
//! **A SEAM, not a cut at a line count.** Every tool here reaches one upstream,
//! `task`'s `TaskService` (`yadgar.taskapi.v1`). Membership, labels, the bucket
//! each spends and the catalogue order stay with [`super::SERVED`] and
//! [`super::module_for`]; this module holds the names, the catalogue entries
//! and the dispatch, as [`super::block`] does for its five. Moved out of
//! `tools.rs` unchanged (yaadgaar #793), so each module's arm lives in that
//! module's own file and `tools.rs` keeps room under the 500-line ceiling.

use serde_json::{json, Value};

use super::{bounded, change, child, create, find, naming, Output, TaskView, ToolError};
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::taskapi::v1::{
    read_task_request::Key, task_service_client::TaskServiceClient, ReadTaskRequest,
};
use crate::upstream::TaskUpstream;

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

/// One task tool's catalogue entry: its title, description and
/// `inputSchema`. The name is stamped by [`super::definition`].
pub(super) fn definition(name: &str) -> (&'static str, &'static str, Value) {
    match name {
        CREATE_TASK => (
            "Create a task",
            "Create a task in the caller's project. \
             The id, number and version are assigned by the module. The \
             answer also carries project_id, the name of the project written to.",
            create::schema(),
        ),
        READ_TASK => (
            "Read a task",
            "Read one task by its id or by its per-project number. The answer \
             carries project_id, the name of the project the task is in.",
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
             `fields: \"summary\"`), or work from that project. The answer \
             carries project_id, the name of the project listed.",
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
             PATCH_NEW_SHA256_MISMATCH. Any other refusal carries no token. \
             The answer carries project_id, the name of the project written to.",
            change::edit_schema(),
        ),
        TRANSITION_TASK => (
            "Transition a task",
            "Move a task to another status. Name the task by id or by number, \
             not both. The module decides which moves are legal. Refused if the \
             task's version is not expect_version. The answer carries \
             project_id, the name of the project written to.",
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
        _ => ("", "", Value::Null),
    }
}

/// Call one task tool.
///
/// `reach` is the read set with the caller's names, the resolved project first
/// (ADR-1785 OQ1): `find_tasks` names a descendant's rows from it, and a by-id
/// write is checked against it ([`child`]).
pub(super) async fn call(
    task: &TaskUpstream,
    scope: Scope,
    name: &str,
    args: &Value,
    reach: &[(String, String)],
) -> Result<Output, ToolError> {
    // ONE DEADLINE FOR THE CALL, built before its own work (ADR-1019): the
    // chart's `task.requestTimeoutSeconds`, which `bounded` also SENDS.
    let deadline = yadgar_dial::Deadline::after(task.timeout());
    // The request id and tool `bounded` logs, read before `scope` moves.
    let who = (scope.request_id.clone(), name);
    // The project id the call was scoped to, read before `scope` moves: every
    // answer names it, or the task's own (yaadgaar #687, option A).
    let scoped = scope.project_id.clone();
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
            let content = json!({ "id": meta.id, "number": resp.number, "version": meta.version });
            Ok(Output {
                content: naming(content, "", &scoped, reach),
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
            let own = resp.task.as_ref().and_then(|t| t.meta.as_ref());
            let own = own.map(|m| m.project_id.clone()).unwrap_or_default();
            let content = serde_json::to_value(TaskView::full(resp.task)).unwrap_or(Value::Null);
            Ok(Output {
                content: naming(content, &own, &scoped, reach),
                rows: 1,
            })
        }

        FIND_TASKS => {
            let (request, fields) = find::request(scope, args)?;
            let resp = bounded(task, deadline, &who, request, |r| client.find_tasks(r))
                .await?
                .into_inner();
            Ok(find::output(resp, fields, &scoped, reach))
        }

        EDIT_TASK | TRANSITION_TASK => {
            child::refuse_child_row(&mut client, task, deadline, &scope, args, reach).await?;
            let out = if name == EDIT_TASK {
                change::edit(&mut client, task, deadline, scope, args).await?
            } else {
                change::transition(&mut client, task, deadline, scope, args).await?
            };
            Ok(Output {
                content: naming(out.content, "", &scoped, reach),
                ..out
            })
        }

        other => Err(ToolError::Unknown(other.to_string())),
    }
}
