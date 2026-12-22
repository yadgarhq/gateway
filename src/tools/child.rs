//! The child-row write refusal (projects PX6, the PX3-review criterion).
//!
//! A read through a parent name reaches the parent's whole read set (OQ1), so
//! `find_tasks` on `group/sub` can answer a row of `group/sub/repo`. task-db
//! matches a WRITE by `scope.project_id` EQUALITY (task-db#203), so an edit or
//! transition of that row through the parent header would reach no row and
//! come back as an opaque refusal.
//!
//! **THE CHOICE: REFUSE, NAMING THE CHILD.** Before an `edit_task` or
//! `transition_task` by `id`, when the read set holds more than the resolved
//! project, the gateway reads the task within the read set. A row whose
//! `Meta.project_id` is not `scope.project_id` is refused here, by the CALLER'S
//! NAME for the child and the header to send, and no write is sent. Re-stamping
//! the write to the child's id instead would need the full write verdict on the
//! child (grant level, archived), which the read set does not carry.
//!
//! A number-addressed write names a task in the exact project, so it is never a
//! child row and is not checked. A failed read is not a refusal: the write
//! proceeds and answers its own error.

use serde_json::Value;

use super::ToolError;
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::taskapi::v1::{
    read_task_request::Key, task_service_client::TaskServiceClient, ReadTaskRequest,
};

/// The refusal text for a write through a parent name to a child's row.
pub(super) fn refusal(child: &str) -> ToolError {
    ToolError::Invalid(format!(
        "this task belongs to the project \"{child}\", below the project this call names. A \
         write reaches only the project it names: send this call with x-yadgar-project: \
         {child}"
    ))
}

/// Refuse a by-id write whose task lives in a descendant of the resolved
/// project. `reach` is the read set, the resolved project first.
///
/// # Errors
///
/// [`refusal`], naming the child project.
pub(super) async fn refuse_child_row(
    client: &mut TaskServiceClient<crate::upstream::request_id::Carrying>,
    task: &crate::upstream::TaskUpstream,
    deadline: yadgar_dial::Deadline,
    scope: &Scope,
    args: &Value,
    reach: &[(String, String)],
) -> Result<(), ToolError> {
    let Some(id) = args.get("id").and_then(Value::as_str) else {
        return Ok(());
    };
    if reach.len() < 2 {
        return Ok(());
    }
    let request = ReadTaskRequest {
        scope: Some(Scope {
            project_ids: reach.iter().map(|(id, _)| id.clone()).collect(),
            ..scope.clone()
        }),
        key: Some(Key::Id(id.to_string())),
    };
    let who = (scope.request_id.clone(), super::READ_TASK);
    let Ok(answer) = super::bounded(task, deadline, &who, request, |r| client.read_task(r)).await
    else {
        return Ok(());
    };
    let owner = answer
        .into_inner()
        .task
        .and_then(|t| t.meta)
        .map(|m| m.project_id)
        .unwrap_or_default();
    if owner.is_empty() || owner == scope.project_id {
        return Ok(());
    }
    let child = reach
        .iter()
        .find(|(known, _)| *known == owner)
        .map_or(owner.as_str(), |(_, name)| name.as_str());
    Err(refusal(child))
}
