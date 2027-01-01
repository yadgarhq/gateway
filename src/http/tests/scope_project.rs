//! Yaadgaar #687, option A: every task answer names its project, so a client
//! can confirm the project a call was scoped to from the answer alone.
//!
//! Through the real router, over [`super::names_to_ids`]'s recording `task`:
//! its `read_task` answers a row of `group/sub`, or of `group/sub/repo` for
//! [`CHILD_TASK`]; its writes answer an empty `Meta`.
//!
//! Every value is the caller's NAME (ADR-1781), never the id.

use serde_json::{json, Value};

use super::names_to_ids::{call_with, gateway_over};
use crate::pb::yadgar::project::v1::{ProjectKind, ProjectStatus, RegisteredPath};

const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";
const CHILD_TASK: &str = "yadgar:task:in-the-child";

fn rows() -> Vec<RegisteredPath> {
    [
        ("group/sub", "yadgar:project:sub"),
        ("group/sub/repo", "yadgar:project:repo"),
    ]
    .into_iter()
    .map(|(path, id)| RegisteredPath {
        id: id.to_string(),
        path: path.to_string(),
        status: ProjectStatus::Active as i32,
        owner_user_id: MAX.to_string(),
        kind: ProjectKind::Private as i32,
        ..RegisteredPath::default()
    })
    .collect()
}

/// One call as `group/sub`; the answer's `structuredContent`.
async fn answer(tool: &str, args: Value) -> Value {
    let (state, _) = gateway_over(MAX, rows()).await;
    let (status, body) = call_with(state, "group/sub", tool, args, &[]).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{tool}: {body}");
    assert_ne!(body["result"]["isError"], true, "{tool}: {body}");
    assert!(
        !body.to_string().contains("yadgar:project:"),
        "{tool}: names, never ids: {body}"
    );
    body["result"]["structuredContent"].clone()
}

/// `read_task` names the project the task is in: the scope's own for its
/// own row, the child's for a row read through the parent's read set.
#[tokio::test]
async fn read_task_names_the_project_the_task_is_in() {
    let own = answer("read_task", json!({ "number": 1 })).await;
    assert_eq!(own["project_id"], "group/sub", "{own}");
    let child = answer("read_task", json!({ "id": CHILD_TASK })).await;
    assert_eq!(child["project_id"], "group/sub/repo", "{child}");
}

/// `find_tasks` names the project it lists, once per answer, in every
/// `fields` mode. An own row in the index stays `number`, `status`, `title`
/// (#397).
#[tokio::test]
async fn find_tasks_names_the_project_it_lists_in_every_fields_mode() {
    for fields in ["full", "summary", "index"] {
        let out = answer("find_tasks", json!({ "fields": fields })).await;
        assert_eq!(out["project_id"], "group/sub", "{fields}: {out}");
    }
    let index = answer("find_tasks", json!({ "fields": "index" })).await;
    let own = index["tasks"][0].as_object().expect("a row");
    let mut keys: Vec<&str> = own.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["number", "status", "title"], "{index}");
    assert_eq!(index["tasks"][1]["project_id"], "group/sub/repo", "{index}");
}

/// The three writes name the project they wrote to, though `task` answered
/// an empty `Meta`: a write targets the scope's project exactly.
#[tokio::test]
async fn every_write_names_the_project_it_wrote_to() {
    for (tool, args) in [
        ("create_task", json!({ "title": "t" })),
        (
            "edit_task",
            json!({ "number": 1, "expect_version": 1, "title": "t" }),
        ),
        (
            "transition_task",
            json!({ "number": 1, "expect_version": 1, "to": "done" }),
        ),
    ] {
        let out = answer(tool, args).await;
        assert_eq!(out["project_id"], "group/sub", "{tool}: {out}");
    }
}
