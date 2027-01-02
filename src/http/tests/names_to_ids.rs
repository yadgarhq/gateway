//! Names to ids through the real router (projects PX6): what `task` receives,
//! what the caller is shown, and the child-row write refusal.
//!
//! **THE FAKE `task` RECORDS EVERY ARRIVAL**, so "no upstream call" is a count
//! of zero, and the scope a call carried is read off the wire.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{json, Value};

use super::{post, send, state_resolving_to_with_task};
use crate::http::AppState;
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};
use crate::pb::yadgar::common::v1::{Meta, Scope};
use crate::pb::yadgar::iam::v1::ResolveCredentialResponse;
use crate::pb::yadgar::project::v1::{ProjectKind, ProjectStatus, RegisteredPath};
use crate::pb::yadgar::task::v1::{Task, TaskStatus};
use crate::pb::yadgar::taskapi::v1::{
    task_service_server::{TaskService, TaskServiceServer},
    CreateTaskRequest, CreateTaskResponse, EditTaskRequest, EditTaskResponse, FindTasksRequest,
    FindTasksResponse, ReadTaskRequest, ReadTaskResponse, RemoveTaskRequest, RemoveTaskResponse,
    TransitionTaskRequest, TransitionTaskResponse,
};
use crate::project::{Registry, Validator};

const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";
const U2: &str = "yadgar:user:0192f0a0-0000-7000-9000-000000000b0b";

/// `maxagahi/nix`'s id, `I` in the plan.
const NIX: &str = "yadgar:project:0192f0a0-0000-7000-8000-00000000a1c5";
const SUB: &str = "yadgar:project:sub";
const REPO: &str = "yadgar:project:repo";

/// A task id whose row lives in the child project `group/sub/repo`.
const CHILD_TASK: &str = "yadgar:task:in-the-child";
/// A task id whose row lives in `group/sub` itself.
const OWN_TASK: &str = "yadgar:task:in-the-parent";

#[derive(Default)]
pub(super) struct Seen {
    scopes: Mutex<Vec<(&'static str, Scope)>>,
    pub(super) hits: AtomicUsize,
}

impl Seen {
    fn record(&self, rpc: &'static str, scope: Option<Scope>) {
        self.hits.fetch_add(1, Ordering::SeqCst);
        self.scopes
            .lock()
            .unwrap()
            .push((rpc, scope.unwrap_or_default()));
    }

    pub(super) fn of(&self, rpc: &str) -> Vec<Scope> {
        let scopes = self.scopes.lock().unwrap();
        scopes
            .iter()
            .filter(|(r, _)| *r == rpc)
            .map(|(_, s)| s.clone())
            .collect()
    }
}

struct FakeTask(Arc<Seen>);

fn task_in(project_id: &str, id: &str, number: u32) -> Task {
    Task {
        meta: Some(Meta {
            id: id.to_string(),
            project_id: project_id.to_string(),
            version: 1,
            ..Default::default()
        }),
        number,
        title: "t".into(),
        status: TaskStatus::Open as i32,
        ..Default::default()
    }
}

#[tonic::async_trait]
impl TaskService for FakeTask {
    async fn create_task(
        &self,
        r: tonic::Request<CreateTaskRequest>,
    ) -> Result<tonic::Response<CreateTaskResponse>, tonic::Status> {
        self.0.record("create", r.into_inner().scope);
        Ok(tonic::Response::new(CreateTaskResponse::default()))
    }

    async fn read_task(
        &self,
        r: tonic::Request<ReadTaskRequest>,
    ) -> Result<tonic::Response<ReadTaskResponse>, tonic::Status> {
        let r = r.into_inner();
        let key = match &r.key {
            Some(crate::pb::yadgar::taskapi::v1::read_task_request::Key::Id(id)) => id.clone(),
            _ => String::new(),
        };
        self.0.record("read", r.scope);
        let project = if key == CHILD_TASK { REPO } else { SUB };
        Ok(tonic::Response::new(ReadTaskResponse {
            task: Some(task_in(project, &key, 1)),
            tag_rows: vec![],
            warnings: vec![],
        }))
    }

    async fn find_tasks(
        &self,
        r: tonic::Request<FindTasksRequest>,
    ) -> Result<tonic::Response<FindTasksResponse>, tonic::Status> {
        let scope = r.into_inner().scope;
        let ids = scope
            .as_ref()
            .map(|s| s.project_ids.clone())
            .unwrap_or_default();
        self.0.record("find", scope);
        Ok(tonic::Response::new(FindTasksResponse {
            tasks: ids
                .iter()
                .enumerate()
                .map(|(n, id)| task_in(id, &format!("yadgar:task:{n}"), 7))
                .collect(),
            next_page_token: String::new(),
            tag_rows: vec![],
            warnings: vec![],
        }))
    }

    async fn edit_task(
        &self,
        r: tonic::Request<EditTaskRequest>,
    ) -> Result<tonic::Response<EditTaskResponse>, tonic::Status> {
        self.0.record("edit", r.into_inner().scope);
        Ok(tonic::Response::new(EditTaskResponse::default()))
    }

    async fn transition_task(
        &self,
        r: tonic::Request<TransitionTaskRequest>,
    ) -> Result<tonic::Response<TransitionTaskResponse>, tonic::Status> {
        self.0.record("transition", r.into_inner().scope);
        Ok(tonic::Response::new(TransitionTaskResponse::default()))
    }

    async fn remove_task(
        &self,
        r: tonic::Request<RemoveTaskRequest>,
    ) -> Result<tonic::Response<RemoveTaskResponse>, tonic::Status> {
        self.0.record("remove", r.into_inner().scope);
        Ok(tonic::Response::new(RemoveTaskResponse::default()))
    }
}

fn owned(name: &str, owner: &str, id: &str) -> RegisteredPath {
    RegisteredPath {
        id: id.to_string(),
        path: name.to_string(),
        status: ProjectStatus::Active as i32,
        owner_user_id: owner.to_string(),
        kind: ProjectKind::Private as i32,
        ..RegisteredPath::default()
    }
}

fn rows() -> Vec<RegisteredPath> {
    vec![
        owned("maxagahi/nix", MAX, NIX),
        owned("group/sub", MAX, SUB),
        owned("group/sub/repo", MAX, REPO),
        owned("group/sub/other", U2, "yadgar:project:u2-other"),
    ]
}

/// A gateway attesting `user`, over a recording `task`.
async fn gateway(user: &str) -> (Arc<AppState>, Arc<Seen>) {
    gateway_over(user, rows()).await
}

/// [`gateway`] over a registry holding exactly `rows`.
pub(super) async fn gateway_over(
    user: &str,
    rows: Vec<RegisteredPath>,
) -> (Arc<AppState>, Arc<Seen>) {
    let nowhere = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    gateway_over_with(user, rows, nowhere).await
}

/// [`gateway_over`], dialling `project` on the refusal path's fallback.
pub(super) async fn gateway_over_with(
    user: &str,
    rows: Vec<RegisteredPath>,
    project: tonic::transport::Channel,
) -> (Arc<AppState>, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let channel = super::request_id::serve(tonic::service::Routes::new(TaskServiceServer::new(
        FakeTask(Arc::clone(&seen)),
    )))
    .await;
    let who = ResolveCredentialResponse {
        user_id: user.to_string(),
        valid_for_seconds: 300,
        ..Default::default()
    };
    let (mut state, _) = state_resolving_to_with_task(who, Duration::from_secs(30), channel).await;
    let projects = Arc::new(Validator::new(
        Registry::loaded_from(rows),
        crate::upstream::Upstream::new(project, Duration::from_secs(30)),
    ));
    Arc::get_mut(&mut state).expect("not shared yet").projects = projects;
    (state, seen)
}

async fn call(state: Arc<AppState>, project: &str, tool: &str, args: Value) -> (StatusCode, Value) {
    call_with(state, project, tool, args, &[]).await
}

/// [`call`] with extra request headers, as a client may send any it likes.
pub(super) async fn call_with(
    state: Arc<AppState>,
    project: &str,
    tool: &str,
    args: Value,
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": tool,
            "arguments": args,
        }
    });
    let req = extra
        .iter()
        .fold(post(), |req, (name, value)| req.header(*name, *value))
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, tool)
        .header("x-yadgar-project", project)
        .header(axum::http::header::AUTHORIZATION, "Bearer a-token")
        .body(Body::from(body.to_string()))
        .expect("request");
    send(state, req).await
}

/// PX6 criterion 1: `task` receives the id; the caller is never shown it.
#[tokio::test]
async fn find_tasks_on_an_own_name_reaches_task_with_its_id() {
    let (state, seen) = gateway(MAX).await;
    let (status, body) = call(state, "maxagahi/nix", "find_tasks", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let finds = seen.of("find");
    assert_eq!(finds.len(), 1);
    assert_eq!(finds[0].project_id, NIX);
    assert_eq!(finds[0].project_ids, vec![NIX.to_string()]);
    assert!(
        !body.to_string().contains("yadgar:project:"),
        "the caller is shown names, never ids: {body}"
    );
}

/// PX6 criterion 2 / "no raw claim downstream": an unresolved name reaches
/// nothing.
#[tokio::test]
async fn an_unresolved_name_is_refused_and_task_is_never_called() {
    for (user, claim) in [
        (U2, "maxagahi/nix"),
        (MAX, "torvalds/linux"),
        (MAX, "bad name"),
    ] {
        let (state, seen) = gateway(user).await;
        for tool in ["find_tasks", "create_task", "edit_task"] {
            let (status, body) = call(Arc::clone(&state), claim, tool, json!({})).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{claim} {tool}: {body}");
        }
        assert_eq!(seen.hits.load(Ordering::SeqCst), 0, "{claim}: no task call");
    }
}

/// PX6 criteria 8 and 9 on the wire: a read carries Max's own subtree and not
/// u2's; a write carries the one id and an empty set.
#[tokio::test]
async fn a_read_carries_the_read_set_and_a_write_only_the_id() {
    let (state, seen) = gateway(MAX).await;
    let args = json!({ "fields": "index" });
    let (status, body) = call(Arc::clone(&state), "group/sub", "find_tasks", args).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let find = &seen.of("find")[0];
    assert_eq!(find.project_id, SUB);
    assert_eq!(find.project_ids, vec![SUB.to_string(), REPO.to_string()]);
    // The child's row is named by Max's name for it.
    let rows = body["result"]["structuredContent"]["tasks"]
        .as_array()
        .expect("rows")
        .clone();
    assert_eq!(rows[1]["project_id"], "group/sub/repo", "{body}");

    let (status, body) = call(state, "group/sub", "create_task", json!({ "title": "t" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let create = &seen.of("create")[0];
    assert_eq!(create.project_id, SUB);
    assert!(
        create.project_ids.is_empty(),
        "a write targets project_id only"
    );
}

/// THE CHILD-ROW WRITE (PX3 review, task-db#203): an edit or transition by id,
/// through the parent name, of a row that lives in a child project is REFUSED
/// naming the child, and no write is sent. A row of the parent itself is
/// written with the parent's id.
#[tokio::test]
async fn a_write_through_a_parent_name_to_a_childs_row_is_refused_naming_the_child() {
    let (state, seen) = gateway(MAX).await;
    for (tool, extra) in [
        ("edit_task", json!({ "title": "t" })),
        ("transition_task", json!({ "to": "done" })),
    ] {
        let mut args = json!({ "id": CHILD_TASK, "expect_version": 1 });
        args.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, body) = call(Arc::clone(&state), "group/sub", tool, args).await;
        assert_eq!(status, StatusCode::OK, "{tool}: {body}");
        assert_eq!(body["result"]["isError"], true, "{tool}: {body}");
        let text = body["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(text.contains("\"group/sub/repo\""), "{tool}: {text}");
        assert!(
            text.contains("x-yadgar-project: group/sub/repo"),
            "{tool}: {text}"
        );
        assert!(
            !text.contains("yadgar:project:"),
            "{tool}: names, not ids: {text}"
        );
    }
    assert!(seen.of("edit").is_empty() && seen.of("transition").is_empty());
    let reads = seen.of("read");
    assert_eq!(reads.len(), 2, "one read per write");
    assert_eq!(
        reads[0].project_ids,
        vec![SUB.to_string(), REPO.to_string()]
    );

    let args = json!({ "id": OWN_TASK, "expect_version": 1, "title": "t" });
    let (status, body) = call(Arc::clone(&state), "group/sub", "edit_task", args).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let edits = seen.of("edit");
    assert_eq!(edits.len(), 1, "the parent's own row is written: {body}");
    assert_eq!(edits[0].project_id, SUB);

    // A project with no children: no pre-read at all.
    let before = seen.of("read").len();
    let args = json!({ "id": CHILD_TASK, "expect_version": 1, "title": "t" });
    let _ = call(state, "maxagahi/nix", "edit_task", args).await;
    assert_eq!(
        seen.of("read").len(),
        before,
        "no read set beyond the row itself"
    );
}
