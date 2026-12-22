//! `POST /project/{create,rename,archive,unarchive}` through the real router
//! (projects PX6, ADR-1784, ADR-1785 OQ6/OQ7).
//!
//! **THE FAKE `project` KEEPS ROWS.** Each verb changes its rows as the real
//! store does, and `ListProjects` answers them, so a reload after a change is
//! visible through the gateway's own registry. Every arriving request is
//! recorded, so "no upstream call" is a count of zero.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::request_id::serve;
use super::{post, state_with, state_with_upstreams, stub_iam, AppState};
use crate::attest::Attestation;
use crate::pb::yadgar::common::v1::Meta;
use crate::pb::yadgar::iam::v1::ResolveCredentialResponse;
use crate::pb::yadgar::project::v1::{
    project_service_server::{ProjectService, ProjectServiceServer},
    ProjectKind, ProjectServiceArchiveProjectRequest, ProjectServiceArchiveProjectResponse,
    ProjectServiceCreateProjectRequest, ProjectServiceCreateProjectResponse,
    ProjectServiceListProjectsRequest, ProjectServiceListProjectsResponse,
    ProjectServiceRegisterPrivateProjectRequest, ProjectServiceRegisterPrivateProjectResponse,
    ProjectServiceRenameProjectRequest, ProjectServiceRenameProjectResponse,
    ProjectServiceResolveProjectRequest, ProjectServiceResolveProjectResponse,
    ProjectServiceSyncProjectsRequest, ProjectServiceSyncProjectsResponse,
    ProjectServiceUnarchiveProjectRequest, ProjectServiceUnarchiveProjectResponse, ProjectStatus,
    RegisteredPath,
};
use crate::project::{Access, Registry, Validator};
use crate::upstream::Upstream;

const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";

/// project-db's seeder-only sentence, verbatim (project-db#185 efe014c).
const SEEDER_ONLY: &str = "an organisation project is archived and unarchived only by the \
     seeder (ADR-0934): it archives one when the GitOps declaration stops naming it, through \
     SyncProjects (ADR-0705, ADR-0936). Change that repository's seeder.registry instead";

/// project-db's R2 refusal for a name under the `quinyx` seeded root.
const RESERVED: &str = "PROJECT_NAMESPACE_RESERVED: \"quinyx\" is an organisation namespace \
     declared in yadgarhq/argocd. Add the project to that repository's seeder.registry \
     (ADR-1781)";

/// One recorded request: the rpc, the scope's user, the names and the version.
#[derive(Clone, Debug, PartialEq)]
struct Seen {
    rpc: &'static str,
    user: String,
    name: String,
    to: String,
    expect_version: u64,
}

#[derive(Default)]
struct Store {
    rows: Vec<RegisteredPath>,
    seen: Vec<Seen>,
    lists: usize,
    next: u64,
}

#[derive(Clone, Default)]
struct FakeProject {
    store: Arc<Mutex<Store>>,
}

fn row(name: &str, kind: ProjectKind, owner: &str, id: &str) -> RegisteredPath {
    RegisteredPath {
        id: id.to_string(),
        path: name.to_string(),
        status: ProjectStatus::Active as i32,
        owner_user_id: owner.to_string(),
        kind: kind as i32,
        version: 3,
        ..RegisteredPath::default()
    }
}

/// Max's active `local/notes`, and the org rows `yadgarhq`, `yadgarhq/docs`.
fn base_rows() -> Vec<RegisteredPath> {
    vec![
        row("yadgarhq", ProjectKind::Org, "", "yadgar:project:root"),
        row("yadgarhq/docs", ProjectKind::Org, "", "yadgar:project:docs"),
        row(
            "local/notes",
            ProjectKind::Local,
            MAX,
            "yadgar:project:notes",
        ),
    ]
}

impl FakeProject {
    fn new() -> Self {
        let fake = Self::default();
        fake.store.lock().unwrap().rows = base_rows();
        fake
    }

    fn seen(&self) -> Vec<Seen> {
        self.store.lock().unwrap().seen.clone()
    }

    fn lists(&self) -> usize {
        self.store.lock().unwrap().lists
    }

    fn record(&self, seen: Seen) {
        self.store.lock().unwrap().seen.push(seen);
    }

    fn meta(id: &str, version: u64) -> Option<Meta> {
        Some(Meta {
            id: id.to_string(),
            version,
            ..Default::default()
        })
    }

    /// Flip one row's status, as the store's archive and unarchive do.
    fn flip(
        &self,
        name: &str,
        to: ProjectStatus,
    ) -> Result<(Option<Meta>, String, i32, i32), tonic::Status> {
        let mut store = self.store.lock().unwrap();
        let row = store
            .rows
            .iter_mut()
            .find(|r| r.path == name)
            .ok_or_else(|| tonic::Status::not_found("no such row"))?;
        if row.kind == ProjectKind::Org as i32 {
            return Err(tonic::Status::failed_precondition(SEEDER_ONLY));
        }
        row.status = to as i32;
        row.version += 1;
        Ok((
            Self::meta(&row.id, row.version),
            row.path.clone(),
            row.kind,
            row.status,
        ))
    }
}

fn user_of(scope: &Option<crate::pb::yadgar::common::v1::Scope>) -> String {
    scope
        .as_ref()
        .map(|s| s.user_id.clone())
        .unwrap_or_default()
}

#[tonic::async_trait]
impl ProjectService for FakeProject {
    async fn resolve_project(
        &self,
        _: tonic::Request<ProjectServiceResolveProjectRequest>,
    ) -> Result<tonic::Response<ProjectServiceResolveProjectResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not on this path"))
    }

    async fn list_projects(
        &self,
        _: tonic::Request<ProjectServiceListProjectsRequest>,
    ) -> Result<tonic::Response<ProjectServiceListProjectsResponse>, tonic::Status> {
        let mut store = self.store.lock().unwrap();
        store.lists += 1;
        Ok(tonic::Response::new(ProjectServiceListProjectsResponse {
            paths: store.rows.clone(),
            ..Default::default()
        }))
    }

    async fn sync_projects(
        &self,
        _: tonic::Request<ProjectServiceSyncProjectsRequest>,
    ) -> Result<tonic::Response<ProjectServiceSyncProjectsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("the gateway never calls it"))
    }

    async fn register_private_project(
        &self,
        _: tonic::Request<ProjectServiceRegisterPrivateProjectRequest>,
    ) -> Result<tonic::Response<ProjectServiceRegisterPrivateProjectResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("retired (ADR-1784)"))
    }

    async fn create_project(
        &self,
        req: tonic::Request<ProjectServiceCreateProjectRequest>,
    ) -> Result<tonic::Response<ProjectServiceCreateProjectResponse>, tonic::Status> {
        let req = req.into_inner();
        let user = user_of(&req.scope);
        self.record(Seen {
            rpc: "create",
            user: user.clone(),
            name: req.name.clone(),
            to: String::new(),
            expect_version: 0,
        });
        if req.name.starts_with("quinyx/") {
            return Err(tonic::Status::failed_precondition(RESERVED));
        }
        let mut store = self.store.lock().unwrap();
        if let Some(existing) = store
            .rows
            .iter()
            .find(|r| r.path == req.name && r.owner_user_id == user)
        {
            return Ok(tonic::Response::new(ProjectServiceCreateProjectResponse {
                meta: Self::meta(&existing.id, existing.version),
                name: existing.path.clone(),
                kind: existing.kind,
                status: existing.status,
                existed: true,
            }));
        }
        store.next += 1;
        let id = format!("yadgar:project:new-{}", store.next);
        store.rows.push(row(
            &req.name,
            ProjectKind::try_from(req.kind).unwrap_or_default(),
            &user,
            &id,
        ));
        Ok(tonic::Response::new(ProjectServiceCreateProjectResponse {
            meta: Self::meta(&id, 1),
            name: req.name,
            kind: req.kind,
            status: ProjectStatus::Active as i32,
            existed: false,
        }))
    }

    async fn rename_project(
        &self,
        req: tonic::Request<ProjectServiceRenameProjectRequest>,
    ) -> Result<tonic::Response<ProjectServiceRenameProjectResponse>, tonic::Status> {
        let req = req.into_inner();
        self.record(Seen {
            rpc: "rename",
            user: user_of(&req.scope),
            name: req.from_name.clone(),
            to: req.to_name.clone(),
            expect_version: req.expect_version,
        });
        let mut store = self.store.lock().unwrap();
        let row = store
            .rows
            .iter_mut()
            .find(|r| r.path == req.from_name)
            .ok_or_else(|| tonic::Status::not_found("no such row"))?;
        row.aliases.push(row.path.clone());
        row.path = req.to_name.clone();
        Ok(tonic::Response::new(ProjectServiceRenameProjectResponse {
            meta: Self::meta(&row.id, row.version + 1),
            name: req.to_name,
            kind: row.kind,
            status: row.status,
        }))
    }

    async fn archive_project(
        &self,
        req: tonic::Request<ProjectServiceArchiveProjectRequest>,
    ) -> Result<tonic::Response<ProjectServiceArchiveProjectResponse>, tonic::Status> {
        let req = req.into_inner();
        self.record(Seen {
            rpc: "archive",
            user: user_of(&req.scope),
            name: req.name.clone(),
            to: String::new(),
            expect_version: req.expect_version,
        });
        let (meta, name, kind, status) = self.flip(&req.name, ProjectStatus::Archived)?;
        Ok(tonic::Response::new(ProjectServiceArchiveProjectResponse {
            meta,
            name,
            kind,
            status,
        }))
    }

    async fn unarchive_project(
        &self,
        req: tonic::Request<ProjectServiceUnarchiveProjectRequest>,
    ) -> Result<tonic::Response<ProjectServiceUnarchiveProjectResponse>, tonic::Status> {
        let req = req.into_inner();
        self.record(Seen {
            rpc: "unarchive",
            user: user_of(&req.scope),
            name: req.name.clone(),
            to: String::new(),
            expect_version: req.expect_version,
        });
        let (meta, name, kind, status) = self.flip(&req.name, ProjectStatus::Active)?;
        Ok(tonic::Response::new(
            ProjectServiceUnarchiveProjectResponse {
                meta,
                name,
                kind,
                status,
            },
        ))
    }
}

fn max() -> ResolveCredentialResponse {
    ResolveCredentialResponse {
        user_id: MAX.to_string(),
        valid_for_seconds: 300,
        ..Default::default()
    }
}

/// A gateway attesting Max, over `fake`, with the base rows loaded.
async fn gateway(fake: &FakeProject) -> Arc<AppState> {
    let channel = serve(tonic::service::Routes::new(ProjectServiceServer::new(
        fake.clone(),
    )))
    .await;
    let (iam, _) = stub_iam(max()).await;
    let task = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let mut state = state_with_upstreams(iam, task, Duration::from_secs(30));
    Arc::get_mut(&mut state).expect("not shared yet").projects = Arc::new(Validator::new(
        Registry::loaded_from(base_rows()),
        Upstream::new(channel, Duration::from_secs(30)),
    ));
    state
}

async fn route(state: Arc<AppState>, path: &str, body: Value) -> (StatusCode, Value) {
    let req = post()
        .uri(path)
        .header(axum::http::header::AUTHORIZATION, "Bearer a-token")
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = crate::http::router(state)
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// PX6: create a local project, then repeat it: same id, `existed: true`.
#[tokio::test]
async fn create_answers_the_row_and_a_repeat_answers_existed_with_the_same_id() {
    let fake = FakeProject::new();
    let state = gateway(&fake).await;
    let body = json!({"kind": "local", "name": "local/aws-work"});
    let (status, first) = route(Arc::clone(&state), "/project/create", body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["name"], "local/aws-work");
    assert_eq!(first["kind"], "local");
    assert_eq!(first["status"], "active");
    assert_eq!(first["existed"], false);
    let id = first["id"].as_str().expect("an id").to_string();
    assert!(id.starts_with("yadgar:project:"), "{first}");

    // THIS REPLICA RELOADED: the new name resolves at once to the new id.
    let stamp = state
        .projects
        .resolve("local/aws-work", Access::Write, MAX, &[], "r")
        .await
        .expect("the serving replica resolves the new row");
    assert_eq!(stamp.id, id);

    let lists = fake.lists();
    let (status, again) = route(Arc::clone(&state), "/project/create", body).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["existed"], true);
    assert_eq!(again["id"], id.as_str());
    assert_eq!(
        fake.lists(),
        lists,
        "a repeat create changed nothing and reloads nothing"
    );
    assert!(
        fake.seen().iter().all(|s| s.user == MAX),
        "the attested user is the owner"
    );
}

/// PX6: a name under a seeded root is project-db's R2 refusal, relayed as 400.
#[tokio::test]
async fn create_under_a_seeded_root_is_the_namespace_refusal_verbatim() {
    let fake = FakeProject::new();
    let state = gateway(&fake).await;
    let (status, body) = route(
        state,
        "/project/create",
        json!({"kind": "private", "name": "quinyx/foo"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error = body["error"].as_str().expect("an error");
    assert!(error.starts_with("PROJECT_NAMESPACE_RESERVED:"), "{error}");
    assert!(error.contains("yadgarhq/argocd"), "{error}");
}

/// PX6: archive then unarchive Max's own local project, with its version.
#[tokio::test]
async fn archive_and_unarchive_flip_an_owned_row() {
    let fake = FakeProject::new();
    let state = gateway(&fake).await;
    let (status, body) = route(
        Arc::clone(&state),
        "/project/archive",
        json!({"name": "local/notes"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "archived");
    assert_eq!(body["id"], "yadgar:project:notes");
    let (status, body) = route(
        Arc::clone(&state),
        "/project/unarchive",
        json!({"name": "local/notes"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "active");
    let seen = fake.seen();
    assert_eq!(seen[0].rpc, "archive");
    assert_eq!(seen[0].expect_version, 3, "the loaded row's version");
    assert_eq!(seen[1].rpc, "unarchive");
    assert_eq!(seen[1].expect_version, 4, "the reloaded row's version");
}

/// PX6 (AMENDED): an org row answers project-db's seeder-only text verbatim,
/// for archive and unarchive alike.
#[tokio::test]
async fn archiving_an_org_row_is_the_seeder_only_refusal_verbatim() {
    let fake = FakeProject::new();
    let state = gateway(&fake).await;
    for path in ["/project/archive", "/project/unarchive"] {
        let (status, body) =
            route(Arc::clone(&state), path, json!({"name": "yadgarhq/docs"})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], SEEDER_ONLY, "{path}");
    }
}

/// Rename relays the row's version and both names, and the old name stays
/// an alias of the same id.
#[tokio::test]
async fn rename_relays_both_names_and_the_version() {
    let fake = FakeProject::new();
    let state = gateway(&fake).await;
    let (status, body) = route(
        Arc::clone(&state),
        "/project/rename",
        json!({"from": "local/notes", "to": "local/journal"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "local/journal");
    assert_eq!(
        fake.seen()[0],
        Seen {
            rpc: "rename",
            user: MAX.to_string(),
            name: "local/notes".to_string(),
            to: "local/journal".to_string(),
            expect_version: 3,
        }
    );
    for name in ["local/journal", "local/notes"] {
        let stamp = state
            .projects
            .resolve(name, Access::Read, MAX, &[], "r")
            .await
            .expect("resolves");
        assert_eq!(stamp.id, "yadgar:project:notes", "{name}");
    }
}

/// A name the caller holds no row for is refused before any upstream call.
#[tokio::test]
async fn a_verb_on_a_name_the_caller_does_not_hold_is_refused_without_a_call() {
    let fake = FakeProject::new();
    let state = gateway(&fake).await;
    let (status, body) = route(state, "/project/archive", json!({"name": "local/other"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "PROJECT_UNREGISTERED_PERSONAL");
    assert!(fake.seen().is_empty());
}

/// #1068: under trusted headers every route answers the fixed refusal, and
/// nothing reaches `project`.
#[tokio::test]
async fn under_trusted_headers_every_route_is_refused_with_no_upstream_call() {
    let fake = FakeProject::new();
    let channel = serve(tonic::service::Routes::new(ProjectServiceServer::new(
        fake.clone(),
    )))
    .await;
    let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
    Arc::get_mut(&mut state).expect("not shared yet").projects = Arc::new(Validator::new(
        Registry::loaded_from(base_rows()),
        Upstream::new(channel, Duration::from_secs(30)),
    ));
    for (path, body) in [
        (
            "/project/create",
            json!({"kind": "local", "name": "local/x"}),
        ),
        (
            "/project/rename",
            json!({"from": "local/notes", "to": "local/y"}),
        ),
        ("/project/archive", json!({"name": "local/notes"})),
        ("/project/unarchive", json!({"name": "local/notes"})),
    ] {
        let req = post()
            .uri(path)
            .header("x-yadgar-user", MAX)
            .body(Body::from(body.to_string()))
            .expect("request");
        let resp = crate::http::router(Arc::clone(&state))
            .oneshot(req)
            .await
            .expect("answers");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let answer: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(
            answer["error"],
            crate::http::project_routes::TRUSTED_HEADERS_REFUSAL,
            "{path}"
        );
    }
    assert!(fake.seen().is_empty(), "no verb reached project");
    assert_eq!(fake.lists(), 0, "no reload either");
}

/// A body that is not the route's shape is a 400 naming the field.
#[tokio::test]
async fn a_malformed_body_is_a_400_and_reaches_nothing() {
    let fake = FakeProject::new();
    let state = gateway(&fake).await;
    for (path, body) in [
        ("/project/create", json!({"kind": "org", "name": "acme/x"})),
        ("/project/create", json!({"name": "local/x"})),
        ("/project/rename", json!({"from": "local/notes"})),
        (
            "/project/archive",
            json!({"name": "local/notes", "owner": "u2"}),
        ),
    ] {
        let (status, answer) = route(Arc::clone(&state), path, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {answer}");
    }
    assert!(fake.seen().is_empty());
}
