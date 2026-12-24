//! The `ResolveProject` fallback never stamps a Scope (P15, ADR-1818).
//!
//! `common.proto` asks that a Scope stamped from the fallback, which carries no
//! kind, send `SCOPE_PROJECT_CLASS_UNSPECIFIED`. In this gateway the fallback
//! is dialled only by `remediate::compose`, to word a refusal, so no Scope is
//! ever stamped from it and no class can be guessed from its `source_repo`.
//! This pins that: a fallback that ANSWERS a full row still yields a refusal,
//! and `task` is never called.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::json;

use super::names_to_ids::{call_with, gateway_over_with};
use super::request_id::serve;
use crate::pb::yadgar::project::v1::{
    project_service_server::{ProjectService, ProjectServiceServer},
    ProjectKind, ProjectServiceArchiveProjectRequest as ArchiveReq,
    ProjectServiceArchiveProjectResponse as ArchiveRes,
    ProjectServiceCreateProjectRequest as CreateReq,
    ProjectServiceCreateProjectResponse as CreateRes, ProjectServiceListProjectsRequest as ListReq,
    ProjectServiceListProjectsResponse as ListRes,
    ProjectServiceRegisterPrivateProjectRequest as RegisterReq,
    ProjectServiceRegisterPrivateProjectResponse as RegisterRes,
    ProjectServiceRenameProjectRequest as RenameReq,
    ProjectServiceRenameProjectResponse as RenameRes,
    ProjectServiceResolveProjectRequest as ResolveReq,
    ProjectServiceResolveProjectResponse as ResolveRes,
    ProjectServiceSyncProjectsRequest as SyncReq, ProjectServiceSyncProjectsResponse as SyncRes,
    ProjectServiceUnarchiveProjectRequest as UnarchiveReq,
    ProjectServiceUnarchiveProjectResponse as UnarchiveRes, ProjectStatus, RegisteredPath,
};

const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";

type Answer<T> = Result<tonic::Response<T>, tonic::Status>;

/// A `project` whose fallback answers a whole, ACTIVE, exact row.
#[derive(Clone, Default)]
struct AnsweringFallback(Arc<AtomicUsize>);

fn off<T>() -> Answer<T> {
    Err(tonic::Status::unimplemented("not on this path"))
}

#[tonic::async_trait]
impl ProjectService for AnsweringFallback {
    async fn resolve_project(&self, r: tonic::Request<ResolveReq>) -> Answer<ResolveRes> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let path = r.into_inner().candidate_path;
        Ok(tonic::Response::new(ResolveRes {
            resolved_path: path.clone(),
            exact: true,
            via_alias: false,
            status: ProjectStatus::Active as i32,
            source_repo: path,
            id: "yadgar:project:from-the-fallback".to_string(),
        }))
    }
    async fn list_projects(&self, _: tonic::Request<ListReq>) -> Answer<ListRes> {
        off()
    }
    async fn sync_projects(&self, _: tonic::Request<SyncReq>) -> Answer<SyncRes> {
        off()
    }
    async fn register_private_project(
        &self,
        _: tonic::Request<RegisterReq>,
    ) -> Answer<RegisterRes> {
        off()
    }
    async fn create_project(&self, _: tonic::Request<CreateReq>) -> Answer<CreateRes> {
        off()
    }
    async fn rename_project(&self, _: tonic::Request<RenameReq>) -> Answer<RenameRes> {
        off()
    }
    async fn archive_project(&self, _: tonic::Request<ArchiveReq>) -> Answer<ArchiveRes> {
        off()
    }
    async fn unarchive_project(&self, _: tonic::Request<UnarchiveReq>) -> Answer<UnarchiveRes> {
        off()
    }
}

/// The org anchor `acme` alone: a claim beneath it has no row of its own and
/// is refused UNREGISTERED_ORG, the one refusal that dials the fallback.
fn anchor_only() -> Vec<RegisteredPath> {
    vec![RegisteredPath {
        id: "yadgar:project:acme".to_string(),
        path: "acme".to_string(),
        status: ProjectStatus::Active as i32,
        kind: ProjectKind::Org as i32,
        ..RegisteredPath::default()
    }]
}

/// A fallback that answers a full row is used for wording only: the call is
/// refused and no Scope, with or without a class, reaches `task`.
#[tokio::test]
async fn an_answering_fallback_stamps_no_scope() {
    let fallback = AnsweringFallback::default();
    let dials = Arc::clone(&fallback.0);
    let channel = serve(tonic::service::Routes::new(ProjectServiceServer::new(
        fallback,
    )))
    .await;
    let (state, seen) = gateway_over_with(MAX, anchor_only(), channel).await;
    for tool in ["create_task", "find_tasks"] {
        let args = json!({ "title": "t" });
        let (status, body) = call_with(Arc::clone(&state), "acme/new", tool, args, &[]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{tool}: {body}");
        assert!(
            body.to_string().contains("PROJECT_UNREGISTERED_ORG"),
            "{tool}: {body}"
        );
    }
    assert_eq!(dials.load(Ordering::SeqCst), 2, "the fallback was dialled");
    assert_eq!(seen.hits.load(Ordering::SeqCst), 0, "task is never called");
}
