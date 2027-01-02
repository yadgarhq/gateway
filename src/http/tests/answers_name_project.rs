//! Yaadgaar #1503: a memory, wiki, block or adr answer names its project as the
//! caller does (ADR-1781), never by the id a module stores.
//!
//! Through the real router, over a `block` stub whose writes answer a `Meta` stamped with the
//! resolved project's id. The mapping is one step in `tools::call`, so the block tools
//! stand for the memory, wiki and adr arms the same step serves (those have
//! their own `tools::call` tests).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use super::names_to_ids::{call_with, gateway_over};
use crate::pb::yadgar::blockapi::v1::block_service_server::{BlockService, BlockServiceServer};
use crate::pb::yadgar::blockapi::v1::*;
use crate::pb::yadgar::common::v1::Meta;
use crate::pb::yadgar::project::v1::{ProjectKind, ProjectStatus, RegisteredPath};

const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";
const SUB: &str = "yadgar:project:sub";

fn rows() -> Vec<RegisteredPath> {
    [("group/sub", SUB)]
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

fn meta(id: &str, project: &str) -> Meta {
    Meta {
        id: id.into(),
        version: 3,
        project_id: project.into(),
        ..Meta::default()
    }
}

struct Stub;

#[tonic::async_trait]
impl BlockService for Stub {
    async fn create_block(
        &self,
        _: tonic::Request<CreateBlockRequest>,
    ) -> Result<tonic::Response<CreateBlockResponse>, tonic::Status> {
        Ok(tonic::Response::new(CreateBlockResponse {
            meta: Some(meta("yadgar:block:a", SUB)),
        }))
    }

    async fn read_blocks(
        &self,
        _: tonic::Request<ReadBlocksRequest>,
    ) -> Result<tonic::Response<ReadBlocksResponse>, tonic::Status> {
        Ok(tonic::Response::new(ReadBlocksResponse::default()))
    }

    async fn find_blocks(
        &self,
        _: tonic::Request<FindBlocksRequest>,
    ) -> Result<tonic::Response<FindBlocksResponse>, tonic::Status> {
        Ok(tonic::Response::new(FindBlocksResponse::default()))
    }

    async fn edit_block(
        &self,
        _: tonic::Request<EditBlockRequest>,
    ) -> Result<tonic::Response<EditBlockResponse>, tonic::Status> {
        Ok(tonic::Response::new(EditBlockResponse {
            meta: Some(meta("yadgar:block:a", SUB)),
        }))
    }

    async fn remove_block(
        &self,
        _: tonic::Request<RemoveBlockRequest>,
    ) -> Result<tonic::Response<RemoveBlockResponse>, tonic::Status> {
        Ok(tonic::Response::new(RemoveBlockResponse {}))
    }

    async fn sync_blocks(
        &self,
        _: tonic::Request<SyncBlocksRequest>,
    ) -> Result<tonic::Response<SyncBlocksResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "the gateway never syncs blocks",
        ))
    }
}

async fn answer(tool: &str, args: Value) -> Value {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(BlockServiceServer::new(Stub))
            .serve_with_incoming(incoming)
            .await
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy();
    let (mut state, _) = gateway_over(MAX, rows()).await;
    Arc::get_mut(&mut state).expect("not shared yet").block =
        crate::upstream::BlockUpstream::new(channel, Duration::from_secs(16));
    let (status, body) = call_with(state, "group/sub", tool, args, &[]).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{tool}: {body}");
    assert_ne!(body["result"]["isError"], true, "{tool}: {body}");
    body["result"]["structuredContent"].clone()
}

/// A write's answer carries the name the caller sent, not the id.
#[tokio::test]
async fn a_block_write_answers_the_callers_name_for_its_project() {
    let out = answer(
        "create_block",
        json!({ "name": "n", "content": "c", "idempotency_key": "k" }),
    )
    .await;
    assert_eq!(out["project_id"], "group/sub", "{out}");
    assert!(!out.to_string().contains("yadgar:project:"), "{out}");
}
