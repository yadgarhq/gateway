//! The five block tools (block B6, ADR-1692): `create_block`, `read_blocks`,
//! `find_blocks`, `edit_block` and `remove_block`.
//!
//! **A SEAM, not a cut at a line count.** Every tool here reaches one upstream,
//! `block`'s `BlockService` (`yadgar.blockapi.v1`), and none reaches `task` or
//! `memory`. Membership, labels, the bucket each spends and the catalogue order
//! stay with [`super::SERVED`] and [`super::module_for`]; this module holds the
//! names, the schemas, the requests and the answers.
//!
//! **WHOLE CONTENT, NO PATCH** (ADR-1690): `edit_block` replaces the content;
//! its schema has no `patch`, `old` or `append`.
//!
//! **ONLY `create_block` TAKES A CALLER'S KEY.** `edit_block` and
//! `remove_block` send a fresh key per call, as `edit_task` does: a retry of an
//! applied change is refused on `expect_version`.
//!
//! **NO INJECTION HERE** (ADR-1687): the client pulls `read_blocks` at session
//! start. The gateway adds no block to any other answer.
//!
//! **EVERY RPC RUNS UNDER ONE DEADLINE** of the chart's
//! `block.requestTimeoutSeconds`, through [`super::bounded`], which sends it
//! as `grpc-timeout` (ADR-1019), as the task and memory tools do.

use serde_json::Value;

use super::{bounded, Output, ToolError};
use crate::pb::yadgar::blockapi::v1::block_service_client::BlockServiceClient;
use crate::pb::yadgar::common::v1::Scope;
use crate::upstream::BlockUpstream;

mod args;
mod schema;
mod view;

/// The five names (ADR-1692, ADR-1640: the standard verbs, no alias).
pub const CREATE_BLOCK: &str = "create_block";
pub const READ_BLOCKS: &str = "read_blocks";
pub const FIND_BLOCKS: &str = "find_blocks";
pub const EDIT_BLOCK: &str = "edit_block";
pub const REMOVE_BLOCK: &str = "remove_block";

/// One block tool's catalogue entry: its title, description and
/// `inputSchema`. The name is stamped by [`super::definition`].
pub(super) fn definition(name: &str) -> (&'static str, &'static str, Value) {
    match name {
        CREATE_BLOCK => ("Create a block", schema::CREATE, schema::create()),
        READ_BLOCKS => ("Read your blocks", schema::READ, schema::read()),
        FIND_BLOCKS => ("Find your blocks", schema::FIND, schema::find()),
        EDIT_BLOCK => ("Edit a block", schema::EDIT, schema::edit()),
        REMOVE_BLOCK => ("Remove a block", schema::REMOVE, schema::remove()),
        _ => ("", "", Value::Null),
    }
}

/// Call one block tool.
///
/// Every argument check runs BEFORE the client is used, so a refused call
/// reaches no upstream. The scope is the attested one, forwarded unchanged.
pub(super) async fn call(
    block: &BlockUpstream,
    scope: Scope,
    name: &str,
    args: &Value,
) -> Result<Output, ToolError> {
    let deadline = yadgar_dial::Deadline::after(block.timeout());
    let who = (scope.request_id.clone(), name);
    let mut client = BlockServiceClient::new(crate::upstream::request_id::carrying(
        block.channel(),
        &scope.request_id,
    ));
    match name {
        CREATE_BLOCK => {
            let request = args::create(scope, args, crate::idempotency_key)?;
            let resp = bounded(block, deadline, &who, request, |r| client.create_block(r))
                .await?
                .into_inner();
            Ok(view::written(resp.meta.unwrap_or_default()))
        }
        READ_BLOCKS => {
            let request = args::read(scope, args)?;
            let resp = bounded(block, deadline, &who, request, |r| client.read_blocks(r))
                .await?
                .into_inner();
            Ok(view::read(resp))
        }
        FIND_BLOCKS => {
            let request = args::find(scope, args)?;
            let resp = bounded(block, deadline, &who, request, |r| client.find_blocks(r))
                .await?
                .into_inner();
            Ok(view::found(resp))
        }
        EDIT_BLOCK => {
            let request = args::edit(scope, args, crate::idempotency_key)?;
            let resp = bounded(block, deadline, &who, request, |r| client.edit_block(r))
                .await?
                .into_inner();
            Ok(view::written(resp.meta.unwrap_or_default()))
        }
        REMOVE_BLOCK => {
            let request = args::remove(scope, args, crate::idempotency_key)?;
            let id = request.id.clone();
            bounded(block, deadline, &who, request, |r| client.remove_block(r)).await?;
            Ok(Output {
                content: serde_json::json!({ "id": id, "removed": true }),
                rows: 1,
            })
        }
        other => Err(ToolError::Unknown(other.to_string())),
    }
}
