//! The six wiki tools (wiki W6, ADR-1671): `create_wiki_page`,
//! `read_wiki_page`, `find_wiki_pages`, `find_wiki_page_versions`,
//! `edit_wiki_page` and `remove_wiki_page`.
//!
//! **A SEAM, as `memory` is.** Every tool here reaches one upstream, `wiki`'s
//! `WikiService` (`yadgar.wikiapi.v1`), and none reaches `task` or `memory`.
//! Membership, labels, the bucket each spends and the catalogue order stay with
//! [`super::SERVED`] and [`super::module_for`]; this module holds the names,
//! the schemas, the requests and the answers.
//!
//! **THE UPSTREAM IS OPTIONAL** (ADR-1851, step 1): a deployment that sets no
//! `WIKI_HOST` has no `wiki`, and [`super::offered`] leaves these six tools out
//! of `tools/list`. Nothing here is reached without a configured upstream.
//!
//! **`create_wiki_page` IS QUEUED** (queue QU12, ADR-1701): it calls
//! `SubmitWikiPage` and answers `{"queued":true,"job_id":J,
//! "idempotency_key":K}` with any `warnings`; a refusal the module makes later
//! reaches the caller as a notice. It never calls `CreateWikiPage`, which stays
//! synchronous for direct `wikiapi` callers. No wiki is live yet, so there is no
//! synchronous path to keep here, unlike `create_memory`. With no queue it is
//! not offered and a call of it is unknown (#1296); the five others still work.
//!
//! **EDIT AND REMOVE TAKE NO `idempotency_key`.** Each call sends a fresh key,
//! as `edit_task` does, so a patch retried through MCP is a new request and is
//! never replayed; `LookupWrite` serves direct `wikiapi` callers (W6).
//!
//! **NO PAGE TEXT IS LOGGED** (#1247). Nothing here writes a log line; the one
//! log line on this path is [`super::bounded`]'s transport failure, which
//! carries the request id, the tool and the module.

use serde_json::Value;

use super::{bounded, Output, ToolError};
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::wikiapi::v1::wiki_service_client::WikiServiceClient;
use crate::upstream::WikiUpstream;

mod args;
mod schema;
mod view;

/// The tool names, RULED by ADR-1671: the verb_noun pattern of ADR-1640, with
/// no alias.
pub const CREATE_WIKI_PAGE: &str = "create_wiki_page";
pub const READ_WIKI_PAGE: &str = "read_wiki_page";
pub const FIND_WIKI_PAGES: &str = "find_wiki_pages";
pub const FIND_WIKI_PAGE_VERSIONS: &str = "find_wiki_page_versions";
pub const EDIT_WIKI_PAGE: &str = "edit_wiki_page";
pub const REMOVE_WIKI_PAGE: &str = "remove_wiki_page";

/// The six, for [`super::module_for`]. Membership is still [`super::SERVED`].
pub(super) const TOOLS: [&str; 6] = [
    CREATE_WIKI_PAGE,
    READ_WIKI_PAGE,
    FIND_WIKI_PAGES,
    FIND_WIKI_PAGE_VERSIONS,
    EDIT_WIKI_PAGE,
    REMOVE_WIKI_PAGE,
];

/// One wiki tool's catalogue entry: its title, description and
/// `inputSchema`. The name is stamped by [`super::definition`].
pub(super) fn definition(name: &str) -> (&'static str, &'static str, Value) {
    match name {
        CREATE_WIKI_PAGE => ("Create a wiki page", schema::CREATE, schema::create()),
        READ_WIKI_PAGE => ("Read wiki pages", schema::READ, schema::read()),
        FIND_WIKI_PAGES => ("Find wiki pages", schema::FIND, schema::find()),
        FIND_WIKI_PAGE_VERSIONS => (
            "Find a wiki page's versions",
            schema::VERSIONS,
            schema::versions(),
        ),
        EDIT_WIKI_PAGE => ("Edit a wiki page", schema::EDIT, schema::edit()),
        REMOVE_WIKI_PAGE => ("Remove a wiki page", schema::REMOVE, schema::remove()),
        _ => ("", "", Value::Null),
    }
}

/// Call one wiki tool. `queued` is whether the deployment configured a queue
/// (`QUEUE_HOST`): `create_wiki_page` is unknown without one (#1296).
///
/// Every argument check runs BEFORE the client is used, so a refused call
/// reaches no upstream. The scope is the attested one, forwarded unchanged.
/// Every RPC runs under one deadline of the chart's
/// `wiki.requestTimeoutSeconds`, through [`super::bounded`], which sends it as
/// `grpc-timeout` (ADR-1019).
pub(super) async fn call(
    wiki: &WikiUpstream,
    queued: bool,
    scope: Scope,
    name: &str,
    args: &Value,
) -> Result<Output, ToolError> {
    let deadline = yadgar_dial::Deadline::after(wiki.timeout());
    let who = (scope.request_id.clone(), name);
    let mut client = WikiServiceClient::new(crate::upstream::request_id::carrying(
        wiki.channel(),
        &scope.request_id,
    ));
    match name {
        // The defence behind the router (#1296): with no queue the notice that
        // reports a refusal never reaches the caller, so the tool is unknown.
        CREATE_WIKI_PAGE if !queued => Err(ToolError::Unknown(name.to_string())),
        CREATE_WIKI_PAGE => {
            let request = args::submit(args::create(scope, args, crate::idempotency_key)?);
            let key = request.idempotency.clone().unwrap_or_default().key;
            let resp = bounded(wiki, deadline, &who, request, |r| {
                client.submit_wiki_page(r)
            })
            .await?
            .into_inner();
            Ok(view::queued(&resp.job_id, &key, resp.warnings))
        }
        READ_WIKI_PAGE => match args::read(scope, args)? {
            args::Read::One(request) => {
                let resp = bounded(wiki, deadline, &who, request, |r| client.read_wiki_page(r))
                    .await?
                    .into_inner();
                Ok(view::one(resp))
            }
            args::Read::Many(request) => {
                let resp = bounded(wiki, deadline, &who, request, |r| {
                    client.batch_read_wiki_pages(r)
                })
                .await?
                .into_inner();
                Ok(view::many(resp))
            }
        },
        FIND_WIKI_PAGES => {
            let project_id = scope.project_id.clone();
            let request = args::find(scope, args)?;
            let resp = bounded(wiki, deadline, &who, request, |r| client.find_wiki_pages(r))
                .await?
                .into_inner();
            Ok(view::found(resp, &project_id))
        }
        FIND_WIKI_PAGE_VERSIONS => {
            let request = args::versions(scope, args)?;
            let id = request.id.clone();
            let resp = bounded(wiki, deadline, &who, request, |r| {
                client.list_wiki_page_versions(r)
            })
            .await?
            .into_inner();
            Ok(view::versions(resp, &id))
        }
        EDIT_WIKI_PAGE => {
            let request = args::edit(scope, args, crate::idempotency_key)?;
            let resp = bounded(wiki, deadline, &who, request, |r| client.edit_wiki_page(r))
                .await?
                .into_inner();
            Ok(view::written(
                resp.meta.unwrap_or_default(),
                &resp.tags,
                resp.warnings,
            ))
        }
        REMOVE_WIKI_PAGE => {
            let request = args::remove(scope, args, crate::idempotency_key)?;
            let id = request.id.clone();
            bounded(wiki, deadline, &who, request, |r| {
                client.remove_wiki_page(r)
            })
            .await?;
            Ok(Output {
                content: serde_json::json!({ "id": id, "removed": true }),
                rows: 1,
            })
        }
        other => Err(ToolError::Unknown(other.to_string())),
    }
}
