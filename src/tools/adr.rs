//! The five adr tools (adr S7, ADR-1640): `create_adr`, `read_adr`,
//! `find_adrs`, `edit_adr` and `transition_adr`.
//!
//! **A SEAM, not a cut at a line count.** Every tool here reaches one upstream,
//! `adr`'s `AdrService` (`yadgar.adrapi.v1`), and none reaches another module.
//! Membership, labels, the bucket each spends and the catalogue order stay with
//! [`super::SERVED`] and [`super::module_for`]; this module holds the names,
//! the schemas, the requests and the answers.
//!
//! **NO DELETE TOOL.** No gateway tool reaches `DeleteAdr` (§ S7 non-goals).
//!
//! **ONLY `create_adr` TAKES A CALLER'S KEY.** `edit_adr` and `transition_adr`
//! send a fresh key per call, as `edit_task` does: a retry of an applied change
//! is refused on `expect_version`.
//!
//! **EVERY RPC RUNS UNDER ONE DEADLINE** of the chart's
//! `adr.requestTimeoutSeconds`, through [`super::bounded`], which sends it as
//! `grpc-timeout` (ADR-1019), as the other module tools do.
//!
//! **OPTIONAL** (ADR-1851 step 1): a deployment with no `ADR_HOST` offers none
//! of the five (`super::offered`), and a call of one is the unknown-tool error.
//! Membership is checked by the gateway before any call (AO13 (a), ADR-1650).

use serde_json::Value;

use super::{bounded, Output, ToolError};
use crate::pb::yadgar::adrapi::v1::adr_service_client::AdrServiceClient;
use crate::pb::yadgar::common::v1::Scope;
use crate::upstream::AdrUpstream;

mod args;
mod schema;
mod view;

/// The five names (ADR-1640: the standard verbs, no alias).
pub const CREATE_ADR: &str = "create_adr";
pub const READ_ADR: &str = "read_adr";
pub const FIND_ADRS: &str = "find_adrs";
pub const EDIT_ADR: &str = "edit_adr";
pub const TRANSITION_ADR: &str = "transition_adr";

/// The five, in catalogue order. [`super::SERVED`] lists the same names; this
/// array lets [`super::module_for`] and [`super::definition`] name the set once.
pub(super) const TOOLS: [&str; 5] = [CREATE_ADR, READ_ADR, FIND_ADRS, EDIT_ADR, TRANSITION_ADR];

/// One adr tool's catalogue entry: its title, description and `inputSchema`.
/// The name is stamped by [`super::definition`].
pub(super) fn definition(name: &str) -> (&'static str, &'static str, Value) {
    match name {
        CREATE_ADR => ("Create a decision record", schema::CREATE, schema::create()),
        READ_ADR => ("Read a decision record", schema::READ, schema::read()),
        FIND_ADRS => ("Find decision records", schema::FIND, schema::find()),
        EDIT_ADR => ("Edit a decision record", schema::EDIT, schema::edit()),
        TRANSITION_ADR => (
            "Move a decision record's status",
            schema::TRANSITION,
            schema::transition(),
        ),
        _ => ("", "", Value::Null),
    }
}

/// Call one adr tool.
///
/// Every argument check runs BEFORE the client is used, so a refused call
/// reaches no upstream. The scope is the attested one, forwarded unchanged.
pub(super) async fn call(
    up: &AdrUpstream,
    scope: Scope,
    name: &str,
    args: &Value,
) -> Result<Output, ToolError> {
    let deadline = yadgar_dial::Deadline::after(up.timeout());
    let who = (scope.request_id.clone(), name);
    let mut client = AdrServiceClient::new(crate::upstream::request_id::carrying(
        up.channel(),
        &scope.request_id,
    ));
    match name {
        CREATE_ADR => {
            let request = args::create(scope, args, crate::idempotency_key)?;
            let resp = bounded(up, deadline, &who, request, |r| client.create_adr(r)).await?;
            Ok(view::created(resp.into_inner()))
        }
        READ_ADR => {
            let request = args::read(scope, args)?;
            let resp = bounded(up, deadline, &who, request, |r| client.read_adr(r)).await?;
            Ok(view::read(resp.into_inner().adr.unwrap_or_default()))
        }
        FIND_ADRS => {
            let request = args::find(scope, args)?;
            let resp = bounded(up, deadline, &who, request, |r| client.find_adrs(r)).await?;
            Ok(view::found(resp.into_inner()))
        }
        EDIT_ADR => {
            let request = args::edit(scope, args, crate::idempotency_key)?;
            let resp = bounded(up, deadline, &who, request, |r| client.edit_adr(r)).await?;
            Ok(view::edited(resp.into_inner().meta.unwrap_or_default()))
        }
        TRANSITION_ADR => {
            let request = args::transition(scope, args, crate::idempotency_key)?;
            let resp = bounded(up, deadline, &who, request, |r| client.transition_adr(r)).await?;
            Ok(view::moved(resp.into_inner()))
        }
        other => Err(ToolError::Unknown(other.to_string())),
    }
}
