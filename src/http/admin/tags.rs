//! `POST /admin/list-tags`, `/admin/promote-tag`, `/admin/alias-tag` and
//! `/admin/retire-tag` (tag S8): an administrator curates the estate tag
//! vocabulary through `tag`'s `TagService`.
//!
//! **NOT MCP TOOLS** (D73, ADR-0492): `tools::SERVED` gains no name, and `tag`
//! does not decide who an administrator is; this gateway does.
//!
//! Each route keeps `revoke.rs`'s order, which is the security property:
//!
//! 1. `guard` — the `Origin` check and this route's own throttle key.
//! 2. `authorise` — an attested administrator only. The bootstrap token is
//!    refused by `Verb::accepts_bootstrap` before its secret is compared.
//! 3. A strict body: an unknown key is a 400, as on revoke-credentials.
//! 4. The `tag` call, bounded by `tag.requestTimeoutSeconds` and stated to
//!    `tag` as `grpc-timeout` (ADR-1019).
//!
//! **TWO REFUSALS PASS THROUGH (ADR-1645), every other stays opaque
//! (ADR-0927).** A version mismatch — FAILED_PRECONDITION or ABORTED whose
//! message starts `VERSION_MISMATCH:` — is a 409, and NOT_FOUND starting
//! `UNKNOWN_TAG:` is a 404. Each body carries the token and the tokened message
//! verbatim (ADR-1625). The same code without its token, and every other code,
//! goes through `admin_failure`.

use super::super::authority::*;
use super::super::dispatch::*;
use super::super::gate::*;
use super::super::*;
use crate::pb::yadgar::common::v1::{Meta, Scope};
use crate::pb::yadgar::tag::v1::{Tag, TagStatus};
use crate::pb::yadgar::tagapi::v1::{
    tag_service_client::TagServiceClient, AliasTagRequest, ListTagsRequest, ListTagsResponse,
    PromoteTagRequest, RetireTagRequest,
};
use crate::upstream::CallError;

mod body;
use body::{alias, list, promote, retire};

/// One curation request, parsed and ready for `tag`.
enum Curation {
    List(ListTagsRequest),
    Promote(PromoteTagRequest),
    Alias(AliasTagRequest),
    Retire(RetireTagRequest),
}

/// What tells the four routes apart: their label, verb, kind and body parser.
struct Route {
    endpoint: &'static str,
    verb: Verb,
    kind: Kind,
    parse: fn(&Bytes, Scope) -> Result<Curation, &'static str>,
}

/// The bare name of a status on the wire. An unknown value is `UNSPECIFIED`.
fn status_name(value: i32) -> &'static str {
    match TagStatus::try_from(value) {
        Ok(TagStatus::Canonical) => "CANONICAL",
        Ok(TagStatus::Proposed) => "PROPOSED",
        Ok(TagStatus::Alias) => "ALIAS",
        Ok(TagStatus::Retired) => "RETIRED",
        _ => "UNSPECIFIED",
    }
}

/// The `meta` a curation answer carries. Times are RFC 3339; an absent one is
/// an absent key.
fn meta_json(meta: Option<Meta>) -> Value {
    let meta = meta.unwrap_or_default();
    let mut out = serde_json::Map::new();
    out.insert("id".into(), Value::String(meta.id));
    out.insert("version".into(), json!(meta.version));
    out.insert("created_by".into(), Value::String(meta.created_by));
    out.insert("updated_by".into(), Value::String(meta.updated_by));
    if let Some(t) = meta.created_at {
        out.insert("created_at".into(), Value::String(t.to_string()));
    }
    if let Some(t) = meta.updated_at {
        out.insert("updated_at".into(), Value::String(t.to_string()));
    }
    Value::Object(out)
}

/// One listed tag: its id and version from `meta`, and the vocabulary fields.
fn row(tag: Tag) -> Value {
    let meta = tag.meta.unwrap_or_default();
    let mut out = serde_json::Map::new();
    out.insert("id".into(), Value::String(meta.id));
    out.insert("name".into(), Value::String(tag.name));
    out.insert(
        "status".into(),
        Value::String(status_name(tag.status).into()),
    );
    out.insert("version".into(), json!(meta.version));
    out.insert("usage_count".into(), json!(tag.usage_count));
    if !tag.canonical_urn.is_empty() {
        out.insert("canonical_urn".into(), Value::String(tag.canonical_urn));
    }
    out.insert("is_prefix".into(), Value::Bool(tag.is_prefix));
    out.insert("is_reserved".into(), Value::Bool(tag.is_reserved));
    Value::Object(out)
}

fn listed(resp: ListTagsResponse) -> (Value, u32) {
    let rows = u32::try_from(resp.tags.len()).unwrap_or(u32::MAX);
    let tags: Vec<Value> = resp.tags.into_iter().map(row).collect();
    (
        json!({ "tags": tags, "next_page_token": resp.next_page_token }),
        rows,
    )
}

/// Send one curation to `tag` under its ceiling, and render the 200's body.
///
/// `within(tag.timeout())`: the chart's `tag.requestTimeoutSeconds` is both
/// the wait and the `grpc-timeout` `tag` is told (ADR-1019), less
/// `yadgar_dial`'s margin.
async fn send(
    state: &AppState,
    request_id: &str,
    curation: Curation,
) -> Result<(Value, u32), CallError> {
    let tag = &state.tag;
    let mut client = TagServiceClient::new(crate::upstream::request_id::carrying(
        tag.channel(),
        request_id,
    ));
    let budget = tag.timeout();
    let meta = |m: Option<Meta>| (json!({ "meta": meta_json(m) }), 1);
    match curation {
        Curation::List(r) => tag
            .within(budget, r, |r| client.list_tags(r))
            .await
            .map(|resp| listed(resp.into_inner())),
        Curation::Promote(r) => tag
            .within(budget, r, |r| client.promote_tag(r))
            .await
            .map(|resp| meta(resp.into_inner().meta)),
        Curation::Alias(r) => tag
            .within(budget, r, |r| client.alias_tag(r))
            .await
            .map(|resp| meta(resp.into_inner().meta)),
        Curation::Retire(r) => tag
            .within(budget, r, |r| client.retire_tag(r))
            .await
            .map(|resp| meta(resp.into_inner().meta)),
    }
}

/// The reason token ADR-1645 passes through for `e`, if it is one of the two.
fn passed_through(e: &tonic::Status) -> Option<(StatusCode, &'static str, &'static str)> {
    let message = e.message();
    if !crate::tools::reason::has_reason_token(message) {
        return None;
    }
    let token = message.split_once(':').map(|(t, _)| t)?;
    match (e.code(), token) {
        (tonic::Code::FailedPrecondition, "VERSION_MISMATCH") => Some((
            StatusCode::CONFLICT,
            "VERSION_MISMATCH",
            "FAILED_PRECONDITION",
        )),
        (tonic::Code::Aborted, "VERSION_MISMATCH") => {
            Some((StatusCode::CONFLICT, "VERSION_MISMATCH", "ABORTED"))
        }
        (tonic::Code::NotFound, "UNKNOWN_TAG") => {
            Some((StatusCode::NOT_FOUND, "UNKNOWN_TAG", "NOT_FOUND"))
        }
        _ => None,
    }
}

/// A `tag` refusal: the two ADR-1645 tokens pass through, the rest is opaque.
fn refused(call: Call, endpoint: &'static str, request_id: &str, e: tonic::Status) -> Response {
    let Some((status, reason, label)) = passed_through(&e) else {
        return admin_failure(call, endpoint, request_id, e);
    };
    tracing::warn!(code = ?e.code(), reason, endpoint, request_id, "a tag curation was refused");
    call.fail(label);
    text(
        status,
        &json!({ "error": e.message(), "reason": reason }).to_string(),
    )
}

/// A `tag` that accepted the connection and then stalled: the same opaque
/// body as any other upstream problem.
fn timed_out(state: &AppState, call: Call, endpoint: &'static str) -> Response {
    tracing::warn!(
        timeout_secs = state.tag.timeout().as_secs(),
        endpoint,
        "a tag curation timed out waiting for tag"
    );
    call.fail("UNAVAILABLE");
    text(
        StatusCode::SERVICE_UNAVAILABLE,
        r#"{"error":"the administrative service is unavailable"}"#,
    )
}

/// The handler body all four routes share, after the handler has passed
/// `guard` and opened its `Call` (D67).
async fn curate(
    state: Arc<AppState>,
    headers: HeaderMap,
    path: &str,
    body: Bytes,
    route: Route,
    call: Call,
    request_id: String,
) -> Response {
    let Route {
        endpoint,
        verb,
        kind: _,
        parse,
    } = route;
    let authority = match authorise(
        &state,
        endpoint,
        verb,
        Ask::plain(),
        &headers,
        path,
        request_id.clone(),
    )
    .await
    {
        Ok(a) => a,
        Err(refusal) => {
            call.fail(refusal.label);
            return refusal.response;
        }
    };
    // ALWAYS AN ADMINISTRATOR HERE: `Verb::accepts_bootstrap` is false for all
    // four verbs, so `authorise` never returns `Authority::Bootstrap`. The arm
    // stays so a later change to that rule cannot send `tag` an empty user.
    let Some(actor) = authority.actor() else {
        call.fail("PERMISSION_DENIED");
        return text(StatusCode::FORBIDDEN, r#"{"error":"forbidden"}"#);
    };
    let scope = crate::attest::administrator_scope(actor.user_id, request_id.clone());
    let curation = match parse(&body, scope) {
        Ok(c) => c,
        Err(message) => {
            call.fail("INVALID_ARGUMENT");
            return text(
                StatusCode::BAD_REQUEST,
                &json!({ "error": message }).to_string(),
            );
        }
    };
    let (answer, rows) = match send(&state, &request_id, curation).await {
        Ok(a) => a,
        Err(CallError::Answered(e)) => return refused(call, endpoint, &request_id, e),
        Err(CallError::Expired) => return timed_out(&state, call, endpoint),
    };
    let rendered = answer.to_string();
    call.finish(Outcome {
        status: "OK",
        encoded_bytes: Some(rendered.len() as u64),
        rows,
        ..Default::default()
    });
    text(StatusCode::OK, &rendered)
}

/// `tag.ListTags`, behind an attested administrator only.
pub(in crate::http) async fn admin_list_tags(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Response {
    let route = Route {
        endpoint: ADMIN_LIST_TAGS,
        verb: Verb::ListTags,
        kind: Kind::Read,
        parse: list,
    };
    if let Some(refusal) = guard(
        &state,
        route.endpoint,
        route.kind,
        state.admin_limits,
        peer,
        &headers,
    )
    .await
    {
        return refusal;
    }
    let request_id = crate::request_id();
    let call = Call::start(SERVICE, route.endpoint, route.kind, tel(request_id.clone()));
    curate(state, headers, uri.path(), body, route, call, request_id).await
}

/// `tag.PromoteTag`, behind an attested administrator only.
pub(in crate::http) async fn admin_promote_tag(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Response {
    let route = Route {
        endpoint: ADMIN_PROMOTE_TAG,
        verb: Verb::PromoteTag,
        kind: Kind::Write,
        parse: promote,
    };
    if let Some(refusal) = guard(
        &state,
        route.endpoint,
        route.kind,
        state.admin_limits,
        peer,
        &headers,
    )
    .await
    {
        return refusal;
    }
    let request_id = crate::request_id();
    let call = Call::start(SERVICE, route.endpoint, route.kind, tel(request_id.clone()));
    curate(state, headers, uri.path(), body, route, call, request_id).await
}

/// `tag.AliasTag`, behind an attested administrator only.
pub(in crate::http) async fn admin_alias_tag(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Response {
    let route = Route {
        endpoint: ADMIN_ALIAS_TAG,
        verb: Verb::AliasTag,
        kind: Kind::Write,
        parse: alias,
    };
    if let Some(refusal) = guard(
        &state,
        route.endpoint,
        route.kind,
        state.admin_limits,
        peer,
        &headers,
    )
    .await
    {
        return refusal;
    }
    let request_id = crate::request_id();
    let call = Call::start(SERVICE, route.endpoint, route.kind, tel(request_id.clone()));
    curate(state, headers, uri.path(), body, route, call, request_id).await
}

/// `tag.RetireTag`, behind an attested administrator only.
pub(in crate::http) async fn admin_retire_tag(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Response {
    let route = Route {
        endpoint: ADMIN_RETIRE_TAG,
        verb: Verb::RetireTag,
        kind: Kind::Write,
        parse: retire,
    };
    if let Some(refusal) = guard(
        &state,
        route.endpoint,
        route.kind,
        state.admin_limits,
        peer,
        &headers,
    )
    .await
    {
        return refusal;
    }
    let request_id = crate::request_id();
    let call = Call::start(SERVICE, route.endpoint, route.kind, tel(request_id.clone()));
    curate(state, headers, uri.path(), body, route, call, request_id).await
}
