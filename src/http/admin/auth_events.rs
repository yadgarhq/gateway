//! `POST /admin/auth-events` (audit AU10, ADR-1698 AQ4): an administrator
//! reads the authentication trail through `audit`'s `ListAuthEvents`.
//!
//! **NOT AN MCP TOOL** (ADR-0492): `tools::SERVED` gains no name.
//!
//! The order is `tags.rs`'s, which is the security property:
//!
//! 1. `guard` — the `Origin` check and this route's own throttle key.
//! 2. `authorise` — an attested administrator only. The bootstrap token is
//!    refused by `Verb::accepts_bootstrap` before its secret is compared.
//! 3. A strict body: an unknown key, an `outcome` other than `"success"` or
//!    `"failure"`, or a time that is not RFC 3339 is a 400.
//! 4. The `audit` call, bounded by `audit.requestTimeoutSeconds` and stated to
//!    `audit` as `grpc-timeout` (ADR-1019).
//!
//! **OPTIONAL HOP (ADR-1851 step 1).** With no `AUDIT_HOST`/`AUDIT_PORT`,
//! `AppState.audit` is `None` and step 4 answers the opaque 503 that an
//! unreachable `audit` answers, with nothing dialled. Steps 1-3 run first, so
//! a caller who is not an administrator cannot tell whether an audit exists.
//!
//! **EVERY `audit` REFUSAL IS `admin_failure`'s** (ADR-0927): this route is not
//! an MCP tool, so the tool reason path (`REASON_TOKENS`) does not apply.

use super::super::authority::*;
use super::super::dispatch::*;
use super::super::gate::*;
use super::super::*;
use crate::pb::yadgar::audit::v1::{AuthEvent, AuthKind, AuthOutcome};
use crate::pb::yadgar::auditapi::v1::{
    audit_service_client::AuditServiceClient, ListAuthEventsRequest, ListAuthEventsResponse,
};
use crate::upstream::CallError;

/// The body keys this route accepts. Any other key is a 400.
const KEYS: [&str; 6] = [
    "since",
    "until",
    "source_addr",
    "user_id",
    "outcome",
    "page_token",
];

/// The opaque body of every unavailability on this route (ADR-0927).
const UNAVAILABLE: &str = r#"{"error":"the administrative service is unavailable"}"#;

/// An optional RFC 3339 time, or the 400's message.
fn time(
    fields: &serde_json::Map<String, Value>,
    key: &str,
    message: &'static str,
) -> Result<Option<prost_types::Timestamp>, &'static str> {
    match fields.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => s.parse().map(Some).map_err(|_| message),
        Some(_) => Err(message),
    }
}

/// An optional non-empty string. `audit-db` refuses `""` on both filters, so
/// it is refused here, before the call.
fn text_filter(
    fields: &serde_json::Map<String, Value>,
    key: &str,
    message: &'static str,
) -> Result<Option<String>, &'static str> {
    match fields.get(key) {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(message),
    }
}

/// `"success"` or `"failure"`, and nothing finer (ADR-0569).
fn outcome(fields: &serde_json::Map<String, Value>) -> Result<Option<i32>, &'static str> {
    match fields.get("outcome").map(Value::as_str) {
        None => Ok(None),
        Some(Some("success")) => Ok(Some(AuthOutcome::Success as i32)),
        Some(Some("failure")) => Ok(Some(AuthOutcome::Failure as i32)),
        Some(_) => Err("`outcome` must be \"success\" or \"failure\""),
    }
}

/// The request body as `audit` receives it. `page_size` is always 0, which
/// `audit-db` reads as 100: no body key sets it.
fn request(body: &Bytes) -> Result<ListAuthEventsRequest, &'static str> {
    let Some(Value::Object(fields)) = parsed(body) else {
        return Err("the body must be a JSON object");
    };
    if fields.keys().any(|k| !KEYS.contains(&k.as_str())) {
        return Err(
            "the body accepts only `since`, `until`, `source_addr`, `user_id`, `outcome` and \
             `page_token`",
        );
    }
    let page_token = match fields.get("page_token") {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err("`page_token` must be a string"),
    };
    Ok(ListAuthEventsRequest {
        since: time(&fields, "since", "`since` must be an RFC 3339 time")?,
        until: time(&fields, "until", "`until` must be an RFC 3339 time")?,
        source_addr: text_filter(
            &fields,
            "source_addr",
            "`source_addr` must be a non-empty string",
        )?,
        self_asserted_user_id: text_filter(
            &fields,
            "user_id",
            "`user_id` must be a non-empty string",
        )?,
        outcome: outcome(&fields)?,
        page_size: 0,
        page_token,
    })
}

/// One event. An absent user or address is an absent key, never `""`.
fn event(e: AuthEvent) -> Value {
    let kind = match AuthKind::try_from(e.kind) {
        Ok(AuthKind::Login) => "login",
        Ok(AuthKind::Enrol) => "enrol",
        _ => "unspecified",
    };
    let outcome = match AuthOutcome::try_from(e.outcome) {
        Ok(AuthOutcome::Success) => "success",
        Ok(AuthOutcome::Failure) => "failure",
        _ => "unspecified",
    };
    let mut out = serde_json::Map::new();
    out.insert("id".into(), Value::String(e.id));
    if let Some(t) = e.occurred_at {
        out.insert("occurred_at".into(), Value::String(t.to_string()));
    }
    out.insert("kind".into(), Value::String(kind.into()));
    out.insert("outcome".into(), Value::String(outcome.into()));
    if let Some(user) = e.self_asserted_user_id {
        out.insert("user_id".into(), Value::String(user));
    }
    if let Some(addr) = e.source_addr {
        out.insert("source_addr".into(), Value::String(addr));
    }
    Value::Object(out)
}

/// The 200's body and its row count. An empty token is an absent key.
fn answer(resp: ListAuthEventsResponse) -> (String, u32) {
    let rows = u32::try_from(resp.events.len()).unwrap_or(u32::MAX);
    let mut out = serde_json::Map::new();
    out.insert(
        "events".into(),
        Value::Array(resp.events.into_iter().map(event).collect()),
    );
    if !resp.next_page_token.is_empty() {
        out.insert(
            "next_page_token".into(),
            Value::String(resp.next_page_token),
        );
    }
    (Value::Object(out).to_string(), rows)
}

/// The opaque 503: no `audit` configured, or one that stalled past its bound.
fn unavailable(call: Call, why: &'static str) -> Response {
    tracing::warn!(endpoint = ADMIN_AUTH_EVENTS, "{why}");
    call.fail("UNAVAILABLE");
    text(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE)
}

/// `audit.ListAuthEvents`, behind an attested administrator only.
pub(in crate::http) async fn admin_auth_events(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Response {
    let kind = Kind::Read;
    if let Some(refusal) = guard(
        &state,
        ADMIN_AUTH_EVENTS,
        kind,
        state.admin_limits,
        peer,
        &headers,
    )
    .await
    {
        return refusal;
    }
    let request_id = crate::request_id();
    let call = Call::start(SERVICE, ADMIN_AUTH_EVENTS, kind, tel(request_id.clone()));
    if let Err(refusal) = authorise(
        &state,
        ADMIN_AUTH_EVENTS,
        Verb::ListAuthEvents,
        Ask::plain(),
        &headers,
        uri.path(),
        request_id.clone(),
    )
    .await
    {
        call.fail(refusal.label);
        return refusal.response;
    }
    let req = match request(&body) {
        Ok(r) => r,
        Err(message) => {
            call.fail("INVALID_ARGUMENT");
            return text(
                StatusCode::BAD_REQUEST,
                &json!({ "error": message }).to_string(),
            );
        }
    };
    let Some(audit) = state.audit.as_ref() else {
        return unavailable(
            call,
            "no audit configured (AUDIT_HOST and AUDIT_PORT unset), so /admin/auth-events \
             cannot be served",
        );
    };
    let mut client = AuditServiceClient::new(crate::upstream::request_id::carrying(
        audit.channel(),
        &request_id,
    ));
    // `within(audit.timeout())`: the chart's `audit.requestTimeoutSeconds` is
    // both the wait and the `grpc-timeout` `audit` is told (ADR-1019).
    let resp = match audit
        .within(audit.timeout(), req, |r| client.list_auth_events(r))
        .await
    {
        Ok(r) => r.into_inner(),
        Err(CallError::Answered(e)) => {
            return admin_failure(call, ADMIN_AUTH_EVENTS, &request_id, e)
        }
        Err(CallError::Expired) => {
            return unavailable(call, "ListAuthEvents timed out waiting for audit")
        }
    };
    let (rendered, rows) = answer(resp);
    call.finish(Outcome {
        status: "OK",
        encoded_bytes: Some(rendered.len() as u64),
        rows,
        ..Default::default()
    });
    text(StatusCode::OK, &rendered)
}
