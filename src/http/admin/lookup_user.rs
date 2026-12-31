//! `POST /admin/lookup-user` (yaadgaar 270): an attested administrator names a
//! user by `external_id` and gets the `user_id` back.
//!
//! Its own file because `http/admin.rs` is at the size ceiling. The order is
//! `revoke.rs`'s, and it is the security property:
//!
//! 1. `guard` — the `Origin` check and this route's own throttle key.
//! 2. `authorise` — an attested administrator only. The bootstrap token is
//!    refused by `Verb::accepts_bootstrap` before its secret is compared.
//! 3. A strict body: one string key, `external_id`.
//! 4. The `iam` call, bounded by `AUTH_DEADLINE`.
//!
//! **THIS GATEWAY CHECKS THE SHAPE AND NOTHING ELSE ABOUT THE NAME.** The
//! 484-byte bound and the emptiness check after normalisation are `iam`'s
//! (iam.proto `LookupUserRequest`): a second copy here could drift from the
//! blind index's own normalisation. Their refusals are `INVALID_ARGUMENT`,
//! which `admin_failure` keeps opaque (ADR-0927).
//!
//! **NOT_FOUND IS 404 AND DOES NOT SAY THE NAME IS FREE.** A soft-deleted
//! user keeps its blind index, so `create-user` with that name still collides.
//! The body states only that no live user has the name. The name is never
//! logged or recorded (D72): `admin_failure` logs the code and `iam`'s message,
//! and `iam` never puts the name in a message.

use super::super::authority::*;
use super::super::dispatch::*;
use super::super::gate::*;
use super::super::*;
use crate::pb::yadgar::iam::v1::LookupUserRequest;
use crate::upstream::CallError;

/// `{external_id}`: the only accepted key, and a string.
fn target(body: &Bytes) -> Result<String, &'static str> {
    let Some(Value::Object(fields)) = parsed(body) else {
        return Err("the body must be a JSON object");
    };
    if fields.keys().any(|k| k != "external_id") {
        return Err("the only accepted key is `external_id`");
    }
    match fields.get("external_id") {
        Some(Value::String(name)) => Ok(name.clone()),
        _ => Err("`external_id` is required and must be a string"),
    }
}

/// An `iam` refusal on lookup-user: NOT_FOUND is a 404, every other code is
/// `admin_failure`'s opaque answer.
fn refused(call: Call, request_id: &str, e: tonic::Status) -> Response {
    if e.code() != tonic::Code::NotFound {
        return admin_failure(call, ADMIN_LOOKUP_USER, request_id, e);
    }
    call.fail("NOT_FOUND");
    text(StatusCode::NOT_FOUND, r#"{"error":"no such user"}"#)
}

/// `iam.LookupUser`, behind an attested administrator only.
pub(in crate::http) async fn admin_lookup_user(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Response {
    if let Some(refusal) = guard(
        &state,
        ADMIN_LOOKUP_USER,
        Kind::Read,
        state.admin_limits,
        peer,
        &headers,
    )
    .await
    {
        return refusal;
    }
    let request_id = crate::request_id();
    let call = Call::start(
        SERVICE,
        ADMIN_LOOKUP_USER,
        Kind::Read,
        tel(request_id.clone()),
    );
    let authority = match authorise(
        &state,
        ADMIN_LOOKUP_USER,
        Verb::LookupUser,
        Ask::plain(),
        &headers,
        uri.path(),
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
    let external_id = match target(&body) {
        Ok(name) => name,
        Err(message) => {
            call.fail("INVALID_ARGUMENT");
            return text(
                StatusCode::BAD_REQUEST,
                &json!({ "error": message }).to_string(),
            );
        }
    };

    let mut client = IamServiceClient::new(crate::upstream::request_id::carrying(
        state.iam.channel(),
        &request_id,
    ));
    let request = LookupUserRequest {
        external_id,
        unverified_actor: authority.actor(),
    };
    let resp = match state.iam_rpc(request, |r| client.lookup_user(r)).await {
        Ok(r) => r.into_inner(),
        Err(CallError::Answered(e)) => return refused(call, &request_id, e),
        Err(CallError::Expired) => return admin_timeout(call, ADMIN_LOOKUP_USER),
    };

    // `iam` promises a `user_id` on OK. An empty one is not relayed as a
    // success: the false green is a 200 with nothing to act on.
    if resp.user_id.is_empty() {
        return admin_failure(
            call,
            ADMIN_LOOKUP_USER,
            &request_id,
            tonic::Status::internal("iam answered LookupUser without a user id"),
        );
    }
    let rendered = json!({ "user_id": resp.user_id }).to_string();
    call.finish(Outcome {
        status: "OK",
        encoded_bytes: Some(rendered.len() as u64),
        rows: 1,
        ..Default::default()
    });
    text(StatusCode::OK, &rendered)
}
