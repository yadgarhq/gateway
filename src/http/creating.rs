//! `create_project`: the caller's own private project, registered through
//! `project` (ADR-1767).
//!
//! Split out of [`super::dispatch`] for the file-size ceiling, modelled on
//! [`super::listing`]. [`super::dispatch::tools_call`] routes the tool here
//! BEFORE it attests: the project this tool names does not exist yet, so
//! there is no `X-Yadgar-Project` to check.
//!
//! **UNDER `Iam`: ATTESTED FOR A WRITE, THROTTLED AS ONE, RECORDED AS ONE.** The listing
//! reads; this registers a row, so it spends `project.write` and its
//! `CallRecord` says `write`.
//!
//! **THE OWNER IS THE ATTESTED CALLER, AND NO ARGUMENT NAMES A USER.** The
//! arguments are `repo` and `display_name`; anything else is refused before
//! any upstream call, and the refusal never echoes the name it was sent. The
//! attested caller is the `iam`-resolved user. Under
//! `Attestation::TrustedHeaders` (development only) the "attested" user would
//! be the caller's own `x-yadgar-user` header, so there the tool answers the
//! fixed [`TRUSTED_HEADERS_REFUSAL`] before any other step (yaadgaar #1068).
//!
//! **A REFUSAL FROM `project` IS RELAYED AS IT CAME** (`ToolError::Upstream`,
//! rendered by `tools::reason::upstream_text`). Its `PERMISSION_DENIED` means
//! this gateway is not admitted as `gateway-caller`, a wiring fault; it is
//! never rendered as `PROJECT_NOT_MEMBER`, which is for membership only.

use super::call::*;
use super::gate::*;
use super::*;

/// The answer to every `create_project` under `Attestation::TrustedHeaders`
/// (yaadgaar #1068). Fixed text: it reads no request value.
pub(super) const TRUSTED_HEADERS_REFUSAL: &str = "create_project is refused: this gateway takes the caller's identity from the x-yadgar-user header (trustUnauthenticatedHeaders), so it cannot attest who would own a new project. Attest identity through iam to create a private project.";

/// Under `Iam`: attest, throttle, register, and answer — recording the call
/// (D67). Under TrustedHeaders: the fixed refusal, recorded the same way.
pub(super) async fn create_project(
    state: &Arc<AppState>,
    id: &Value,
    params: &Value,
    headers: &HeaderMap,
    (label, module): (&'static str, &'static str),
    request_id: String,
) -> Response {
    // FIRST, before attestation, throttling and the arguments (yaadgaar
    // #1068): under TrustedHeaders the owner would be whatever header the
    // caller wrote. Recorded with an empty scope, so no forged id reaches D67.
    if !matches!(state.attestation, attest::Attestation::Iam) {
        let call = Call::start(
            SERVICE,
            label,
            Kind::Write,
            super::dispatch::tel(request_id),
        );
        let payload = mcp::result(
            id,
            as_object(json!({
                "content": [{ "type": "text", "text": TRUSTED_HEADERS_REFUSAL }],
                "isError": true,
            })),
        );
        return answer(call, "PERMISSION_DENIED", 0, &payload);
    }
    let attested = match attest::attest_unscoped(
        &state.attestation,
        &state.iam,
        &state.credentials,
        header(headers, axum::http::header::AUTHORIZATION.as_str()),
        Claimed {
            user_id: header(headers, "x-yadgar-user"),
            // IGNORED IF SENT: the project is built by `project` from the
            // attested user, and does not exist yet.
            project_id: None,
            instance_id: header(headers, "x-yadgar-instance"),
            access: crate::project::Access::Write,
        },
        request_id.clone(),
    )
    .await
    {
        Ok(a) => a,
        Err(e) => return attest_refusal(&e, id, label, tools::CREATE_PROJECT, request_id),
    };
    let scope = attested.scope;
    if let Some(refusal) = throttled(
        state,
        id,
        &scope,
        label,
        module,
        Kind::Write,
        &attested.limits,
    )
    .await
    {
        record_throttled(label, Kind::Write, observed(request_id, &scope));
        return refusal;
    }

    let call = Call::start(SERVICE, label, Kind::Write, observed(request_id, &scope));
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    let outcome = register(&state.projects, &scope, &args).await;
    let (status, rows, payload) = shape(id, outcome);
    answer(call, status, rows, &payload)
}

/// Finish the call's record and answer its body as JSON.
fn answer(call: Call, status: &'static str, rows: u32, payload: &Value) -> Response {
    let rendered = serde_json::to_string(payload).unwrap_or_default();
    call.finish(Outcome {
        status,
        encoded_bytes: Some(rendered.len() as u64),
        payload: rendered.clone(),
        rows,
        ..Default::default()
    });
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        rendered,
    )
        .into_response()
}

/// The registered row, or why there is none.
async fn register(
    projects: &crate::project::Validator,
    scope: &crate::pb::yadgar::common::v1::Scope,
    args: &Value,
) -> Result<tools::Output, tools::ToolError> {
    let (repo, display_name) = arguments(args)?;
    let row = projects
        .register_private(scope, &repo, &display_name, &scope.request_id)
        .await?;
    Ok(tools::Output {
        content: serde_json::to_value(row).unwrap_or(Value::Null),
        // One row registered (or found, on a repeat).
        rows: 1,
    })
}

/// `repo` and `display_name` (empty when absent), and a refusal for anything
/// else. The canonical form of `repo` is `project`'s to judge: one rule, in
/// one place, answered as `INVALID_ARGUMENT`.
fn arguments(args: &Value) -> Result<(String, String), tools::ToolError> {
    let invalid = |m: &str| tools::ToolError::Invalid(m.to_string());
    let Some(map) = args.as_object() else {
        return Err(invalid("create_project takes an object of arguments"));
    };
    // THE NAME IS NOT ECHOED: it is caller-written and may hold anything.
    if map
        .keys()
        .any(|k| !matches!(k.as_str(), "repo" | "display_name"))
    {
        return Err(invalid(
            "create_project takes `repo` and an optional `display_name`, and nothing else; \
             the owner is always the caller",
        ));
    }
    let repo = match map.get("repo") {
        Some(Value::String(r)) => r.clone(),
        Some(_) => return Err(invalid("`repo` must be a string")),
        None => return Err(invalid("`repo` is required, as <owner>/<repo>")),
    };
    let display_name = match map.get("display_name") {
        None => String::new(),
        Some(Value::String(d)) => d.clone(),
        Some(_) => return Err(invalid("`display_name` must be a string")),
    };
    Ok((repo, display_name))
}
