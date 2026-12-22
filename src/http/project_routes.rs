//! `POST /project/{create,rename,archive,unarchive}`: the four owned-row verbs
//! the CLI calls (ADR-1784 R4, ADR-1785 OQ6/OQ7; plans/projects-refactor-
//! 2026-12-22.md, "The gateway's project routes").
//!
//! **NOT MCP TOOLS.** `create_project` left the catalogue (R4): an MCP tool is in
//! every agent's catalogue, and these routes are reached by `yaadgaar project
//! ...` over HTTP, as `/auth/whoami` is.
//!
//! **ORDER, ON EVERY ROUTE:**
//!
//! 1. Under `Attestation::TrustedHeaders` a FIXED refusal, before any other
//!    step and with no upstream call (#1068): the gateway cannot attest who
//!    would own the row.
//! 2. The origin and source-address guard, as `whoami`.
//! 3. The bearer credential, attested with no project claimed.
//! 4. The caller's `project.write` bucket, recorded as a write.
//! 5. The body, then the verb (`crate::project::create`).
//! 6. On a change: this replica has reloaded; the broadcast is published.
//!
//! **THE STORE'S REFUSALS ARE RELAYED VERBATIM.** `PROJECT_NAMESPACE_RESERVED`
//! and the seeder-only org-archive sentence are project-db's text, answered
//! `400` like `PROJECT_UNREGISTERED_ORG` (ADR-0673). The gateway composes no
//! second copy of either.

use super::answer::*;
use super::authority::*;
use super::call::*;
use super::dispatch::*;
use super::gate::*;
use super::*;

use crate::project::{ChangeError, Changed, CreateKind, OwnedVerb};

const PROJECT_CREATE: &str = "project/create";
const PROJECT_RENAME: &str = "project/rename";
const PROJECT_ARCHIVE: &str = "project/archive";
const PROJECT_UNARCHIVE: &str = "project/unarchive";

/// The module whose bucket a project verb spends (D74).
const MODULE: &str = "project";

/// The fixed answer under `Attestation::TrustedHeaders` (#1068).
pub(super) const TRUSTED_HEADERS_REFUSAL: &str = "project verbs are refused: this gateway takes \
     the caller's identity from the x-yadgar-user header (trustUnauthenticatedHeaders), so it \
     cannot attest who owns a project. Attest identity through iam to create, rename, archive \
     or unarchive a project.";

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/project/create", post(create).fallback(method_not_allowed))
        .route("/project/rename", post(rename).fallback(method_not_allowed))
        .route(
            "/project/archive",
            post(archive).fallback(method_not_allowed),
        )
        .route(
            "/project/unarchive",
            post(unarchive).fallback(method_not_allowed),
        )
}

/// One parsed request body.
enum Verb {
    Create {
        kind: CreateKind,
        name: String,
        display_name: String,
    },
    Owned {
        name: String,
        verb: OwnedVerb,
    },
}

// observe-coverage: exempt — delegates to `serve`, which records every path
// itself: the trusted-header refusal and the verb open their own `Call`,
// `guard` and `record_throttled` record their refusals, and an attestation
// failure opens one before it answers (as `whoami` and `dispatch` do).
async fn create(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    serve(&state, PROJECT_CREATE, peer, &headers, &body).await
}

// observe-coverage: exempt — delegates to `serve`, which records every path
// itself: the trusted-header refusal and the verb open their own `Call`,
// `guard` and `record_throttled` record their refusals, and an attestation
// failure opens one before it answers (as `whoami` and `dispatch` do).
async fn rename(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    serve(&state, PROJECT_RENAME, peer, &headers, &body).await
}

// observe-coverage: exempt — delegates to `serve`, which records every path
// itself: the trusted-header refusal and the verb open their own `Call`,
// `guard` and `record_throttled` record their refusals, and an attestation
// failure opens one before it answers (as `whoami` and `dispatch` do).
async fn archive(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    serve(&state, PROJECT_ARCHIVE, peer, &headers, &body).await
}

// observe-coverage: exempt — delegates to `serve`, which records every path
// itself: the trusted-header refusal and the verb open their own `Call`,
// `guard` and `record_throttled` record their refusals, and an attestation
// failure opens one before it answers (as `whoami` and `dispatch` do).
async fn unarchive(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    serve(&state, PROJECT_UNARCHIVE, peer, &headers, &body).await
}

/// The shared body of the four routes, in the module comment's order.
async fn serve(
    state: &AppState,
    endpoint: &'static str,
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    if !matches!(state.attestation, attest::Attestation::Iam) {
        let call = Call::start(SERVICE, endpoint, Kind::Write, tel(crate::request_id()));
        call.fail("PERMISSION_DENIED");
        return error(StatusCode::FORBIDDEN, TRUSTED_HEADERS_REFUSAL);
    }
    let limits = state.credential_limits;
    if let Some(refusal) = guard(state, endpoint, Kind::Write, limits, peer, headers).await {
        return refusal;
    }
    let request_id = crate::request_id();
    let attested = match attest::attest_unscoped(
        &state.attestation,
        &state.iam,
        &state.credentials,
        header(headers, axum::http::header::AUTHORIZATION.as_str()),
        Claimed {
            user_id: header(headers, "x-yadgar-user"),
            project_id: None,
            instance_id: header(headers, "x-yadgar-instance"),
            access: crate::project::Access::Write,
        },
        request_id.clone(),
    )
    .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = %e, endpoint, "project verb attestation failed");
            let refusal = attested_refusal(&e);
            Call::start(SERVICE, endpoint, Kind::Write, tel(request_id)).fail(refusal.label);
            return refusal.response;
        }
    };
    let scope = attested.scope;
    let throttle = throttled(
        state,
        &Value::Null,
        &scope,
        endpoint,
        MODULE,
        Kind::Write,
        &attested.limits,
    );
    if let Some(refusal) = throttle.await {
        record_throttled(endpoint, Kind::Write, observed(request_id, &scope));
        return refusal;
    }
    let call = Call::start(SERVICE, endpoint, Kind::Write, observed(request_id, &scope));
    let verb = match parse(endpoint, body) {
        Ok(verb) => verb,
        Err(why) => {
            call.fail("INVALID_ARGUMENT");
            return error(StatusCode::BAD_REQUEST, &why);
        }
    };
    let answered = match verb {
        Verb::Create {
            kind,
            name,
            display_name,
        } => {
            state
                .projects
                .create(&scope, kind, &name, &display_name)
                .await
        }
        Verb::Owned { name, verb } => state.projects.change(&scope, &name, verb).await,
    };
    respond(state, call, answered).await
}

/// Answer one verb's outcome, publishing a change first.
async fn respond(state: &AppState, call: Call, answered: Result<Changed, ChangeError>) -> Response {
    match answered {
        Ok(changed) => {
            if changed.changed() {
                state.broadcast.publish(&changed.id).await;
            }
            let rendered = serde_json::to_string(&changed).unwrap_or_default();
            call.finish(Outcome {
                status: "OK",
                encoded_bytes: Some(rendered.len() as u64),
                rows: 1,
                ..Default::default()
            });
            text(StatusCode::OK, &rendered)
        }
        Err(ChangeError::Denied(denied)) => {
            let answer = attest_answer(&attest::AttestError::Project(denied));
            call.fail(answer.label);
            let reason = answer.data.and_then(|d| d.get("reason").cloned());
            let body = json!({ "error": answer.message, "reason": reason });
            text(answer.status, &body.to_string())
        }
        Err(ChangeError::Upstream(status)) => {
            let (http, message) = relayed(&status);
            call.fail(yadgar_telemetry::grpc::status_name(&status));
            error(http, &message)
        }
    }
}

/// The HTTP status and text for a refusal or failure from `project`.
///
/// A REFUSAL keeps the store's text verbatim: it is written for the caller
/// (`PROJECT_NAMESPACE_RESERVED: ...`, the seeder-only archive sentence, a
/// grammar refusal). A FAILURE says only what kind it was: its text may name
/// the storage layer.
fn relayed(status: &tonic::Status) -> (StatusCode, String) {
    use tonic::Code;
    match status.code() {
        Code::FailedPrecondition | Code::InvalidArgument | Code::NotFound | Code::OutOfRange => {
            (StatusCode::BAD_REQUEST, status.message().to_string())
        }
        Code::AlreadyExists | Code::Aborted => (StatusCode::CONFLICT, status.message().to_string()),
        Code::Unavailable | Code::DeadlineExceeded | Code::ResourceExhausted => (
            StatusCode::SERVICE_UNAVAILABLE,
            "the project registry did not answer; retry".to_string(),
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            "the project registry could not serve this request; the detail is in the gateway's \
             log"
            .to_string(),
        ),
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    text(status, &json!({ "error": message }).to_string())
}

/// The body of one route, as its verb.
///
/// Through [`parsed`], the one parse every administrative body takes; then
/// every field is checked by name and type before any of it is used.
fn parse(endpoint: &str, body: &Bytes) -> Result<Verb, String> {
    let value = parsed(body).ok_or_else(|| "the body is not JSON".to_string())?;
    let field = |key: &str| -> Result<String, String> {
        match value.get(key) {
            Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
            Some(Value::String(_)) | None => Err(format!("`{key}` is required")),
            Some(_) => Err(format!("`{key}` must be a string")),
        }
    };
    let allowed: &[&str] = match endpoint {
        PROJECT_CREATE => &["kind", "name", "display_name"],
        PROJECT_RENAME => &["from", "to"],
        _ => &["name"],
    };
    let Some(map) = value.as_object() else {
        return Err("the body must be a JSON object".to_string());
    };
    if let Some(extra) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!(
            "`{extra}` is not a field of this request; it takes {}",
            allowed.join(", ")
        ));
    }
    Ok(match endpoint {
        PROJECT_CREATE => Verb::Create {
            kind: match field("kind")?.as_str() {
                "private" => CreateKind::Private,
                "local" => CreateKind::Local,
                _ => return Err("`kind` must be \"private\" or \"local\"".to_string()),
            },
            name: field("name")?,
            display_name: match value.get("display_name") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => return Err("`display_name` must be a string".to_string()),
            },
        },
        PROJECT_RENAME => Verb::Owned {
            name: field("from")?,
            verb: OwnedVerb::Rename { to: field("to")? },
        },
        PROJECT_ARCHIVE => Verb::Owned {
            name: field("name")?,
            verb: OwnedVerb::Archive,
        },
        _ => Verb::Owned {
            name: field("name")?,
            verb: OwnedVerb::Unarchive,
        },
    })
}
