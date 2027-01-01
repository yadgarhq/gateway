//! Owned rows through the real router (ADR-1781): the owner is served, and
//! every other caller is told the name is not registered FOR THEM
//! (`PROJECT_UNREGISTERED_PERSONAL`), never `PROJECT_NOT_MEMBER`. An UNSPECIFIED
//! row is nobody's candidate, its owner's included: the name is unregistered
//! (yaadgaar 1482).
//!
//! **WHY THIS IS NOT LEFT TO `crate::project::tests`.** Those tests hand
//! `Validator::check` its user directly, so they stay green for an `attest`
//! that passed the request id, the project or `""` as the user. Each case here
//! pairs an owner who is SERVED with a non-owner who is REFUSED on the same
//! row, so a wrong argument reds one half or the other.

use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::{post, state_with};
use crate::attest::{AttestError, Attestation};
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};
use crate::pb::yadgar::project::v1::{ProjectKind, ProjectStatus, RegisteredPath};
use crate::project::{Denied, Reason, Registry, Validator};
use crate::test_accounts::id;

/// The task tools, and the five adr tools (adr S7, ADR-1650): the membership
/// check is the gateway's, before any upstream call, on every module's tools.
const TOOLS: [&str; 10] = [
    "find_tasks",
    "read_task",
    "create_task",
    "edit_task",
    "transition_task",
    "create_adr",
    "read_adr",
    "find_adrs",
    "edit_adr",
    "transition_adr",
];

/// Owned rows: alice's local and private projects, an archived one, and an
/// UNSPECIFIED row carrying alice as owner.
fn state_owning() -> std::sync::Arc<crate::http::AppState> {
    let rows = [
        ("local/solo", ProjectKind::Local, ProjectStatus::Active),
        ("alice/repo", ProjectKind::Private, ProjectStatus::Active),
        ("local/attic", ProjectKind::Local, ProjectStatus::Archived),
        ("alice/odd", ProjectKind::Unspecified, ProjectStatus::Active),
    ]
    .map(|(p, kind, status)| RegisteredPath {
        id: format!("yadgar:project:{p}"),
        path: p.to_string(),
        status: status as i32,
        owner_user_id: id("alice"),
        kind: kind as i32,
        ..RegisteredPath::default()
    });
    let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
    let s = std::sync::Arc::get_mut(&mut state).expect("the state is not shared yet");
    // An `adr` nothing answers, so the five adr tools are offered (ADR-1851)
    // and reach the membership check; none may reach the hop itself.
    s.adr = Some(crate::upstream::Upstream::new(
        tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
        std::time::Duration::from_secs(16),
    ));
    s.projects = std::sync::Arc::new(Validator::new(
        Registry::loaded_from(rows.into_iter().collect()),
        crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
    ));
    state
}

/// One `tools/call` of `tool` by `user` claiming `project`: status and the RAW
/// body bytes, so "byte-identical" means bytes.
async fn call(user: &str, project: &str, tool: &str) -> (StatusCode, Vec<u8>) {
    let arguments = if tool == "create_task" {
        json!({ "title": "t" })
    } else {
        json!({})
    };
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": tool,
            "arguments": arguments,
        }
    });
    let req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, tool)
        .header("x-yadgar-user", id(user))
        .header("x-yadgar-project", project)
        .header("x-yadgar-instance", "i-1")
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = crate::http::router(state_owning())
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body")
        .to_vec();
    (status, bytes)
}

fn reason(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice::<Value>(bytes)
        .ok()?
        .pointer("/error/data/reason")
        .cloned()
}

/// The owner passes attestation on every tool; any other caller is told the
/// name is not registered for it, on every tool.
///
/// MUTATION THIS CATCHES: pass the request id, the project or `""` as the user
/// from `attest` — the owner half reds.
#[tokio::test]
async fn the_owner_is_served_and_anyone_else_is_told_to_create_their_own() {
    for project in ["local/solo", "alice/repo"] {
        for tool in TOOLS {
            let (status, body) = call("alice", project, tool).await;
            assert_ne!(status, StatusCode::BAD_REQUEST, "{project} {tool}: owner");
            assert_eq!(reason(&body), None, "{project} {tool}: owner");

            let (status, body) = call("bob", project, tool).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{project} {tool}: other");
            assert_eq!(
                reason(&body),
                Some(json!("PROJECT_UNREGISTERED_PERSONAL")),
                "{project} {tool}"
            );
        }
    }
}

/// The OWNER of an archived row learns it is archived on a write, and reads it.
#[tokio::test]
async fn the_owner_of_an_archived_row_gets_the_archived_answer() {
    let (status, body) = call("alice", "local/attic", "edit_task").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), Some(json!("PROJECT_ARCHIVED")));

    let (status, body) = call("alice", "local/attic", "read_task").await;
    assert_ne!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&body), None);
}

/// An UNSPECIFIED row is nobody's candidate, its owner's included: every caller
/// is told the name is unregistered for them, on every tool (yaadgaar 1482).
#[tokio::test]
async fn an_unspecified_row_is_no_callers_candidate() {
    for user in ["alice", "bob"] {
        for tool in TOOLS {
            let (status, body) = call(user, "alice/odd", tool).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{user} {tool}");
            assert_eq!(
                reason(&body),
                Some(json!("PROJECT_UNREGISTERED_PERSONAL")),
                "{user} {tool}"
            );
        }
    }
}

/// THE THREE FIELDS OF THE ANSWER: 403, JSON-RPC `INVALID_REQUEST`, and the
/// `PERMISSION_DENIED` label `http/gate.rs` already uses for its 403.
#[test]
fn the_not_member_answer_is_a_403_labelled_permission_denied() {
    let answer = super::super::answer::attest_answer(&AttestError::Project(Denied {
        reason: Reason::NotMember,
        prose: "p".to_string(),
    }));
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.code, -32600, "JSON-RPC INVALID_REQUEST");
    assert_eq!(answer.label, "PERMISSION_DENIED");
    assert_eq!(answer.data, Some(json!({ "reason": "PROJECT_NOT_MEMBER" })));

    let archived = super::super::answer::attest_answer(&AttestError::Project(Denied {
        reason: Reason::Archived,
        prose: "p".to_string(),
    }));
    assert_eq!(archived.status, StatusCode::BAD_REQUEST, "unchanged");
    assert_eq!(archived.label, "INVALID_ARGUMENT", "unchanged");
}

/// AN OVER-LONG INSTANCE IS A 400 IN THE SAME STYLE AS A MISSING WORKSPACE:
/// `INVALID_ARGUMENT`, JSON-RPC `INVALID_REQUEST`, and a `reason` token.
#[test]
fn the_instance_too_long_answer_is_a_400_with_a_reason_token() {
    let answer = super::super::answer::attest_answer(&AttestError::InstanceTooLong);
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.code, -32600, "JSON-RPC INVALID_REQUEST");
    assert_eq!(answer.label, "INVALID_ARGUMENT");
    assert_eq!(
        answer.data,
        Some(json!({ "reason": "INSTANCE_TOO_LONG", "header": "x-yadgar-instance" }))
    );
    assert!(answer.message.contains("128"), "{}", answer.message);
}
