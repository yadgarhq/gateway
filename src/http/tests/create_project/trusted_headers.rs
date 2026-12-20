//! `create_project` under `Attestation::TrustedHeaders` (yaadgaar #1068).
//!
//! **THE ANSWER IS A FIXED REFUSAL, DECIDED BEFORE ANY OTHER STEP.** Under
//! TrustedHeaders the "attested" owner is the `x-yadgar-user` header the
//! caller wrote, so a create there would let one caller register a private
//! row owned by another. The tool refuses before attestation, throttling and
//! argument parsing: no `iam`, `project` or limiter call, and the answer
//! reads no request value.

use super::*;
use crate::attest::Attestation;
use crate::http::creating::TRUSTED_HEADERS_REFUSAL;

/// The text, as the PR names it. A rewording must change this test too.
const TEXT: &str = "create_project is refused: this gateway takes the caller's identity \
from the x-yadgar-user header (trustUnauthenticatedHeaders), so it cannot attest who would \
own a new project. Attest identity through iam to create a private project.";

async fn trusting(fake: FakeProject) -> Arc<AppState> {
    let mut state = gateway(alice(), fake).await;
    Arc::get_mut(&mut state)
        .expect("not shared yet")
        .attestation = Attestation::TrustedHeaders;
    state
}

fn assert_refused(status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body.pointer("/result/isError"),
        Some(&json!(true)),
        "{body}"
    );
    assert_eq!(text(body), TRUSTED_HEADERS_REFUSAL, "{body}");
    assert_eq!(body.get("error"), None, "{body}");
    assert_eq!(body.pointer("/result/structuredContent"), None, "{body}");
}

#[test]
fn the_refusal_text_is_the_ruled_one() {
    assert_eq!(TRUSTED_HEADERS_REFUSAL, TEXT);
}

/// A forged owner registers nothing, and the call is recorded with no user.
#[tokio::test]
async fn a_create_is_refused_and_registers_nothing() {
    let fake = FakeProject::default();
    let state = trusting(fake.clone()).await;
    let (status, body, records) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
    assert_refused(status, &body);
    assert!(fake.log.lock().unwrap().registers.is_empty());
    assert_eq!(records.len(), 1, "one CallRecord: {records:?}");
    assert_eq!(records[0]["tool"], "create_project");
    assert_eq!(records[0]["kind"], 2, "{:?}", records[0]);
    assert_eq!(
        records[0]["outcome"], "PERMISSION_DENIED",
        "{:?}",
        records[0]
    );
    assert_eq!(records[0]["user_id"], "", "{:?}", records[0]);
}

/// No `x-yadgar-user` at all: the same refusal, not an attestation 401.
#[tokio::test]
async fn a_create_with_no_user_header_gets_the_same_refusal() {
    let fake = FakeProject::default();
    let state = trusting(fake.clone()).await;
    let mut req = request("create_project", json!({ "repo": "yadgarhq/gateway" }));
    req.headers_mut().remove("x-yadgar-user");
    let (status, body, _) = send(state, req).await;
    assert_refused(status, &body);
    assert!(fake.log.lock().unwrap().registers.is_empty());
}

/// Bad arguments: the same refusal, not the argument text.
#[tokio::test]
async fn bad_arguments_get_the_same_refusal() {
    let state = trusting(FakeProject::default()).await;
    let (status, body, _) = create(&state, json!({})).await;
    assert_refused(status, &body);
}

/// The answer echoes no request value.
#[tokio::test]
async fn the_refusal_echoes_nothing_the_caller_sent() {
    let state = trusting(FakeProject::default()).await;
    let mut req = request(
        "create_project",
        json!({ "repo": "yadgarhq/gateway", "display_name": "sentinel-name-9" }),
    );
    req.headers_mut().insert(
        "x-yadgar-user",
        "yadgar:user:sentinel-owner-7".parse().expect("header"),
    );
    let (status, body, _) = send(state, req).await;
    assert_refused(status, &body);
    let raw = body.to_string();
    assert!(!raw.contains("sentinel-owner-7"), "{raw}");
    assert!(!raw.contains("sentinel-name-9"), "{raw}");
}

/// Under `Iam` nothing changes: the `iam`-resolved user owns the row, a
/// forged header does not, and the refusal text never appears.
#[tokio::test]
async fn under_iam_a_create_still_registers_for_the_resolved_user() {
    let fake = FakeProject::default();
    let state = gateway(alice(), fake.clone()).await;
    assert!(matches!(state.attestation, Attestation::Iam));
    let (status, body, _) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.pointer("/result/isError"), None, "{body}");
    assert!(
        !body.to_string().contains("create_project is refused"),
        "{body}"
    );
    let seen = fake.log.lock().unwrap().registers.clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].user_id, id("alice"));
}
