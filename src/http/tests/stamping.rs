//! Stage 5's stamping through the real router: under enforcement the RESOLVED
//! path is what the call carries, and the tool result says whether the claim
//! had a row of its own (`plans/project-validation.md`, D52's soft landing).
//!
//! **WHY THIS IS NOT LEFT TO `crate::attest::tests`.** Those tests read the
//! `Scope` `attest` builds. Only a request through the router can see what the
//! CALLER is told, and the caller being told is the whole justification D52
//! gives for landing on an ancestor rather than refusing.
//!
//! **THE STAMP IS AN ID; WHAT THE CALLER IS SHOWN IS A NAME (ADR-1781).** The
//! scope carries `yadgar:project:<...>`; the resolution note and `_meta` name
//! the row, and no id ever reaches the body.

use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::{post, state_with};
use crate::attest::Attestation;
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};
use crate::project::{Registry, Validator};

/// A registered repository. Its anchor is `yadgarhq`.
const ROW: &str = "yadgarhq/docs";

/// A marker-file subpath beneath [`ROW`] (D53), with no row of its own.
const SUBPATH: &str = "yadgarhq/docs/services/api";

/// The `_meta` key the resolution rides under.
const KEY: &str = "io.yadgarhq/projectResolution";

/// An `nobody/x` claim's refusal: the caller's own namespace, naming the CLI.
const REFUSED_PROSE: &str = "PROJECT_UNREGISTERED_PERSONAL: no project named \"nobody/x\" is registered for you. Run `yaadgaar project create` in this repository or folder.";

/// A registry holding the anchor and [`ROW`], as org rows.
fn state_stamping() -> std::sync::Arc<crate::http::AppState> {
    let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
    std::sync::Arc::get_mut(&mut state)
        .expect("the state is not shared yet")
        .projects = std::sync::Arc::new(Validator::new(
        Registry::loaded_with(["yadgarhq", ROW].map(str::to_string)),
        crate::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
    ));
    state
}

/// One `find_tasks` claiming `claimed`, answered as raw bytes.
async fn call(claimed: &str) -> (StatusCode, String) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
                meta_keys::CLIENT_CAPABILITIES: {},
            },
            "name": "find_tasks",
            "arguments": {},
        }
    });
    let req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, "find_tasks")
        .header("x-yadgar-user", "max")
        .header("x-yadgar-project", claimed)
        .header("x-yadgar-instance", "i-1")
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = crate::http::router(state_stamping())
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    (
        status,
        String::from_utf8(bytes.to_vec()).expect("a JSON body is UTF-8"),
    )
}

fn parsed(body: &str) -> Value {
    serde_json::from_str(body).expect("the body is JSON")
}

/// The resolution entry under `_meta`, if any.
fn resolution(body: &str) -> Option<Value> {
    parsed(body)
        .pointer("/result/_meta")
        .and_then(|m| m.get(KEY))
        .cloned()
}

/// The text of the result's LAST content item.
fn last_text(body: &str) -> Option<String> {
    let v = parsed(body);
    let items = v.pointer("/result/content")?.as_array()?;
    Some(items.last()?.get("text")?.as_str()?.to_string())
}

/// The note the model reads, for `claimed` resolving to [`ROW`].
fn note(claimed: &str) -> String {
    format!("project claim \"{claimed}\" resolved to \"{ROW}\"")
}

/// D52's soft landing, made visible: the ancestor is named, `exact` is false,
/// and a content note tells the model.
///
/// MUTATION THIS CATCHES: never stamping under enforcement, or dropping the
/// content note.
#[tokio::test]
async fn under_enforcement_a_subpath_claim_lands_at_its_ancestor_with_exact_false() {
    let (status, body) = call(SUBPATH).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        resolution(&body),
        Some(json!({ "resolvedPath": ROW, "exact": false })),
        "{body}"
    );
    assert_eq!(last_text(&body), Some(note(SUBPATH)), "{body}");
    assert!(
        !body.contains("yadgar:project:"),
        "the id never reaches the caller: {body}"
    );
}

/// A case-folded claim is exact, but the caller is still told: the stamped
/// spelling differs from what it typed (Max's ruling, 2026-10-19).
///
/// MUTATION THIS CATCHES: emitting only when `!exact`.
#[tokio::test]
async fn under_enforcement_a_case_folded_claim_is_told_its_registered_spelling() {
    let folded = "YadgarHQ/Docs";
    let (status, body) = call(folded).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        resolution(&body),
        Some(json!({ "resolvedPath": ROW, "exact": true })),
        "{body}"
    );
    assert_eq!(last_text(&body), Some(note(folded)), "{body}");
}

/// A claim byte-identical to its row is stamped unchanged and NOTHING is said:
/// no key, no note — `plans/project-registry-callers.md` §3 as amended.
///
/// MUTATION THIS CATCHES: emitting on every resolution.
#[tokio::test]
async fn under_enforcement_a_byte_identical_claim_is_told_nothing() {
    let (status, body) = call(ROW).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(resolution(&body), None, "{body}");
    assert_eq!(parsed(&body).pointer("/result/_meta"), None, "{body}");
    assert_eq!(
        parsed(&body)
            .pointer("/result/content")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1),
        "no note is appended: {body}"
    );
}

/// A name no row the caller may reach holds: the caller's own namespace, and
/// the command that creates it (R4), never `PROJECT_UNRESOLVABLE`.
#[tokio::test]
async fn an_unregistered_name_is_refused_personal_naming_the_cli() {
    let (status, body) = call("nobody/x").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let v = parsed(&body);
    assert_eq!(
        v.pointer("/error/data/reason"),
        Some(&json!("PROJECT_UNREGISTERED_PERSONAL"))
    );
    assert_eq!(v.pointer("/error/message"), Some(&json!(REFUSED_PROSE)));
}

/// The resolution MERGES into a result `_meta` that already holds keys, and the
/// note is APPENDED after the existing content, which is left as it was.
///
/// MUTATION THIS CATCHES: inserting a fresh `_meta` object over the old one,
/// or rewriting the content items.
#[test]
fn the_resolution_merges_into_existing_meta_and_appends_to_content() {
    let payload = json!({ "jsonrpc": "2.0", "id": 1, "result": {
        "content": [{ "type": "text", "text": "the tool's own answer" }],
        "resultType": "complete",
        "_meta": { "io.yadgarhq/somethingElse": 7 },
    }});
    let merged =
        crate::http::call::with_resolution(payload, SUBPATH, Some((ROW.to_string(), false)));
    assert_eq!(
        merged.pointer("/result/_meta"),
        Some(&json!({
            "io.yadgarhq/somethingElse": 7,
            KEY: { "resolvedPath": ROW, "exact": false },
        })),
        "{merged}"
    );
    assert_eq!(
        merged.pointer("/result/content"),
        Some(&json!([
            { "type": "text", "text": "the tool's own answer" },
            { "type": "text", "text": note(SUBPATH) },
        ])),
        "{merged}"
    );
}
