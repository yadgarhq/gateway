//! The whole `tools/list` answer of a FULLY CONFIGURED deployment, pinned
//! byte for byte (yaadgaar #793).
//!
//! Every optional module is configured here: `wiki`, the notice `queue`,
//! `adr` and `recall` (ADR-1851); `agent-prompt` is always configured. So every member of `SERVED` is listed, and
//! `create_memory` carries its queued text (queue QU8). A change to any name,
//! title, description, schema or the order of the list turns this red.
//!
//! **THE FIXTURE IS JSON, AND THE COMPARISON IS STILL ON BYTES.** prettier
//! formats `tools_list_all.json`, so the file's own bytes are not the answer's.
//! The test parses the fixture and serialises it compactly: with no
//! `preserve_order` on `serde_json`, that is the one byte form of the value,
//! and the router's body is compared with it as a string.

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::{post, state_with};
use crate::attest::Attestation;
use crate::http::{AppState, Knobs, Notices};
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};

/// The expected answer.
const FIXTURE: &str = include_str!("tools_list_all.json");

/// A lazy channel to an address nothing serves. `tools/list` dials nothing.
fn nowhere() -> tonic::transport::Channel {
    tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy()
}

/// A trusted-headers gateway with every optional module configured.
fn fully_configured() -> Arc<AppState> {
    let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
    let s = Arc::get_mut(&mut state).expect("the state is not shared yet");
    let timeout = std::time::Duration::from_secs(16);
    s.wiki = Some(crate::upstream::WikiUpstream::new(nowhere(), timeout));
    s.adr = Some(crate::upstream::AdrUpstream::new(nowhere(), timeout));
    s.recall = Some(crate::tools::Recall {
        upstream: crate::upstream::RecallUpstream::new(nowhere(), timeout),
        handles: crate::tools::handle::Handles::new(
            Arc::new(crate::tools::handle::Valkey::new(
                redis::Client::open("redis://127.0.0.1:1").expect("a client; no I/O"),
            )),
            std::time::Duration::from_secs(3600),
            131_072,
        ),
    });
    s.queue = Some(Notices::new(
        crate::upstream::QueueUpstream::new(nowhere(), timeout),
        Knobs {
            timeout: std::time::Duration::from_millis(50),
            failures: 100,
            open_for: std::time::Duration::from_secs(1),
        },
    ));
    state
}

#[tokio::test]
async fn a_fully_configured_tools_list_is_byte_identical_to_the_fixture() {
    let mut params = json!({});
    params["_meta"] = json!({
        meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
        meta_keys::CLIENT_CAPABILITIES: {},
    });
    let envelope = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params });
    let req = post()
        .header(headers::METHOD, "tools/list")
        .body(Body::from(envelope.to_string()))
        .expect("request");
    let resp = crate::http::router(fully_configured())
        .oneshot(req)
        .await
        .expect("the router answers");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    let body = String::from_utf8(bytes.to_vec()).expect("UTF-8");

    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    let expected = serde_json::to_string(&fixture).expect("serialise the fixture");
    assert_eq!(
        body, expected,
        "tools/list changed; if the change is intended, update tools_list_all.json"
    );
}
