//! The ledger 1284 ordering, pinned: the client gives up AFTER the gateway does.
//!
//! The yadgar client bounds one gateway round trip at 30 s
//! (`yadgarhq/yadgar` `src/proxy.rs:72`, `REQUEST_TIMEOUT`, ADR-0925 Q-C4).
//!
//! THE PATH SUMMED IS A `tools/call`, the one route that reaches `task` (and,
//! since memory M6, `memory`, summed the same way below):
//!
//! 1. attestation on a credential-cache miss, bounded by [`RESOLVE_DEADLINE`];
//! 2. the task dial's connect bound and TLS handshake bound;
//! 3. the task request bound — the chart's `task.requestTimeoutSeconds`. Every
//!    `task` RPC in `src/tools.rs` and `src/tools/change.rs` is wrapped in
//!    `tools::bounded`, which runs it through `yadgar_dial::Deadline::call`
//!    under a deadline of that same value: the wait for a ready endpoint is
//!    bounded too (yaadgaar #361), and `task` is sent it as `grpc-timeout`
//!    less 50 ms (ADR-1019), so the sum below stays an upper bound.
//!
//! Steps 2 and 3 ADD only inside tonic 0.14.6's own timer: its `GrpcTimeout`
//! starts in `call()`, after `Reconnect` has connected (and handshaken) in
//! `poll_ready`. The outer `tools::bounded` wrapper covers both steps with ONE
//! task bound, so the real worst case is lower than this sum, which is kept as
//! the conservative figure. `AUTH_DEADLINE` is NOT on this path: login and admin never
//! call `task`.
//!
//! If the sum reached the client's bound, the client would give up on an answer
//! the gateway was still about to send. So the HIGHEST value the chart lets an
//! operator set — the schema maximum, not the default — must keep the sum plus
//! a margin STRICTLY below the client's bound (ADR-0928 states `<`).

use std::time::Duration;

use crate::attest::RESOLVE_DEADLINE;

/// The yadgar client's per-round-trip bound. Restated, not imported: it lives
/// in another repository (`yadgarhq/yadgar` `src/proxy.rs:72`). A change there
/// must be mirrored here, and this test then says whether the chart still fits.
const CLIENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30); // ADR-0569-EXCEPTION(CC): mirrors yadgarhq/yadgar src/proxy.rs:72, a test oracle, not a knob.

/// `yadgar-dial`'s connect bound plus its TLS handshake bound: 2 s each, one
/// constant (`CONNECT_TIMEOUT`, dial v0.2.25 `src/lib.rs:322`, shared with the
/// handshake bound in `TlsOptions::prepare`). Restated, though v0.2.25 now
/// exports it. FOLLOW-UP (yadgarhq/dial#35, yaadgaar #365): import
/// `yadgar_dial::CONNECT_TIMEOUT` and delete this restatement.
const DIAL_CONNECT_AND_HANDSHAKE: Duration = Duration::from_secs(2 + 2); // ADR-0569-EXCEPTION(CC): mirrors dial v0.2.25 src/lib.rs:322 CONNECT_TIMEOUT x2, a test oracle, not a knob.

/// Headroom for what the sum does not count: the ingress hop, the gateway's
/// own work around the calls, the client's scheduling.
const MARGIN: Duration = Duration::from_secs(2); // ADR-0569-EXCEPTION(CC): ledger 1284 ordering margin, a test oracle, not a knob.

fn schema_value(pointer: &str) -> u64 {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("chart/values.schema.json");
    let text = std::fs::read_to_string(&path).expect("values.schema.json must be readable");
    let schema: serde_json::Value = serde_json::from_str(&text).expect("schema must be JSON");
    schema
        .pointer(pointer)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("{pointer} must be an integer in values.schema.json"))
}

#[test]
fn the_client_outlasts_the_longest_tools_call_path() {
    let task_max = Duration::from_secs(schema_value(
        "/properties/task/properties/requestTimeoutSeconds/maximum",
    ));
    let path = RESOLVE_DEADLINE + DIAL_CONNECT_AND_HANDSHAKE + task_max + MARGIN;
    assert!(
        path < CLIENT_REQUEST_TIMEOUT,
        "RESOLVE_DEADLINE {RESOLVE_DEADLINE:?} + dial connect+handshake \
         {DIAL_CONNECT_AND_HANDSHAKE:?} + task.requestTimeoutSeconds maximum {task_max:?} + \
         margin {MARGIN:?} = {path:?} must stay below the client's {CLIENT_REQUEST_TIMEOUT:?} \
         (ledger 1284, ADR-0928)"
    );
}

/// Memory M6: a memory tool's path is the task tool's with the `memory` hop in
/// place of `task`'s. Every `MemoryServiceClient` call runs through
/// `tools::bounded` under one deadline of `memory.requestTimeoutSeconds`, so
/// the schema maximum must hold the same ordering below the client's bound,
/// and the two hops take the same maximum.
#[test]
fn the_client_outlasts_the_longest_memory_tool_path() {
    let memory_max = Duration::from_secs(schema_value(
        "/properties/memory/properties/requestTimeoutSeconds/maximum",
    ));
    let path = RESOLVE_DEADLINE + DIAL_CONNECT_AND_HANDSHAKE + memory_max + MARGIN;
    assert!(
        path < CLIENT_REQUEST_TIMEOUT,
        "RESOLVE_DEADLINE {RESOLVE_DEADLINE:?} + dial connect+handshake \
         {DIAL_CONNECT_AND_HANDSHAKE:?} + memory.requestTimeoutSeconds maximum {memory_max:?} \
         + margin {MARGIN:?} = {path:?} must stay below the client's \
         {CLIENT_REQUEST_TIMEOUT:?} (ledger 1284, ADR-0928)"
    );
    assert_eq!(
        schema_value("/properties/memory/properties/requestTimeoutSeconds/maximum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/maximum"),
        "the memory hop is bounded as the task hop is (memory M6)"
    );
    assert_eq!(
        schema_value("/properties/memory/properties/requestTimeoutSeconds/minimum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/minimum"),
    );
}

/// Block B6: a block tool's path is the memory tool's with the `block` hop in
/// place of `memory`'s, bounded the same way.
#[test]
fn the_client_outlasts_the_longest_block_tool_path() {
    let block_max = Duration::from_secs(schema_value(
        "/properties/block/properties/requestTimeoutSeconds/maximum",
    ));
    let path = RESOLVE_DEADLINE + DIAL_CONNECT_AND_HANDSHAKE + block_max + MARGIN;
    assert!(
        path < CLIENT_REQUEST_TIMEOUT,
        "RESOLVE_DEADLINE {RESOLVE_DEADLINE:?} + dial connect+handshake \
         {DIAL_CONNECT_AND_HANDSHAKE:?} + block.requestTimeoutSeconds maximum {block_max:?} \
         + margin {MARGIN:?} = {path:?} must stay below the client's \
         {CLIENT_REQUEST_TIMEOUT:?} (ledger 1284, ADR-0928)"
    );
    assert_eq!(
        schema_value("/properties/block/properties/requestTimeoutSeconds/maximum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/maximum"),
        "the block hop is bounded as the task hop is (block B6)"
    );
    assert_eq!(
        schema_value("/properties/block/properties/requestTimeoutSeconds/minimum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/minimum"),
    );
}

/// Agent-prompt AP6: an agent-prompt tool's path is the block tool's with the
/// `agent-prompt` hop in place of `block`'s, bounded the same way.
#[test]
fn the_client_outlasts_the_longest_agent_prompt_tool_path() {
    let agent_prompt_max = Duration::from_secs(schema_value(
        "/properties/agentPrompt/properties/requestTimeoutSeconds/maximum",
    ));
    let path = RESOLVE_DEADLINE + DIAL_CONNECT_AND_HANDSHAKE + agent_prompt_max + MARGIN;
    assert!(
        path < CLIENT_REQUEST_TIMEOUT,
        "RESOLVE_DEADLINE {RESOLVE_DEADLINE:?} + dial connect+handshake \
         {DIAL_CONNECT_AND_HANDSHAKE:?} + agentPrompt.requestTimeoutSeconds maximum \
         {agent_prompt_max:?} + margin {MARGIN:?} = {path:?} must stay below the client's \
         {CLIENT_REQUEST_TIMEOUT:?} (ledger 1284, ADR-0928)"
    );
    assert_eq!(
        schema_value("/properties/agentPrompt/properties/requestTimeoutSeconds/maximum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/maximum"),
        "the agent-prompt hop is bounded as the task hop is (agent-prompt AP6)"
    );
    assert_eq!(
        schema_value("/properties/agentPrompt/properties/requestTimeoutSeconds/minimum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/minimum"),
    );
}

/// Adr S7: an adr tool's path is the block tool's with the `adr` hop in place
/// of `block`'s, bounded the same way (ADR-0925), below the client's 30 s.
#[test]
fn the_client_outlasts_the_longest_adr_tool_path() {
    let adr_max = Duration::from_secs(schema_value(
        "/properties/adr/properties/requestTimeoutSeconds/maximum",
    ));
    let path = RESOLVE_DEADLINE + DIAL_CONNECT_AND_HANDSHAKE + adr_max + MARGIN;
    assert!(
        path < CLIENT_REQUEST_TIMEOUT,
        "RESOLVE_DEADLINE {RESOLVE_DEADLINE:?} + dial connect+handshake \
         {DIAL_CONNECT_AND_HANDSHAKE:?} + adr.requestTimeoutSeconds maximum {adr_max:?} + \
         margin {MARGIN:?} = {path:?} must stay below the client's \
         {CLIENT_REQUEST_TIMEOUT:?} (ledger 1284, ADR-0928)"
    );
    assert_eq!(
        schema_value("/properties/adr/properties/requestTimeoutSeconds/maximum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/maximum"),
        "the adr hop is bounded as the task hop is (adr S7)"
    );
    assert_eq!(
        schema_value("/properties/adr/properties/requestTimeoutSeconds/minimum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/minimum"),
    );
}

/// Recall R5: the `recall` tool's path is the adr tool's with the `recall` hop
/// in place of `adr`'s, bounded the same way (ADR-0925), below the client's
/// 30 s. **THE HANDLE WRITE ADDS NO TERM** (ADR-1667): it runs under the same
/// `Deadline` as the `Recall` RPC (`tools::recall`), so the `recall` maximum is
/// summed once.
#[test]
fn the_client_outlasts_the_longest_recall_tool_path() {
    let recall_max = Duration::from_secs(schema_value(
        "/properties/recall/properties/requestTimeoutSeconds/maximum",
    ));
    let path = RESOLVE_DEADLINE + DIAL_CONNECT_AND_HANDSHAKE + recall_max + MARGIN;
    assert!(
        path < CLIENT_REQUEST_TIMEOUT,
        "RESOLVE_DEADLINE {RESOLVE_DEADLINE:?} + dial connect+handshake \
         {DIAL_CONNECT_AND_HANDSHAKE:?} + recall.requestTimeoutSeconds maximum {recall_max:?} \
         + margin {MARGIN:?} = {path:?} must stay below the client's \
         {CLIENT_REQUEST_TIMEOUT:?} (ledger 1284, ADR-0928)"
    );
    assert_eq!(
        schema_value("/properties/recall/properties/requestTimeoutSeconds/maximum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/maximum"),
        "the recall hop is bounded as the task hop is (recall R5)"
    );
    assert_eq!(
        schema_value("/properties/recall/properties/requestTimeoutSeconds/minimum"),
        schema_value("/properties/task/properties/requestTimeoutSeconds/minimum"),
    );
}
