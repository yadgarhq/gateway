//! How an upstream answer reads to the caller, and the reason-token shape
//! (ADR-1042).
//!
//! **A SEAM, not a cut at a line count.** [`super::ToolError`] renders an
//! upstream status through [`upstream_text`]; nothing else here touches a
//! tool's arguments or its dispatch.

/// The text a caller reads for an upstream answer.
///
/// **A REASON-TOKEN REFUSAL IS PASSED THROUGH AS THE MODULE WROTE IT**
/// (ADR-1042, ADR-1625): a FAILED_PRECONDITION, INVALID_ARGUMENT, NOT_FOUND or
/// RESOURCE_EXHAUSTED whose message starts with one of the [`REASON_TOKENS`]
/// and a colon
/// (`VERSION_MISMATCH: ...`) is the bare message, byte for byte, so a program can branch on the prefix before the
/// first colon. tonic's own rendering, `code: '...', message: "..."`, puts the
/// code first and Debug-escapes the message, so no token could be read off
/// it. The gRPC code is not lost: the telemetry label is taken from the
/// status itself, and the token implies the code.
///
/// The four codes are ADR-1625's, as `common.proto`'s cross-module list
/// states them: the two ADR-1042 named, plus NOT_FOUND (`UNKNOWN_TAG`) and
/// RESOURCE_EXHAUSTED (`SECRET_SCAN_INCOMPLETE`, memory M6; `BLOCK_BUDGET`,
/// block B6).
///
/// Every other answer keeps tonic's rendering, which names the code. A token
/// shape on any other code (UNAVAILABLE, say) is not a refusal and gets no
/// pass-through.
///
/// **A STATUS WITH A `source` IS A TRANSPORT FAILURE, AND ITS WORDS STAY HERE**
/// (yaadgaar #452). tonic sets a source only on a status it built from a local
/// error (connect, hyper, h2); one decoded off the wire never has one. tonic's
/// Display appends that source Debug-formatted, which named the upstream's
/// address and the OS error, and the message is that error's own text. Such a
/// status renders as its code and [`TRANSPORT_FAILED`].
pub(super) fn upstream_text(status: &tonic::Status) -> String {
    let refusal = matches!(
        status.code(),
        tonic::Code::FailedPrecondition
            | tonic::Code::InvalidArgument
            | tonic::Code::NotFound
            | tonic::Code::ResourceExhausted
    );
    if refusal && has_reason_token(status.message()) {
        status.message().to_string()
    } else if std::error::Error::source(status).is_some() {
        tonic::Status::new(status.code(), TRANSPORT_FAILED).to_string()
    } else {
        status.to_string()
    }
}

/// What a caller reads in place of a transport failure's own words (yaadgaar
/// #452). The detail is in the gateway's log, written by `super::bounded`.
pub(crate) const TRANSPORT_FAILED: &str =
    "the call to the upstream failed below gRPC; the detail is in the gateway's log";

/// The reason tokens a refusal may start with.
///
/// **THIS LIST MUST MATCH the REASON TOKENS list on `EditTaskRequest.patch` in
/// `proto/yadgar/taskapi/v1/taskapi.proto` and the cross-module reason list in
/// `proto/yadgar/common/v1/common.proto`.** The proto says a refusal not
/// listed there carries no token, so a token-shaped prefix that is not on this
/// list is prose and keeps tonic's rendering. When a proto bump adds a token,
/// extend this list in the same change.
const REASON_TOKENS: [&str; 14] = [
    "VERSION_MISMATCH",
    "PATCH_COUNT_MISMATCH",
    "PATCH_RESULT_TOO_LARGE",
    "BODY_SHA256_MISMATCH",
    "PATCH_NEW_SHA256_MISMATCH",
    // The cross-module reason list (proto v2.0.0 `common.proto`, ADR-1786).
    "PROJECT_NAMESPACE_RESERVED",
    // The tag curation RPCs' NOT_FOUND (proto v4.0.1 `common.proto`, ADR-1625,
    // ADR-1795). The `/admin/*-tag` routes answer it as 404 (ADR-1645).
    "UNKNOWN_TAG",
    // memory M23's secret scan (proto v6.0.0 `common.proto`, ADR-1625,
    // ADR-1672), relayed by the memory tools: a finding is INVALID_ARGUMENT, a
    // scan that cannot finish is RESOURCE_EXHAUSTED.
    "SECRET_DETECTED",
    "SECRET_SCAN_INCOMPLETE",
    // The seeds module's refusal of a live write to a seeded row (proto
    // v11.0.0 `common.proto`, ADR-1706), relayed by the wiki tools: a governed
    // wiki page is read-only (ADR-1618, wiki W6). Also relayed by `edit_block`
    // and `remove_block` (block B6).
    "SEEDED_READ_ONLY",
    // proto v11.0.0 `common.proto` (ADR-1625). Agent-prompt's three
    // (agentpromptapi), listed with the proto bump that brought them, as this
    // list's own rule says: NOT_FOUND and FAILED_PRECONDITION.
    "UNRESOLVED_NAME",
    "UNRESOLVED_DISCIPLINE",
    "AMBIGUOUS_LEVEL",
    // Block's RESOURCE_EXHAUSTED over the owner budget (ADR-1689), relayed by
    // `create_block` and `edit_block` (block B6).
    "BLOCK_BUDGET",
];

/// Whether `message` starts with one of [`REASON_TOKENS`] and a colon.
///
/// `pub(crate)` for the `/admin/*-tag` routes (tag S8), which read the same
/// list to tell a tokened refusal from an outage (ADR-1645).
pub(crate) fn has_reason_token(message: &str) -> bool {
    message
        .split_once(':')
        .is_some_and(|(token, _)| REASON_TOKENS.contains(&token))
}

#[cfg(test)]
mod tests {
    use super::upstream_text;

    /// ADR-1625: a tokened refusal on any of the four refusal codes is the
    /// module's message byte for byte; the same code with no token, or a token
    /// on another code, keeps tonic's rendering. `RESOURCE_EXHAUSTED` is pinned
    /// with block's `BLOCK_BUDGET`, `NOT_FOUND` with agent-prompt's
    /// `UNRESOLVED_NAME`.
    #[test]
    fn the_four_refusal_codes_pass_a_tokened_message_through_and_no_other() {
        for status in [
            tonic::Status::resource_exhausted("BLOCK_BUDGET: 10 blocks, 4096 of 16384 bytes"),
            tonic::Status::not_found("UNRESOLVED_NAME: PATTERN p"),
            tonic::Status::failed_precondition("AMBIGUOUS_LEVEL: p is defined by teams t1, t2"),
            tonic::Status::failed_precondition("UNRESOLVED_DISCIPLINE: d2"),
            tonic::Status::invalid_argument("SECRET_DETECTED: x"),
        ] {
            assert_eq!(upstream_text(&status), status.message(), "{status:?}");
        }
        for status in [
            tonic::Status::resource_exhausted("2 of 3 fit"),
            tonic::Status::not_found("no such prompt"),
            tonic::Status::unavailable("UNRESOLVED_NAME: PATTERN p"),
            tonic::Status::internal("BLOCK_BUDGET: x"),
        ] {
            assert_eq!(upstream_text(&status), status.to_string(), "{status:?}");
        }
    }
}
