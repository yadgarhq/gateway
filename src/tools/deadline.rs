//! [`bounded`], the one wrapper every tool's upstream RPC runs through.
//!
//! Its own file since block B6 added the third module the tools reach, which
//! took [`super`] past the `complexity` file ceiling. The seam is real: this is
//! the deadline and the transport-failure log line, and nothing here knows a
//! tool's arguments or answer.

use super::{module_for, ToolError};
use crate::upstream::{CallError, Upstream};

/// Send one upstream RPC under `deadline`, and await it for no longer.
///
/// **EVERY `TaskServiceClient`, `MemoryServiceClient` AND `BlockServiceClient`
/// call goes through this** (yaadgaar #361; memory M6; block B6), and
/// through [`Upstream::call`] (ADR-1019): `task` is sent the deadline as
/// `grpc-timeout`, so it and the hops behind it stop when this gateway does,
/// and the wait for a ready endpoint is bounded by the same value.
///
/// A timeout is `DEADLINE_EXCEEDED`, the code the `iam` and `attest` deadlines
/// already use, so it reaches the caller as the same class of failure. The
/// gateway's OWN timeout carries the bound and nothing from the peer; a
/// `DEADLINE_EXCEEDED` that `task` answered itself keeps its own words.
///
/// The module named in the timeout's words and in the log is the tool's own,
/// read from [`module_for`], so a `memory` timeout never says `task`.
pub(super) async fn bounded<M, T, F, Fut>(
    upstream: &Upstream,
    deadline: yadgar_dial::Deadline,
    who: &(String, &str),
    request: M,
    rpc: F,
) -> Result<tonic::Response<T>, ToolError>
where
    F: FnOnce(tonic::Request<M>) -> Fut,
    Fut: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
{
    let (request_id, tool) = (who.0.as_str(), who.1);
    let module = module_for(tool).unwrap_or("task");
    upstream
        .call(deadline, request, rpc)
        .await
        .map_err(|e| match e {
            CallError::Expired => ToolError::Upstream(tonic::Status::deadline_exceeded(format!(
                "{module} did not answer within {}s",
                upstream.timeout().as_secs()
            ))),
            CallError::Answered(status) => {
                // THE ONLY PLACE A TRANSPORT FAILURE'S DETAIL IS WRITTEN DOWN
                // (yaadgaar #452): the caller reads `reason::TRANSPORT_FAILED`.
                if std::error::Error::source(&status).is_some() {
                    tracing::warn!(request_id, tool, module, error = ?status, "an upstream call failed below gRPC");
                }
                ToolError::Upstream(status)
            }
        })
}
