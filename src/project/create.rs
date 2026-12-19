//! `create_project`'s call to `project` (ADR-1767): the caller's own private
//! row, registered through `ProjectService.RegisterPrivateProject`, then this
//! replica's registry reloaded.
//!
//! Split out of [`super`] for the file-size ceiling. A child module, so it
//! reads the validator's private `project` channel and `registry` without
//! either being widened.
//!
//! **THE PATH IS NEVER SENT.** `project` builds `local/<seg>/<repo>` from
//! `scope.user_id`. Under `Attestation::Iam` that id is the one `iam`
//! resolved from the bearer token, so the caller cannot name another
//! account's segment. Under `Attestation::TrustedHeaders` (development only;
//! boot refuses it only when `projectValidation.mode` is `enforcing`) the id
//! is the caller's own `x-yadgar-user` header, so there the caller names it.

use crate::pb::yadgar::common::v1::{Idempotency, Scope};
use crate::pb::yadgar::project::v1::{
    project_service_client::ProjectServiceClient, ProjectServiceRegisterPrivateProjectRequest,
};
use crate::upstream::CallError;

use super::registry::{install, load};
use super::{Listed, Validator};

impl Validator {
    /// Register the caller's own private project for `repo`, and answer its
    /// row in the `list_projects` shape.
    ///
    /// **A KEY PER CALL, minted here, and none from the caller.** A repeat by
    /// the same owner for an existing own path answers that row under any key
    /// (ADR-1767 Q2), so a retry is safe without one, and a client key would
    /// only add a way to be refused.
    ///
    /// **ONE DEADLINE FOR THE WHOLE CALL: the chart's
    /// `project.requestTimeoutSeconds`** ([`crate::upstream::Upstream::timeout`]),
    /// taken once at the start. The register is sent under it, with
    /// `grpc-timeout` stated and cut at, as every other upstream call is
    /// (ADR-1019). The reload gets only the time the register left: its pages
    /// keep their own page deadline, and the whole load is cut at the same end.
    ///
    /// **ON SUCCESS THIS REPLICA RELOADS**, with the poll's own `load` and
    /// `install`, so `list_projects` and a scoped call here see the row at
    /// once. A reload that fails or runs out of time is logged at warn and
    /// does NOT fail the create: the row is registered, and the poll converges
    /// within `projectValidation.registryPollSeconds`, as it does on every
    /// other replica. A poll that STARTED before the create and finishes after
    /// this reload can briefly reinstall the older set; the next poll puts the
    /// row back.
    ///
    /// # Errors
    ///
    /// `project`'s refusal, unchanged — `INVALID_ARGUMENT` for a repo that is
    /// not canonical `<owner>/<repo>`, `PERMISSION_DENIED` for a wiring fault
    /// — `DEADLINE_EXCEEDED` naming `project` when the gateway's own deadline
    /// ran out before the register answered, or `INTERNAL` when an OK answer
    /// has no `path` or no `meta`, which breaks `project`'s contract.
    pub async fn register_private(
        &self,
        scope: &Scope,
        repo: &str,
        display_name: &str,
        request_id: &str,
    ) -> Result<Listed, tonic::Status> {
        let request = ProjectServiceRegisterPrivateProjectRequest {
            idempotency: Some(Idempotency {
                key: crate::idempotency_key(),
            }),
            scope: Some(scope.clone()),
            repo: repo.to_string(),
            display_name: display_name.to_string(),
        };
        let mut client = ProjectServiceClient::new(crate::upstream::request_id::carrying(
            self.project.channel(),
            request_id,
        ));
        let timeout = self.project.timeout();
        let end = tokio::time::Instant::now() + timeout;
        let answer = self
            .project
            .call(yadgar_dial::Deadline::after(timeout), request, |r| {
                client.register_private_project(r)
            })
            .await
            .map_err(|e| match e {
                CallError::Expired => tonic::Status::deadline_exceeded(format!(
                    "project did not answer within {}s",
                    timeout.as_secs()
                )),
                CallError::Answered(status) => {
                    // THE ONLY PLACE A TRANSPORT FAILURE'S DETAIL IS WRITTEN
                    // DOWN (yaadgaar #452), as `tools::bounded` does for `task`:
                    // the caller reads `reason::TRANSPORT_FAILED`.
                    if std::error::Error::source(&status).is_some() {
                        tracing::warn!(
                            request_id,
                            tool = "create_project",
                            error = ?status,
                            "a project call failed below gRPC"
                        );
                    }
                    status
                }
            })?
            .into_inner();
        // AN OK ANSWER CARRIES BOTH, by project's contract; one without either is a
        // `project` defect, never a success the caller could build on.
        if answer.path.is_empty() || answer.meta.is_none() {
            return Err(tonic::Status::internal(
                "project answered RegisterPrivateProject OK with no path or no meta, which \
                 breaks project's contract",
            ));
        }
        self.reload(request_id, end).await;
        Ok(self.row(answer.path, &scope.user_id))
    }

    /// Load the registry and install it on THIS replica, cut at `end`; a
    /// failure or a cut is a warn.
    async fn reload(&self, request_id: &str, end: tokio::time::Instant) {
        let loaded = tokio::time::timeout_at(end, load(&self.project))
            .await
            .unwrap_or_else(|_| {
                Err(tonic::Status::deadline_exceeded(
                    "the reload did not finish within the create's deadline",
                ))
            });
        match loaded {
            Ok(rows) => install(&self.registry, rows),
            Err(e) => tracing::warn!(
                error = %e,
                request_id,
                // The id the failed LOAD sent, which `load` leaves on the status.
                load_request_id = e
                    .metadata()
                    .get(crate::upstream::request_id::HEADER)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default(),
                "a private project was registered, but this replica could not reload the \
                 registry; the poll will pick the row up"
            ),
        }
    }

    /// The created row as `list_projects` lists it. The response carries no
    /// status, so it is read from the reloaded set when that holds the row,
    /// and is `active` otherwise: a fresh private row is active, and nothing
    /// archives a private row today (ADR-1767 leaves archive undecided).
    fn row(&self, path: String, user_id: &str) -> Listed {
        let reloaded = self.listing(user_id, &[]).and_then(|rows| {
            rows.into_iter()
                .find(|r| r.path.eq_ignore_ascii_case(&path))
        });
        reloaded.unwrap_or(Listed {
            path,
            status: "active",
            kind: "private",
            access: "owner",
        })
    }
}
