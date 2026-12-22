//! The four owned-row verbs behind `POST /project/{create,rename,archive,
//! unarchive}` (ADR-1784, ADR-1785 OQ7), relayed to `ProjectService`.
//!
//! **ONLY A HUMAN CREATES (R4).** The `create_project` MCP tool is gone; the
//! CLI reaches these through attested HTTP routes (`crate::http`), so no
//! agent's tool catalogue names them.
//!
//! **THE STORE DECIDES; THE GATEWAY RELAYS.** `project` checks the name grammar
//! for the kind, and project-db enforces R2 (`PROJECT_NAMESPACE_RESERVED`), the
//! owner rule and the seeder-only archive of org rows. Their refusals reach the
//! caller unchanged ([`crate::http`] maps the code). The gateway resolves the
//! NAME of an existing row in the caller's candidate set so it can send the
//! row's version as `expect_version`.
//!
//! **A CHANGE RELOADS THIS REPLICA** with the poll's own load, bounded by the
//! verb's deadline, so the serving replica resolves the new state at once. The
//! broadcast to the other replicas is the caller's (`crate::registry_broadcast`).
//! A create that answers `existed: true` changed nothing and reloads nothing.

use crate::pb::yadgar::common::v1::{Idempotency, Meta, Scope};
use crate::pb::yadgar::project::v1::{
    project_service_client::ProjectServiceClient, ProjectKind, ProjectServiceArchiveProjectRequest,
    ProjectServiceCreateProjectRequest, ProjectServiceRenameProjectRequest,
    ProjectServiceUnarchiveProjectRequest, ProjectStatus,
};
use crate::upstream::{request_id::Carrying, CallError};

use super::registry::{install, load, Class};
use super::{classify, Denied, Outcome, Reason, Refusal, Validator};

/// The kind a create asks for. Org rows are the seeder's (ADR-0936).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Private,
    Local,
}

/// A verb on an existing owned row, named by the caller's name for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedVerb {
    Rename { to: String },
    Archive,
    Unarchive,
}

/// The row a verb answered, in the shape every route answers.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Changed {
    pub id: String,
    pub name: String,
    pub kind: &'static str,
    pub status: &'static str,
    /// Only a create answers it; `true` means nothing changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existed: Option<bool>,
}

impl Changed {
    /// Whether the store changed a row, so this replica reloaded and the
    /// change is broadcast. A repeat create changed nothing.
    pub fn changed(&self) -> bool {
        self.existed != Some(true)
    }

    fn of(meta: Option<Meta>, name: String, kind: i32, status: i32) -> Self {
        Self {
            id: meta.map(|m| m.id).unwrap_or_default(),
            name,
            kind: match ProjectKind::try_from(kind) {
                Ok(ProjectKind::Private) => "private",
                Ok(ProjectKind::Local) => "local",
                Ok(ProjectKind::Org) => "org",
                Ok(ProjectKind::Unspecified) | Err(_) => "unspecified",
            },
            status: if status == ProjectStatus::Archived as i32 {
                "archived"
            } else {
                "active"
            },
            existed: None,
        }
    }
}

/// Why a verb did not answer a row.
#[derive(Debug)]
pub enum ChangeError {
    /// The name did not resolve to a row the caller may act on.
    Denied(Denied),
    /// `project` (or the store behind it) refused or failed.
    Upstream(tonic::Status),
}

impl From<tonic::Status> for ChangeError {
    fn from(status: tonic::Status) -> Self {
        Self::Upstream(status)
    }
}

fn idempotency() -> Option<Idempotency> {
    Some(Idempotency {
        key: crate::idempotency_key(),
    })
}

impl Validator {
    /// `POST /project/create`: relay `CreateProject` with the attested scope.
    ///
    /// # Errors
    ///
    /// `project`'s refusal or failure, unchanged.
    pub async fn create(
        &self,
        scope: &Scope,
        kind: Kind,
        name: &str,
        display_name: &str,
    ) -> Result<Changed, ChangeError> {
        let request = ProjectServiceCreateProjectRequest {
            idempotency: idempotency(),
            scope: Some(scope.clone()),
            kind: match kind {
                Kind::Private => ProjectKind::Private,
                Kind::Local => ProjectKind::Local,
            } as i32,
            name: name.to_string(),
            display_name: display_name.to_string(),
        };
        let end = self.end();
        let mut client = self.client(&scope.request_id);
        let answer = self
            .relay(&scope.request_id, request, |r| client.create_project(r))
            .await?;
        let mut changed = Changed::of(answer.meta, answer.name, answer.kind, answer.status);
        changed.existed = Some(answer.existed);
        self.after(&changed, &scope.request_id, end).await?;
        Ok(changed)
    }

    /// `POST /project/{rename,archive,unarchive}`: resolve `name` EXACTLY in
    /// the caller's candidate set, then relay with the row's version.
    ///
    /// # Errors
    ///
    /// [`ChangeError::Denied`] when the name names no row the caller may act
    /// on; otherwise `project`'s refusal or failure, unchanged.
    pub async fn change(
        &self,
        scope: &Scope,
        name: &str,
        verb: OwnedVerb,
    ) -> Result<Changed, ChangeError> {
        let (row_name, version) = self.exact_row(scope, name).await?;
        let (idempotency, end) = (idempotency(), self.end());
        let mut client = self.client(&scope.request_id);
        let request_id = scope.request_id.as_str();
        let scope = Some(scope.clone());
        let changed = match verb {
            OwnedVerb::Rename { to } => {
                let request = ProjectServiceRenameProjectRequest {
                    idempotency,
                    scope,
                    from_name: row_name,
                    to_name: to,
                    expect_version: version,
                };
                let a = self
                    .relay(request_id, request, |r| client.rename_project(r))
                    .await?;
                Changed::of(a.meta, a.name, a.kind, a.status)
            }
            OwnedVerb::Archive => {
                let request = ProjectServiceArchiveProjectRequest {
                    idempotency,
                    scope,
                    name: row_name,
                    expect_version: version,
                };
                let a = self
                    .relay(request_id, request, |r| client.archive_project(r))
                    .await?;
                Changed::of(a.meta, a.name, a.kind, a.status)
            }
            OwnedVerb::Unarchive => {
                let request = ProjectServiceUnarchiveProjectRequest {
                    idempotency,
                    scope,
                    name: row_name,
                    expect_version: version,
                };
                let a = self
                    .relay(request_id, request, |r| client.unarchive_project(r))
                    .await?;
                Changed::of(a.meta, a.name, a.kind, a.status)
            }
        };
        self.after(&changed, request_id, end).await?;
        Ok(changed)
    }

    /// Reload this replica's registry once, bounded by `project`'s timeout.
    ///
    /// The broadcast subscriber's reload (`crate::registry_broadcast`). A
    /// failed reload keeps the previous set and logs; the poll retries.
    pub async fn reload(&self, request_id: &str) {
        self.reload_until(request_id, self.end()).await;
    }

    /// The row the caller names EXACTLY (no soft landing: a verb acts on the
    /// row named, never on an ancestor), and its version.
    async fn exact_row(&self, scope: &Scope, name: &str) -> Result<(String, u64), ChangeError> {
        let request_id = &scope.request_id;
        let Some(loaded) = self.registry.loaded() else {
            let refusal = Refusal::bare(Reason::RegistryUnavailable);
            return Err(ChangeError::Denied(self.refuse(refusal, request_id).await));
        };
        let refusal = match classify(&loaded, name, &scope.user_id) {
            Outcome::Resolved { at, exact: true } => {
                let row = loaded.row(at);
                if row.class != Class::Unspecified {
                    return Ok((row.name.clone(), row.version));
                }
                Refusal::bare(Reason::NotMember)
            }
            Outcome::Resolved { exact: false, .. } => Refusal::unregistered(name),
            Outcome::Refused(refusal) => refusal,
        };
        Err(ChangeError::Denied(self.refuse(refusal, request_id).await))
    }

    fn end(&self) -> tokio::time::Instant {
        tokio::time::Instant::now() + self.project.timeout()
    }

    fn client(&self, request_id: &str) -> ProjectServiceClient<Carrying> {
        ProjectServiceClient::new(crate::upstream::request_id::carrying(
            self.project.channel(),
            request_id,
        ))
    }

    /// One bounded call to `project`, its failure as a `tonic::Status`.
    async fn relay<M, T, F, Fut>(
        &self,
        request_id: &str,
        request: M,
        rpc: F,
    ) -> Result<T, tonic::Status>
    where
        F: FnOnce(tonic::Request<M>) -> Fut,
        Fut: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    {
        let timeout = self.project.timeout();
        let deadline = yadgar_dial::Deadline::after(timeout);
        match self.project.call(deadline, request, rpc).await {
            Ok(answer) => Ok(answer.into_inner()),
            Err(CallError::Expired) => Err(tonic::Status::deadline_exceeded(format!(
                "project did not answer within {}s",
                timeout.as_secs()
            ))),
            Err(CallError::Answered(status)) => {
                if std::error::Error::source(&status).is_some() {
                    tracing::warn!(request_id, error = ?status, "a project call failed below gRPC");
                }
                Err(status)
            }
        }
    }

    /// After a verb answered: refuse an answer with no id (a broken
    /// contract), and reload this replica when the row changed.
    async fn after(
        &self,
        changed: &Changed,
        request_id: &str,
        end: tokio::time::Instant,
    ) -> Result<(), tonic::Status> {
        if changed.id.is_empty() {
            return Err(tonic::Status::internal(
                "project answered OK with no row id, which breaks project's contract",
            ));
        }
        if changed.changed() {
            self.reload_until(request_id, end).await;
        }
        Ok(())
    }

    async fn reload_until(&self, request_id: &str, end: tokio::time::Instant) {
        let ticket = self.registry.begin();
        let loaded = tokio::time::timeout_at(end, load(&self.project))
            .await
            .unwrap_or_else(|_| {
                Err(tonic::Status::deadline_exceeded(
                    "the reload did not finish within the deadline",
                ))
            });
        match loaded {
            Ok(rows) => install(&self.registry, ticket, rows),
            Err(e) => tracing::warn!(
                error = %e,
                request_id,
                load_request_id = e
                    .metadata()
                    .get(crate::upstream::request_id::HEADER)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default(),
                "this replica could not reload the project registry; the previous set stays in \
                 force and the poll will pick the change up"
            ),
        }
    }
}
