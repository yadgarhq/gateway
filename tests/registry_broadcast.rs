//! The registry broadcast (#1070, OQ6, ADR-1785) on the wire: one replica's
//! `POST /project/create` reloads another replica at once.
//!
//! **A FAKE BROKER THAT SERVES MANY CONNECTIONS AT ONCE.** `credential_
//! invalidation.rs`'s broker serves one connection at a time and only pushes;
//! this one routes every `PUB` to every matching `SUB` across connections, so
//! two gateway replicas really talk through it. It records every `SUB` line
//! verbatim (a queue group is visible only there) and every `PUB`.
//!
//! **THE SUBJECT AND THE GAUGE NAMES ARE LITERALS (ADR-0599)**, never the
//! crate's constants: a fixture equal to the code's own constant passes through
//! a rename that breaks the deployment.
//!
//! # Why a fake broker rather than a real `nats-server`
//!
//! As `credential_invalidation.rs` says: CI supplies no broker to a Rust
//! repository, and a test that skipped without one would measure nothing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tonic::transport::Channel;
use tower::ServiceExt;

use yadgar_gateway::attest::{Attestation, Credentials};
use yadgar_gateway::invalidate::{self, Broker};
use yadgar_gateway::pb::yadgar::common::v1::Meta;
use yadgar_gateway::pb::yadgar::iam::v1::{
    iam_service_server::{IamService, IamServiceServer},
    ResolveCredentialResponse,
};
use yadgar_gateway::pb::yadgar::project::v1::{
    project_service_server::{ProjectService, ProjectServiceServer},
    ProjectKind, ProjectStatus, RegisteredPath,
};
use yadgar_gateway::project::{Access, Registry, Validator};
use yadgar_gateway::registry_broadcast::{self, Broadcast, Reloader};

/// The subject, as a literal.
const SUBJECT: &str = "yadgar.project.registry.changed";
const CONSUMING: &str = "yadgar_gateway_registry_broadcast_consuming";
const INVALIDATION_CONSUMING: &str = "yadgar_gateway_invalidation_consuming";
const PUBLISH_FAILURES: &str = "yadgar_gateway_registry_broadcast_publish_failures_total";

const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";
const DEADLINE: Duration = Duration::from_secs(10);
/// Far longer than any test: a replica that sees a change saw it by broadcast.
const NO_POLL: Duration = Duration::from_secs(3600);

// ---------------------------------------------------------------------------
// The broker.
// ---------------------------------------------------------------------------

/// One subscription: subject, sid, and the connection's writer.
type Sub = (String, String, mpsc::UnboundedSender<Vec<u8>>);

#[derive(Default)]
struct Hub {
    subs: Mutex<Vec<Sub>>,
    /// Every `SUB` line's arguments, verbatim.
    sub_lines: Mutex<Vec<String>>,
    /// Every `PUB`: (subject, payload).
    pubs: Mutex<Vec<(String, Vec<u8>)>>,
    /// Every `CONNECT`: a redial shows as a second one.
    connects: AtomicUsize,
    /// Every `PUB` the broker refused.
    refused_pubs: AtomicUsize,
}

impl Hub {
    fn pubs_on(&self, subject: &str) -> Vec<Vec<u8>> {
        let pubs = self.pubs.lock().unwrap();
        pubs.iter()
            .filter(|(s, _)| s == subject)
            .map(|(_, p)| p.clone())
            .collect()
    }

    fn subs_on(&self, subject: &str) -> Vec<String> {
        let lines = self.sub_lines.lock().unwrap();
        lines
            .iter()
            .filter(|l| l.split_whitespace().next() == Some(subject))
            .cloned()
            .collect()
    }
}

struct Rig {
    addr: SocketAddr,
    hub: Arc<Hub>,
}

impl Rig {
    fn broker(&self) -> Broker {
        Broker::new(format!("nats://{}", self.addr), None)
    }
}

/// What the broker refuses, as a real `nats-server` does on a permission it
/// does not grant: an asynchronous `-ERR`, and the connection stays OPEN.
#[derive(Clone, Copy, Default)]
struct Refuse {
    /// `SUB` on this subject answers `Permissions Violation for Subscription`.
    subscribe: Option<&'static str>,
    /// `PUB` on this subject answers `Permissions Violation for Publish`, and
    /// the message is not routed.
    publish: Option<&'static str>,
}

/// A broker that serves every connection concurrently, refusing what `refuse`
/// names.
async fn broker(refuse: Refuse) -> Rig {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("addr");
    let hub = Arc::new(Hub::default());
    let served = Arc::clone(&hub);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(connection(socket, Arc::clone(&served), refuse));
        }
    });
    Rig { addr, hub }
}

fn frame(subject: &str, sid: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!("MSG {subject} {sid} {}\r\n", payload.len()).into_bytes();
    out.extend_from_slice(payload);
    out.extend_from_slice(b"\r\n");
    out
}

async fn connection(socket: tokio::net::TcpStream, hub: Arc<Hub>, refuse: Refuse) {
    let (reader, mut writer) = socket.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if writer.write_all(&bytes).await.is_err() {
                return;
            }
        }
    });
    // `max_payload` as a real server states it: `async-nats` refuses to
    // publish more than the server allows, and an absent field reads as 0.
    let _ = tx.send(b"INFO {\"max_payload\":1048576}\r\n".to_vec());
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim_end_matches('\r').to_string();
        if line.starts_with("CONNECT ") {
            hub.connects.fetch_add(1, Ordering::SeqCst);
        } else if line == "PING" {
            let _ = tx.send(b"PONG\r\n".to_vec());
        } else if let Some(rest) = line.strip_prefix("SUB ") {
            hub.sub_lines.lock().unwrap().push(rest.to_string());
            let fields: Vec<&str> = rest.split_whitespace().collect();
            let subject = fields.first().copied().unwrap_or_default();
            if refuse.subscribe == Some(subject) {
                let err =
                    format!("-ERR 'Permissions Violation for Subscription to \"{subject}\"'\r\n");
                let _ = tx.send(err.into_bytes());
                continue;
            }
            let sid = fields.last().copied().unwrap_or_default();
            hub.subs
                .lock()
                .unwrap()
                .push((subject.to_string(), sid.to_string(), tx.clone()));
        } else if let Some(rest) = line.strip_prefix("HPUB ") {
            panic!("the gateway publishes no headers, so no HPUB: {rest}");
        } else if let Some(rest) = line.strip_prefix("PUB ") {
            let subject = rest
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string();
            let Ok(Some(payload)) = lines.next_line().await else {
                return;
            };
            let payload = payload.trim_end_matches('\r').as_bytes().to_vec();
            if refuse.publish == Some(subject.as_str()) {
                hub.refused_pubs.fetch_add(1, Ordering::SeqCst);
                let err = format!("-ERR 'Permissions Violation for Publish to \"{subject}\"'\r\n");
                let _ = tx.send(err.into_bytes());
                continue;
            }
            hub.pubs
                .lock()
                .unwrap()
                .push((subject.clone(), payload.clone()));
            let subs = hub.subs.lock().unwrap();
            for (s, sid, writer) in subs.iter().filter(|(s, _, _)| *s == subject) {
                let _ = writer.send(frame(s, sid, &payload));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// `project`: rows shared by every replica, as the real store is.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Store {
    rows: Vec<RegisteredPath>,
    lists: usize,
    next: u64,
}

#[derive(Clone, Default)]
struct FakeProject(Arc<Mutex<Store>>);

fn local(name: &str, id: &str) -> RegisteredPath {
    RegisteredPath {
        id: id.to_string(),
        path: name.to_string(),
        status: ProjectStatus::Active as i32,
        owner_user_id: MAX.to_string(),
        kind: ProjectKind::Local as i32,
        version: 1,
        ..RegisteredPath::default()
    }
}

impl FakeProject {
    fn with_notes() -> Self {
        let fake = Self::default();
        fake.0.lock().unwrap().rows = vec![local("local/notes", "yadgar:project:notes")];
        fake
    }

    fn flip(&self, name: &str, status: ProjectStatus) -> (Option<Meta>, String, i32, i32) {
        let mut store = self.0.lock().unwrap();
        let row = store
            .rows
            .iter_mut()
            .find(|r| r.path == name)
            .expect("a row");
        row.status = status as i32;
        row.version += 1;
        let meta = Some(Meta {
            id: row.id.clone(),
            ..Default::default()
        });
        (meta, row.path.clone(), row.kind, row.status)
    }
}

type R<T> = Result<tonic::Response<T>, tonic::Status>;
use yadgar_gateway::pb::yadgar::project::v1 as pv;

#[tonic::async_trait]
impl ProjectService for FakeProject {
    async fn list_projects(
        &self,
        _: tonic::Request<pv::ProjectServiceListProjectsRequest>,
    ) -> R<pv::ProjectServiceListProjectsResponse> {
        let mut store = self.0.lock().unwrap();
        store.lists += 1;
        Ok(tonic::Response::new(
            pv::ProjectServiceListProjectsResponse {
                paths: store.rows.clone(),
                ..Default::default()
            },
        ))
    }

    async fn resolve_project(
        &self,
        _: tonic::Request<pv::ProjectServiceResolveProjectRequest>,
    ) -> R<pv::ProjectServiceResolveProjectResponse> {
        Err(tonic::Status::unimplemented("not on this path"))
    }

    async fn sync_projects(
        &self,
        _: tonic::Request<pv::ProjectServiceSyncProjectsRequest>,
    ) -> R<pv::ProjectServiceSyncProjectsResponse> {
        Err(tonic::Status::unimplemented("not on this path"))
    }

    async fn register_private_project(
        &self,
        _: tonic::Request<pv::ProjectServiceRegisterPrivateProjectRequest>,
    ) -> R<pv::ProjectServiceRegisterPrivateProjectResponse> {
        Err(tonic::Status::unimplemented("retired"))
    }

    async fn create_project(
        &self,
        req: tonic::Request<pv::ProjectServiceCreateProjectRequest>,
    ) -> R<pv::ProjectServiceCreateProjectResponse> {
        let req = req.into_inner();
        let mut store = self.0.lock().unwrap();
        let existing = store.rows.iter().find(|r| r.path == req.name).cloned();
        let (id, existed) = match existing {
            Some(row) => (row.id, true),
            None => {
                store.next += 1;
                let id = format!(
                    "yadgar:project:0192f0a0-0000-7000-8000-00000000000{}",
                    store.next
                );
                store.rows.push(local(&req.name, &id));
                (id, false)
            }
        };
        Ok(tonic::Response::new(
            pv::ProjectServiceCreateProjectResponse {
                meta: Some(Meta {
                    id,
                    ..Default::default()
                }),
                name: req.name,
                kind: req.kind,
                status: ProjectStatus::Active as i32,
                existed,
            },
        ))
    }

    async fn rename_project(
        &self,
        req: tonic::Request<pv::ProjectServiceRenameProjectRequest>,
    ) -> R<pv::ProjectServiceRenameProjectResponse> {
        let req = req.into_inner();
        let mut store = self.0.lock().unwrap();
        let row = store
            .rows
            .iter_mut()
            .find(|r| r.path == req.from_name)
            .expect("a row");
        row.aliases.push(row.path.clone());
        row.path = req.to_name.clone();
        Ok(tonic::Response::new(
            pv::ProjectServiceRenameProjectResponse {
                meta: Some(Meta {
                    id: row.id.clone(),
                    ..Default::default()
                }),
                name: req.to_name,
                kind: row.kind,
                status: row.status,
            },
        ))
    }

    async fn archive_project(
        &self,
        req: tonic::Request<pv::ProjectServiceArchiveProjectRequest>,
    ) -> R<pv::ProjectServiceArchiveProjectResponse> {
        let (meta, name, kind, status) = self.flip(&req.into_inner().name, ProjectStatus::Archived);
        Ok(tonic::Response::new(
            pv::ProjectServiceArchiveProjectResponse {
                meta,
                name,
                kind,
                status,
            },
        ))
    }

    async fn unarchive_project(
        &self,
        req: tonic::Request<pv::ProjectServiceUnarchiveProjectRequest>,
    ) -> R<pv::ProjectServiceUnarchiveProjectResponse> {
        let (meta, name, kind, status) = self.flip(&req.into_inner().name, ProjectStatus::Active);
        Ok(tonic::Response::new(
            pv::ProjectServiceUnarchiveProjectResponse {
                meta,
                name,
                kind,
                status,
            },
        ))
    }
}

async fn serve_project(fake: FakeProject) -> Channel {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("binds");
    let addr = incoming.local_addr().expect("a port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(ProjectServiceServer::new(fake))
            .serve_with_incoming(incoming)
            .await
    });
    tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy()
}

// ---------------------------------------------------------------------------
// `iam`: every token is Max.
// ---------------------------------------------------------------------------

struct StubIam;

macro_rules! stub_iam_service {
    ($($method:ident($req:ident) -> $resp:ident;)*) => {
        #[tonic::async_trait]
        impl IamService for StubIam {
            async fn resolve_credential(
                &self,
                _: tonic::Request<yadgar_gateway::pb::yadgar::iam::v1::ResolveCredentialRequest>,
            ) -> Result<tonic::Response<ResolveCredentialResponse>, tonic::Status> {
                Ok(tonic::Response::new(ResolveCredentialResponse {
                    user_id: MAX.to_string(),
                    valid_for_seconds: 300,
                    ..Default::default()
                }))
            }
            $(
                async fn $method(
                    &self,
                    _: tonic::Request<yadgar_gateway::pb::yadgar::iam::v1::$req>,
                ) -> Result<tonic::Response<yadgar_gateway::pb::yadgar::iam::v1::$resp>, tonic::Status> {
                    Err(tonic::Status::unimplemented("this stub resolves only"))
                }
            )*
        }
    };
}

stub_iam_service! {
    login(LoginRequest) -> LoginResponse;
    redeem_enrolment(RedeemEnrolmentRequest) -> RedeemEnrolmentResponse;
    issue_credential(IssueCredentialRequest) -> IssueCredentialResponse;
    revoke_credential(RevokeCredentialRequest) -> RevokeCredentialResponse;
    revoke_all_credentials(RevokeAllCredentialsRequest) -> RevokeAllCredentialsResponse;
    list_credentials(ListCredentialsRequest) -> ListCredentialsResponse;
    issue_enrolment(IssueEnrolmentRequest) -> IssueEnrolmentResponse;
    create_user(CreateUserRequest) -> CreateUserResponse;
    set_user_admin(SetUserAdminRequest) -> SetUserAdminResponse;
    set_rate_limit_override(SetRateLimitOverrideRequest) -> SetRateLimitOverrideResponse;
    add_team_member(AddTeamMemberRequest) -> AddTeamMemberResponse;
    sync_teams(SyncTeamsRequest) -> SyncTeamsResponse;
    remove_team_member(RemoveTeamMemberRequest) -> RemoveTeamMemberResponse;
    set_inherited_setting(SetInheritedSettingRequest) -> SetInheritedSettingResponse;
    lookup_user(LookupUserRequest) -> LookupUserResponse;
}

async fn serve_iam() -> Channel {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("binds");
    let addr = incoming.local_addr().expect("a port");
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(IamServiceServer::new(StubIam))
            .serve_with_incoming(incoming)
            .await
    });
    tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy()
}

// ---------------------------------------------------------------------------
// A replica: a validator loading from `project`, its broadcast, its router.
// ---------------------------------------------------------------------------

struct Replica {
    validator: Arc<Validator>,
    broadcast: Broadcast,
}

async fn replica(project: Channel, broker: Option<Broker>) -> Replica {
    let upstream = yadgar_gateway::upstream::Upstream::new(project, Duration::from_secs(5));
    let registry = Registry::start(upstream.clone(), NO_POLL);
    let validator = Arc::new(Validator::new(registry.clone(), upstream));
    let reloader = {
        let validator = Arc::clone(&validator);
        Reloader::spawn(move || {
            let validator = Arc::clone(&validator);
            async move { validator.reload("broadcast").await }
        })
    };
    let broadcast = registry_broadcast::start(broker, reloader);
    let started = tokio::time::Instant::now();
    while registry.loaded().is_none() {
        assert!(started.elapsed() < DEADLINE, "the first load answered");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Replica {
        validator,
        broadcast,
    }
}

fn state(iam: Channel, r: &Replica) -> Arc<yadgar_gateway::http::AppState> {
    let wide = || yadgar_gateway::http::CredentialLimits {
        attributed: yadgar_gateway::limit::Bucket {
            rate: 600.0,
            burst: 600.0,
        },
        unattributed: yadgar_gateway::limit::Bucket {
            rate: 600.0,
            burst: 600.0,
        },
    };
    Arc::new(yadgar_gateway::http::AppState {
        attestation: Attestation::Iam,
        task: yadgar_gateway::upstream::TaskUpstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            Duration::from_secs(1),
        ),
        iam: yadgar_gateway::upstream::Upstream::new(iam, Duration::from_secs(30)),
        tag: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        memory: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        wiki: None,
        agent_prompt: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        audit: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        adr: None,
        recall: None,
        queue: None,
        block: yadgar_gateway::upstream::Upstream::new(
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            std::time::Duration::from_secs(30),
        ),
        credentials: Credentials::new(Duration::from_secs(30)),
        limiter: yadgar_gateway::limit::Limiter::new(
            "127.0.0.1:1",
            None,
            yadgar_gateway::limit::Limits::parse("task.write=600:600", "600:600")
                .expect("the limits parse"),
            Duration::from_millis(200),
            1,
            None,
        )
        .expect("the limiter opens"),
        allowed_origins: Vec::new(),
        trust: yadgar_gateway::source::TrustBoundary::Undeclared,
        credential_limits: wide(),
        admin_limits: wide(),
        bootstrap: yadgar_gateway::admin::BootstrapToken::disabled(),
        pre_minted_ids: yadgar_gateway::admin::PreMintedIds::Admitted,
        tools_poll_interval: Duration::from_secs(600),
        projects: Arc::clone(&r.validator),
        broadcast: r.broadcast.clone(),
    })
}

async fn post(
    state: Arc<yadgar_gateway::http::AppState>,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", "Bearer a-token")
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = yadgar_gateway::http::router(state)
        .oneshot(req)
        .await
        .expect("answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let started = tokio::time::Instant::now();
    while !ok() {
        assert!(started.elapsed() < DEADLINE, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn gauge(snapshotter: &Snapshotter, name: &str) -> Option<f64> {
    let snapshot = snapshotter.snapshot().into_vec();
    assert!(!snapshot.is_empty(), "the recorder saw no metric at all");
    snapshot
        .into_iter()
        .filter(|(key, _, _, _)| key.key().name() == name)
        .map(|(_, _, _, value)| match value {
            DebugValue::Gauge(v) => v.into_inner(),
            DebugValue::Counter(n) => n as f64,
            other => panic!("{name}: {other:?}"),
        })
        .next_back()
}

// ---------------------------------------------------------------------------
// The criteria.
// ---------------------------------------------------------------------------

/// G1 serves `POST /project/create`, publishes ONE message whose payload is the
/// new id and holds no name, and G2 serves the new name without its poll.
#[tokio::test]
async fn a_create_on_one_replica_reloads_the_other_at_once() {
    let rig = broker(Refuse::default()).await;
    let fake = FakeProject::with_notes();
    let project = serve_project(fake.clone()).await;
    let g1 = replica(project.clone(), Some(rig.broker())).await;
    let g2 = replica(project, Some(rig.broker())).await;
    wait_for("both replicas subscribed", || {
        rig.hub.subs_on(SUBJECT).len() == 2
    })
    .await;
    for line in rig.hub.subs_on(SUBJECT) {
        assert_eq!(
            line.split_whitespace().count(),
            2,
            "`SUB {line}` declares a queue group: one replica would reload and the rest stay stale"
        );
    }
    // Let both subscriptions settle past the permission grace.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let (status, body) = post(
        state(serve_iam().await, &g1),
        "/project/create",
        json!({"kind": "local", "name": "local/aws-work"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["id"].as_str().expect("an id").to_string();

    wait_for("the publish", || !rig.hub.pubs_on(SUBJECT).is_empty()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let published = rig.hub.pubs_on(SUBJECT);
    assert_eq!(published.len(), 1, "one message per change");
    assert_eq!(published[0], id.as_bytes(), "the payload is the id");
    assert!(
        !String::from_utf8_lossy(&published[0]).contains("aws-work"),
        "the payload holds no name"
    );

    let started = tokio::time::Instant::now();
    loop {
        let answer = g2
            .validator
            .resolve("local/aws-work", Access::Write, MAX, &[], "g2")
            .await;
        if let Ok(stamp) = answer {
            assert_eq!(stamp.id, id);
            break;
        }
        assert!(started.elapsed() < DEADLINE, "G2 never reloaded");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Rename, archive and unarchive each publish one message; a repeat create
/// (`existed: true`) publishes none.
#[tokio::test]
async fn each_changing_verb_publishes_once_and_a_repeat_create_publishes_nothing() {
    let rig = broker(Refuse::default()).await;
    let project = serve_project(FakeProject::with_notes()).await;
    let g1 = replica(project, Some(rig.broker())).await;
    wait_for("subscribed", || rig.hub.subs_on(SUBJECT).len() == 1).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let iam = serve_iam().await;
    let mut expected = 0;
    for (path, body) in [
        (
            "/project/rename",
            json!({"from": "local/notes", "to": "local/journal"}),
        ),
        ("/project/archive", json!({"name": "local/journal"})),
        ("/project/unarchive", json!({"name": "local/journal"})),
    ] {
        let (status, answer) = post(state(iam.clone(), &g1), path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        expected += 1;
        wait_for(path, || rig.hub.pubs_on(SUBJECT).len() >= expected).await;
        let published = rig.hub.pubs_on(SUBJECT);
        assert_eq!(published.len(), expected, "{path}");
        assert_eq!(published[expected - 1], b"yadgar:project:notes", "{path}");
    }
    let (status, answer) = post(
        state(iam.clone(), &g1),
        "/project/create",
        json!({"kind": "local", "name": "local/journal"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["existed"], true);
    assert_eq!(
        rig.hub.pubs_on(SUBJECT).len(),
        expected,
        "nothing changed, nothing published"
    );
}

/// A broker that forbids the subject: this gauge is 0, the iam invalidation
/// gauge is still 1, and the gateway serves.
#[tokio::test]
async fn a_forbidden_subject_is_reported_and_invalidation_and_serving_go_on() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let local = metrics::set_default_local_recorder(&recorder);

    let rig = broker(Refuse {
        subscribe: Some(SUBJECT),
        publish: None,
    })
    .await;
    let consuming = invalidate::start(Some(rig.broker()), |_: &str| {}).await;
    assert!(consuming, "the iam subjects are allowed");
    let project = serve_project(FakeProject::with_notes()).await;
    let g1 = replica(project, Some(rig.broker())).await;
    wait_for("the refused SUB", || rig.hub.subs_on(SUBJECT).len() == 1).await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let (status, body) = post(
        state(serve_iam().await, &g1),
        "/project/create",
        json!({"kind": "local", "name": "local/aws-work"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the gateway serves: {body}");

    drop(local);
    let snapshot_gauges = snapshotter.snapshot().into_vec();
    let value = |name: &str| {
        snapshot_gauges
            .iter()
            .filter(|(key, _, _, _)| key.key().name() == name)
            .map(|(_, _, _, v)| match v {
                DebugValue::Gauge(g) => g.into_inner(),
                other => panic!("{name}: {other:?}"),
            })
            .next_back()
    };
    assert_eq!(
        value(CONSUMING),
        Some(0.0),
        "the refused subscription reads 0"
    );
    assert_eq!(
        value(INVALIDATION_CONSUMING),
        Some(1.0),
        "invalidation is unaffected"
    );
    let failures = snapshot_gauges
        .iter()
        .filter(|(key, _, _, _)| key.key().name() == PUBLISH_FAILURES)
        .count();
    assert_eq!(
        failures, 0,
        "a refused SUBSCRIPTION is not a publish failure: the publish was allowed"
    );
    wait_for("the allowed PUB", || rig.hub.pubs_on(SUBJECT).len() == 1).await;
}

/// A broker that allows the subscription and refuses the PUBLISH: the
/// failure is counted, the consuming gauge stays 1, and the connection is not
/// redialled. `publish` + `flush` succeed locally, so only the broker's
/// asynchronous `-ERR` can show the refusal.
#[tokio::test]
async fn a_refused_publish_is_counted_and_leaves_the_subscription_alone() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let local = metrics::set_default_local_recorder(&recorder);

    let rig = broker(Refuse {
        subscribe: None,
        publish: Some(SUBJECT),
    })
    .await;
    let project = serve_project(FakeProject::with_notes()).await;
    let g1 = replica(project, Some(rig.broker())).await;
    wait_for("subscribed", || rig.hub.subs_on(SUBJECT).len() == 1).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let (status, body) = post(
        state(serve_iam().await, &g1),
        "/project/create",
        json!({"kind": "local", "name": "local/aws-work"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the gateway serves: {body}");
    wait_for("the refused PUB", || {
        rig.hub.refused_pubs.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    drop(local);
    let snapshot = snapshotter.snapshot().into_vec();
    let value = |name: &str| {
        snapshot
            .iter()
            .filter(|(key, _, _, _)| key.key().name() == name)
            .map(|(_, _, _, v)| match v {
                DebugValue::Gauge(g) => g.into_inner(),
                DebugValue::Counter(n) => *n as f64,
                other => panic!("{name}: {other:?}"),
            })
            .next_back()
    };
    assert_eq!(
        value(PUBLISH_FAILURES),
        Some(1.0),
        "the broker refused the publish; it must be counted"
    );
    assert_eq!(
        value(CONSUMING),
        Some(1.0),
        "a refused publish says nothing about the subscription"
    );
    assert_eq!(
        rig.hub.connects.load(Ordering::SeqCst),
        1,
        "a refused publish must not redial"
    );
}

/// The broker is down: the create still answers 200, the serving replica has
/// the row, and the failure is counted once.
#[tokio::test]
async fn with_the_broker_down_a_create_answers_and_the_failure_is_counted() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let local = metrics::set_default_local_recorder(&recorder);

    // A port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = closed.local_addr().expect("addr");
    drop(closed);
    let project = serve_project(FakeProject::with_notes()).await;
    let g1 = replica(project, Some(Broker::new(format!("nats://{addr}"), None))).await;
    let (status, body) = post(
        state(serve_iam().await, &g1),
        "/project/create",
        json!({"kind": "local", "name": "local/aws-work"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stamp = g1
        .validator
        .resolve("local/aws-work", Access::Write, MAX, &[], "g1")
        .await
        .expect("the serving replica has the row");
    assert_eq!(stamp.id, body["id"].as_str().unwrap_or_default());

    drop(local);
    assert_eq!(gauge(&snapshotter, PUBLISH_FAILURES), Some(1.0));
}

/// Ten messages during one reload cost at most ONE more reload.
#[tokio::test]
async fn ten_messages_during_one_reload_queue_at_most_one_more() {
    let runs = Arc::new(AtomicUsize::new(0));
    let (started_tx, mut started) = mpsc::unbounded_channel::<()>();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let reloader = {
        let (runs, gate) = (Arc::clone(&runs), Arc::clone(&gate));
        Reloader::spawn(move || {
            let (runs, gate, started_tx) =
                (Arc::clone(&runs), Arc::clone(&gate), started_tx.clone());
            async move {
                runs.fetch_add(1, Ordering::SeqCst);
                let _ = started_tx.send(());
                gate.acquire().await.expect("open").forget();
            }
        })
    };
    reloader.trigger();
    started.recv().await.expect("the first reload began");
    for _ in 0..10 {
        reloader.trigger();
    }
    gate.add_permits(1);
    started.recv().await.expect("one more reload began");
    gate.add_permits(1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        runs.load(Ordering::SeqCst),
        2,
        "the first reload and at most one more"
    );
    assert!(started.try_recv().is_err(), "no third reload");
}
