//! `create_project` through the real router (ADR-1767, yaadgaar #1061).
//!
//! **THE FAKE `project` RECORDS WHAT ARRIVED AND SERVES WHAT IT REGISTERED.**
//! `RegisterPrivateProject` builds the row from the attested `user_id` as the
//! real tier does, and `ListProjects` answers the base rows plus every row
//! registered so far, so the replica's reload after a create can be seen
//! through `list_projects` on the same gateway.
//!
//! The registry starts LOADED (`Registry::loaded_from`) and never polls, so a
//! row that appears in `list_projects` after a create can only have come from
//! the create's own reload.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::http::{Request as HttpRequest, StatusCode};
use serde_json::{json, Value};
use tonic::transport::Channel;
use tower::ServiceExt;
use yadgar_dial::DEADLINE_MARGIN;

use super::request_id::{minted, serve, Records};
use super::{capture, post, state_with_upstreams, stub_iam, AppState};
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};
use crate::pb::yadgar::common::v1::Meta;
use crate::pb::yadgar::iam::v1::ResolveCredentialResponse;
use crate::pb::yadgar::project::v1::{
    project_service_server::{ProjectService, ProjectServiceServer},
    ProjectServiceListProjectsRequest, ProjectServiceListProjectsResponse,
    ProjectServiceRegisterPrivateProjectRequest, ProjectServiceRegisterPrivateProjectResponse,
    ProjectServiceResolveProjectRequest, ProjectServiceResolveProjectResponse,
    ProjectServiceSyncProjectsRequest, ProjectServiceSyncProjectsResponse, ProjectStatus,
    RegisteredPath,
};
use crate::project::{Mode, Registry, Validator};
use crate::test_accounts::{id, path};
use crate::upstream::hang::{self, Seen};
use crate::upstream::Upstream;

const RPC: &str = "/yadgar.project.v1.ProjectService/RegisterPrivateProject";

/// One `RegisterPrivateProject` as it arrived.
#[derive(Clone, Debug)]
struct Arrival {
    header: Option<String>,
    user_id: String,
    scope_request_id: String,
    key: String,
    repo: String,
    display_name: String,
}

#[derive(Default)]
struct Log {
    registers: Vec<Arrival>,
    /// Paths registered so far, in order, each once.
    registered: Vec<String>,
    lists: usize,
}

/// A recording `project`. `refusal` answers every register instead of the
/// row; `list_fails` refuses every `ListProjects`; `list_slow` answers each
/// `ListProjects` page after that long with a fresh token, for ever;
/// `archived` lists every registered row as ARCHIVED; `answer` breaks the
/// register's answer.
#[derive(Clone, Default)]
struct FakeProject {
    log: Arc<Mutex<Log>>,
    refusal: Option<(tonic::Code, &'static str)>,
    list_fails: bool,
    list_slow: Option<Duration>,
    archived: bool,
    answer: Broken,
}

/// How the register's answer breaks `project`'s contract, if it does.
#[derive(Clone, Copy, Default, PartialEq)]
enum Broken {
    #[default]
    No,
    EmptyPath,
    NoMeta,
}

/// The rows the fake always lists: alice's existing private row.
fn base_rows() -> Vec<RegisteredPath> {
    vec![row(&path("local/alice/notes"), &id("alice"))]
}

fn row(p: &str, owner: &str) -> RegisteredPath {
    RegisteredPath {
        path: p.to_string(),
        status: ProjectStatus::Active as i32,
        aliases: Vec::new(),
        owner_user_id: owner.to_string(),
        grants: Vec::new(),
    }
}

#[tonic::async_trait]
impl ProjectService for FakeProject {
    async fn resolve_project(
        &self,
        _: tonic::Request<ProjectServiceResolveProjectRequest>,
    ) -> Result<tonic::Response<ProjectServiceResolveProjectResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not on this path"))
    }

    async fn list_projects(
        &self,
        _: tonic::Request<ProjectServiceListProjectsRequest>,
    ) -> Result<tonic::Response<ProjectServiceListProjectsResponse>, tonic::Status> {
        let lists = {
            let mut log = self.log.lock().unwrap();
            log.lists += 1;
            log.lists
        };
        if let Some(delay) = self.list_slow {
            tokio::time::sleep(delay).await;
            return Ok(tonic::Response::new(ProjectServiceListProjectsResponse {
                next_page_token: format!("page-{lists}"),
                ..Default::default()
            }));
        }
        if self.list_fails {
            return Err(tonic::Status::unavailable("the fake refuses ListProjects"));
        }
        let log = self.log.lock().unwrap();
        let mut paths = base_rows();
        for p in &log.registered {
            let seg = p.split('/').nth(1).unwrap_or_default();
            let mut r = row(p, &format!("yadgar:user:{seg}"));
            if self.archived {
                r.status = ProjectStatus::Archived as i32;
            }
            paths.push(r);
        }
        Ok(tonic::Response::new(ProjectServiceListProjectsResponse {
            paths,
            ..Default::default()
        }))
    }

    async fn sync_projects(
        &self,
        _: tonic::Request<ProjectServiceSyncProjectsRequest>,
    ) -> Result<tonic::Response<ProjectServiceSyncProjectsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("the gateway never calls it"))
    }

    async fn register_private_project(
        &self,
        req: tonic::Request<ProjectServiceRegisterPrivateProjectRequest>,
    ) -> Result<tonic::Response<ProjectServiceRegisterPrivateProjectResponse>, tonic::Status> {
        let header = req
            .metadata()
            .get(crate::upstream::request_id::HEADER)
            .map(|v| v.to_str().expect("ASCII").to_string());
        let body = req.into_inner();
        let scope = body.scope.unwrap_or_default();
        let mut log = self.log.lock().unwrap();
        log.registers.push(Arrival {
            header,
            user_id: scope.user_id.clone(),
            scope_request_id: scope.request_id.clone(),
            key: body.idempotency.map(|i| i.key).unwrap_or_default(),
            repo: body.repo.clone(),
            display_name: body.display_name,
        });
        if let Some((code, message)) = self.refusal {
            return Err(tonic::Status::new(code, message));
        }
        let seg = scope.user_id.trim_start_matches("yadgar:user:");
        let built = format!("local/{seg}/{}", body.repo);
        if !log.registered.contains(&built) {
            log.registered.push(built.clone());
        }
        let meta = Meta {
            id: "yadgar:project:0192f0a0-0000-7000-8000-000000000001".into(),
            version: 1,
            project_id: built.clone(),
            owner_user_id: scope.user_id,
            ..Default::default()
        };
        Ok(tonic::Response::new(
            ProjectServiceRegisterPrivateProjectResponse {
                meta: (self.answer != Broken::NoMeta).then_some(meta),
                path: if self.answer == Broken::EmptyPath {
                    String::new()
                } else {
                    built
                },
            },
        ))
    }
}

fn alice() -> ResolveCredentialResponse {
    ResolveCredentialResponse {
        user_id: id("alice"),
        valid_for_seconds: 300,
        ..Default::default()
    }
}

/// A gateway whose `iam` answers `who` and whose `project` is `project`,
/// with `timeout` as the chart's `project.requestTimeoutSeconds`.
async fn gateway_over(
    who: ResolveCredentialResponse,
    project: Channel,
    timeout: Duration,
) -> Arc<AppState> {
    let (iam, _) = stub_iam(who).await;
    let task = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let mut state = state_with_upstreams(iam, task, Duration::from_secs(30));
    Arc::get_mut(&mut state).expect("not shared yet").projects = Arc::new(Validator::new(
        Registry::loaded_from(base_rows()),
        Mode::Counting,
        Upstream::new(project, timeout),
    ));
    state
}

async fn gateway(who: ResolveCredentialResponse, fake: FakeProject) -> Arc<AppState> {
    let channel = serve(tonic::service::Routes::new(ProjectServiceServer::new(fake))).await;
    gateway_over(who, channel, Duration::from_secs(30)).await
}

/// A `tools/call`, with a FORGED `x-yadgar-user` and NO `x-yadgar-project`.
fn request(tool: &str, arguments: Value) -> HttpRequest<Body> {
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
    post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, tool)
        .header(axum::http::header::AUTHORIZATION, "Bearer a-token")
        .header("x-yadgar-user", id("mallory"))
        .body(Body::from(body.to_string()))
        .expect("request")
}

/// Send through the real router: the status, the body, and the gateway's
/// `CallRecord`s for the request.
async fn send(state: Arc<AppState>, req: HttpRequest<Body>) -> (StatusCode, Value, Vec<Value>) {
    let records = Records::default();
    let (status, bytes) = {
        let _sink = yadgar_telemetry::record::set_sink(Arc::new(records.clone()));
        let resp = crate::http::router(state)
            .oneshot(req)
            .await
            .expect("the router answers");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read the body");
        (status, bytes)
    };
    let body = serde_json::from_slice(&bytes).expect("a JSON body");
    let lines = records.0.lock().unwrap().clone();
    let records = lines
        .iter()
        .map(|l| serde_json::from_str(l).expect("a JSON record"))
        .collect();
    (status, body, records)
}

async fn create(state: &Arc<AppState>, args: Value) -> (StatusCode, Value, Vec<Value>) {
    send(Arc::clone(state), request("create_project", args)).await
}

fn text(body: &Value) -> String {
    body.pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a content text: {body}"))
        .to_string()
}

fn the_row() -> Value {
    json!({
        "path": path("local/alice/yadgarhq/gateway"),
        "kind": "private",
        "status": "active",
        "access": "owner",
    })
}

#[tokio::test]
async fn tools_list_carries_create_project_and_its_schema() {
    let (status, body) = super::rpc("tools/list", Some(1)).await;
    assert_eq!(status, StatusCode::OK);
    let entry = body["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|t| t["name"] == "create_project")
        .cloned()
        .unwrap_or_else(|| panic!("create_project is advertised: {body}"));
    let schema = &entry["inputSchema"];
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["required"], json!(["repo"]));
    assert_eq!(schema["additionalProperties"], json!(false));
    assert_eq!(schema["properties"]["repo"]["type"], "string");
    assert_eq!(schema["properties"]["display_name"]["type"], "string");
    let props = schema["properties"].as_object().expect("properties");
    assert_eq!(props.len(), 2, "repo and display_name only: {schema}");
    let said = entry["description"]
        .as_str()
        .expect("a description")
        .to_ascii_lowercase();
    for phrase in ["x-yadgar-project", "idempotent", "private", "seeder"] {
        assert!(said.contains(phrase), "{phrase}: {said}");
    }
}

/// The request carries the ATTESTED user (never the forged header), the
/// call's own request id in the header and in the scope, a minted key, and
/// the arguments; the answer is the `list_projects` row shape.
#[tokio::test]
async fn a_create_relays_the_attested_caller_and_answers_the_row() {
    let fake = FakeProject::default();
    let state = gateway(alice(), fake.clone()).await;
    let args = json!({ "repo": "yadgarhq/gateway", "display_name": "Gateway" });
    let (status, body, records) = create(&state, args).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.pointer("/result/isError"), None, "{body}");
    assert_eq!(body["result"]["structuredContent"], the_row(), "{body}");
    assert_eq!(records.len(), 1, "one CallRecord: {records:?}");
    assert_eq!(records[0]["tool"], "create_project");
    // A WRITE (`kind` 2, as an `edit_task` record carries), not listing's read:
    // it spends `project.write` and reports as write traffic.
    assert_eq!(records[0]["kind"], 2, "{:?}", records[0]);
    let call_id = minted(&records[0]);

    let seen = fake.log.lock().unwrap().registers.clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let a = &seen[0];
    assert_eq!(
        a.user_id,
        id("alice"),
        "the attested user, not the forged one"
    );
    assert_eq!(a.header.as_deref(), Some(call_id.as_str()));
    assert_eq!(a.scope_request_id, call_id);
    assert!(!a.key.is_empty(), "a minted idempotency key");
    assert_eq!(a.repo, "yadgarhq/gateway");
    assert_eq!(a.display_name, "Gateway");
}

/// A repeat answers the same row, and each call mints its own key.
#[tokio::test]
async fn a_repeat_answers_the_same_row_under_a_fresh_key() {
    let fake = FakeProject::default();
    let state = gateway(alice(), fake.clone()).await;
    let args = json!({ "repo": "yadgarhq/gateway" });
    let (_, first, _) = create(&state, args.clone()).await;
    let (_, second, _) = create(&state, args).await;
    assert_eq!(first["result"]["structuredContent"], the_row(), "{first}");
    assert_eq!(second["result"]["structuredContent"], the_row(), "{second}");
    let seen = fake.log.lock().unwrap().registers.clone();
    assert_eq!(seen.len(), 2);
    assert!(!seen[0].key.is_empty() && !seen[1].key.is_empty());
    assert_ne!(seen[0].key, seen[1].key, "a key per call");
    assert_eq!(seen[1].display_name, "", "absent is sent empty");
}

/// `INVALID_ARGUMENT` and `PERMISSION_DENIED` reach the caller with their code
/// and message unchanged, and `PERMISSION_DENIED` (a wiring fault) is never
/// rendered as a membership refusal. Nothing is reloaded after a refusal.
#[tokio::test]
async fn a_refusal_is_relayed_and_permission_denied_is_never_not_member() {
    for (code, message) in [
        (tonic::Code::InvalidArgument, "repo is not canonical"),
        (
            tonic::Code::PermissionDenied,
            "the caller is not gateway-caller",
        ),
    ] {
        let fake = FakeProject {
            refusal: Some((code, message)),
            ..Default::default()
        };
        let state = gateway(alice(), fake.clone()).await;
        let (status, body, _) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
        assert_eq!(status, StatusCode::OK, "a tool-level failure: {body}");
        assert_eq!(
            body.pointer("/result/isError"),
            Some(&json!(true)),
            "{body}"
        );
        assert_eq!(
            text(&body),
            tonic::Status::new(code, message).to_string(),
            "{code:?}: relayed unchanged"
        );
        let raw = body.to_string();
        assert!(!raw.contains("PROJECT_NOT_MEMBER"), "{raw}");
        assert!(body.pointer("/error").is_none(), "{raw}");
        assert_eq!(fake.log.lock().unwrap().lists, 0, "no reload on a refusal");
    }
}

/// Bad arguments are refused at the gateway, before any upstream call, and a
/// caller-written key name is never echoed.
#[tokio::test]
async fn bad_arguments_are_refused_with_no_upstream_call() {
    let fake = FakeProject::default();
    let state = gateway(alice(), fake.clone()).await;
    for args in [
        json!({}),
        json!({ "display_name": "x" }),
        json!({ "repo": 5 }),
        json!({ "repo": "a/b", "display_name": 7 }),
        json!({ "repo": "a/b", "sentinel_key_name": "bob" }),
        json!("a/b"),
    ] {
        let (status, body, _) = create(&state, args.clone()).await;
        assert_eq!(status, StatusCode::OK, "{args}: {body}");
        assert_eq!(
            body.pointer("/result/isError"),
            Some(&json!(true)),
            "{args}: {body}"
        );
        assert!(!text(&body).contains("sentinel_key_name"), "{body}");
    }
    assert!(fake.log.lock().unwrap().registers.is_empty());
}

fn listed(body: &Value) -> Vec<Value> {
    body.pointer("/result/structuredContent/projects")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("a listing: {body}"))
        .clone()
}

/// After a create, `list_projects` on the SAME replica lists the new row:
/// the create reloaded the registry rather than waiting for the poll.
#[tokio::test]
async fn after_a_create_this_replica_lists_the_new_row() {
    let fake = FakeProject::default();
    let state = gateway(alice(), fake.clone()).await;
    let (_, before, _) = send(Arc::clone(&state), request("list_projects", json!({}))).await;
    assert!(!listed(&before).contains(&the_row()), "{before}");

    let (status, body, _) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (_, after, _) = send(Arc::clone(&state), request("list_projects", json!({}))).await;
    assert!(listed(&after).contains(&the_row()), "{after}");
    assert_eq!(fake.log.lock().unwrap().lists, 1, "one reload");
}

/// A reload that fails does not fail the create: the poll converges later.
#[tokio::test]
async fn a_failed_reload_still_answers_the_created_row() {
    let fake = FakeProject {
        list_fails: true,
        ..Default::default()
    };
    let state = gateway(alice(), fake.clone()).await;
    let (status, body, _) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.pointer("/result/isError"), None, "{body}");
    assert_eq!(body["result"]["structuredContent"], the_row(), "{body}");
    assert_eq!(fake.log.lock().unwrap().lists, 1, "the reload was tried");
}

/// ADR-1019: the call states `project.timeout()` as `grpc-timeout` and gives
/// up at it, answering `DEADLINE_EXCEEDED` that names `project`.
#[tokio::test]
async fn a_stalled_project_is_cut_at_the_charts_timeout() {
    let timeout = Duration::from_secs(2);
    let seen = Arc::new(Seen::default());
    let channel = hang::serve(hang::Project(Arc::clone(&seen))).await;
    let state = gateway_over(alice(), channel, timeout).await;
    let started = Instant::now();
    let (status, body, _) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
    let took = started.elapsed();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(took < timeout + Duration::from_secs(1), "took {took:?}");
    assert_eq!(
        text(&body),
        tonic::Status::deadline_exceeded("project did not answer within 2s").to_string()
    );
    let arrivals = seen.arrivals();
    assert_eq!(arrivals.len(), 1, "{arrivals:?}");
    assert_eq!(arrivals[0].path, RPC);
    let stated = arrivals[0].timeout.expect("grpc-timeout (ADR-1019)");
    assert!(stated <= timeout - DEADLINE_MARGIN, "{stated:?}");
    assert!(stated >= timeout - Duration::from_secs(1), "{stated:?}");
}

/// A credential `iam` does not recognise is refused before `project` hears
/// of the call.
#[tokio::test]
async fn a_dead_credential_is_refused_before_any_upstream_call() {
    let fake = FakeProject::default();
    let state = gateway(ResolveCredentialResponse::default(), fake.clone()).await;
    let (status, body, _) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let log = fake.log.lock().unwrap();
    assert!(log.registers.is_empty() && log.lists == 0);
}

/// A failure below gRPC renders as `TRANSPORT_FAILED`, which tells the caller
/// the detail is in the gateway's log — so the log line must exist, and carry
/// the call's request id (yaadgaar #452).
#[tokio::test]
async fn a_transport_failure_is_logged_with_the_calls_request_id() {
    let (captured, _guard) = capture();
    let unreachable = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let state = gateway_over(alice(), unreachable, Duration::from_secs(2)).await;
    let (status, body, records) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        text(&body).contains(crate::tools::reason::TRANSPORT_FAILED),
        "{body}"
    );
    let fields = captured.fields_of("a project call failed below gRPC");
    assert_eq!(fields["request_id"], minted(&records[0]));
    assert_eq!(fields["tool"], "create_project");
}

/// ONE DEADLINE for the register AND the reload. `ListProjects` answers each
/// page well inside its own page deadline, but never ends, so only a bound on
/// the whole call stops it. The create answers the fallback row within about
/// the chart's timeout and logs the reload at warn, as a failed reload does.
#[tokio::test]
async fn a_slow_reload_is_cut_at_the_same_deadline_as_the_register() {
    let (captured, _guard) = capture();
    let timeout = Duration::from_secs(2);
    let fake = FakeProject {
        list_slow: Some(Duration::from_millis(700)),
        ..Default::default()
    };
    let channel = serve(tonic::service::Routes::new(ProjectServiceServer::new(
        fake.clone(),
    )))
    .await;
    let state = gateway_over(alice(), channel, timeout).await;
    let started = Instant::now();
    let answered = tokio::time::timeout(
        timeout + Duration::from_secs(1),
        create(&state, json!({ "repo": "yadgarhq/gateway" })),
    )
    .await;
    let took = started.elapsed();
    let (status, body, _) = answered.unwrap_or_else(|_| panic!("no answer after {took:?}"));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.pointer("/result/isError"), None, "{body}");
    assert_eq!(body["result"]["structuredContent"], the_row(), "{body}");
    assert!(took < timeout + Duration::from_millis(500), "took {took:?}");
    assert!(fake.log.lock().unwrap().lists >= 2, "the load paged");
    let fields = captured.fields_of(
        "a private project was registered, but this replica could not reload the registry; \
         the poll will pick the row up",
    );
    assert!(!fields.is_null(), "the reload's warn line");
}

/// `create_project` spends `project.write` and records the refusal as a
/// write: a `project.write` bucket of one refuses the second create, while
/// `project.read` is left open.
#[tokio::test]
async fn the_second_create_is_throttled_as_a_project_write() {
    let fake = FakeProject::default();
    let mut state = gateway(alice(), fake).await;
    Arc::get_mut(&mut state).expect("not shared yet").limiter = crate::limit::Limiter::new(
        "127.0.0.1:1",
        None,
        crate::limit::Limits::parse("project.write=1:1", "600:600").expect("the limits parse"),
        Duration::from_millis(200),
        6,
        None,
    )
    .expect("the limiter opens");
    let args = json!({ "repo": "yadgarhq/gateway" });
    let (first, body, _) = create(&state, args.clone()).await;
    assert_eq!(first, StatusCode::OK, "{body}");
    let (second, body, records) = create(&state, args).await;
    assert_eq!(second, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"]["data"]["module"], "project", "{body}");
    assert_eq!(body["error"]["data"]["kind"], "write", "{body}");
    assert_eq!(records.len(), 1, "one CallRecord: {records:?}");
    assert_eq!(records[0]["kind"], 2, "a write: {:?}", records[0]);
}

/// The answer's status is read from the reloaded set: a row `project` lists
/// as ARCHIVED is answered `archived`, not the fallback's `active`.
#[tokio::test]
async fn the_answers_status_comes_from_the_reloaded_row() {
    let fake = FakeProject {
        archived: true,
        ..Default::default()
    };
    let state = gateway(alice(), fake).await;
    let (status, body, _) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut want = the_row();
    want["status"] = json!("archived");
    assert_eq!(body["result"]["structuredContent"], want, "{body}");
}

/// An OK answer with no `path` or no `meta` breaks `project`'s contract: it
/// is answered as `INTERNAL` naming that contract, and nothing is reloaded.
#[tokio::test]
async fn an_answer_without_path_or_meta_is_internal() {
    for broken in [Broken::EmptyPath, Broken::NoMeta] {
        let fake = FakeProject {
            answer: broken,
            ..Default::default()
        };
        let state = gateway(alice(), fake.clone()).await;
        let (status, body, _) = create(&state, json!({ "repo": "yadgarhq/gateway" })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body.pointer("/result/isError"),
            Some(&json!(true)),
            "{body}"
        );
        let said = text(&body);
        assert!(said.contains("Internal"), "{said}");
        assert!(said.contains("project's contract"), "{said}");
        assert_eq!(fake.log.lock().unwrap().lists, 0, "no reload");
    }
}

/// `create_project` under `Attestation::TrustedHeaders` (yaadgaar #1068).
mod trusted_headers;
