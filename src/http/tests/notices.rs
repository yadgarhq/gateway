//! Queue QU8, through the real router: the notice attach beside every attested
//! `tools/call`, its bound, its breaker, and where it does not run.
//!
//! The gateway attests with trusted headers here, so no `iam` is needed. A
//! stub `queue` records every `DeliverNotices` that reached it and answers by
//! a script; a stub `task` answers `find_tasks` after a set delay; a stub
//! `memory` counts `SubmitMemory`. Every expected string is written out.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::{post, state_with};
use crate::attest::Attestation;
use crate::http::{AppState, Knobs, Notices};
use crate::mcp::{headers, meta_keys, PROTOCOL_VERSION};
use crate::pb::yadgar::memoryapi::v1::memory_service_server::{MemoryService, MemoryServiceServer};
use crate::pb::yadgar::memoryapi::v1::*;
use crate::pb::yadgar::queue::v1::{Notice, NoticeStage};
use crate::pb::yadgar::queueapi::v1::queue_service_server::{QueueService, QueueServiceServer};
use crate::pb::yadgar::queueapi::v1::*;
use crate::pb::yadgar::taskapi::v1::task_service_server::{TaskService, TaskServiceServer};
use crate::pb::yadgar::taskapi::v1::*;

/// The registered project every call claims (in `HARNESS_PROJECTS`).
const PROJECT: &str = "acme/demo";
/// A claim below [`PROJECT`] with no row of its own: it resolves with a note.
const SUBPATH: &str = "acme/demo/services/api";

/// Held by every test here that makes the gateway write its failed-fetch
/// line, and by the log test. tracing caches a callsite's interest when the
/// callsite is first hit; a test on another thread hitting it with no
/// subscriber can cache "never" while the log test's thread-local subscriber
/// is live. Serialising the tests that hit it keeps the log test's capture
/// whole.
static FAILED_FETCH_LINE: Mutex<()> = Mutex::new(());

fn hold_the_log_line() -> std::sync::MutexGuard<'static, ()> {
    FAILED_FETCH_LINE.lock().unwrap_or_else(|p| p.into_inner())
}

const ATTACHED: &str = "yadgar_gateway_notices_attached_total";
const FAILED: &str = "yadgar_gateway_notice_fetch_failed_total";
const SKIPPED: &str = "yadgar_gateway_notice_fetch_skipped_total";

// ── stubs ───────────────────────────────────────────────────────────────────

/// One scripted `DeliverNotices` answer: after `delay`, these notices or this
/// refusal.
#[derive(Clone)]
struct Step {
    delay: Duration,
    answer: Result<Vec<Notice>, tonic::Code>,
}

fn answers(notices: Vec<Notice>) -> Step {
    Step {
        delay: Duration::ZERO,
        answer: Ok(notices),
    }
}

fn refuses(code: tonic::Code) -> Step {
    Step {
        delay: Duration::ZERO,
        answer: Err(code),
    }
}

/// A `queue` that answers its script in order, then `fallback` for ever.
struct Queue {
    seen: Mutex<Vec<DeliverNoticesRequest>>,
    script: Mutex<VecDeque<Step>>,
    fallback: Mutex<Step>,
}

impl Queue {
    fn deliveries(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
    fn answer_from_now(&self, step: Step) {
        *self.fallback.lock().unwrap() = step;
    }
}

#[tonic::async_trait]
impl QueueService for Arc<Queue> {
    async fn enqueue_write(
        &self,
        _: tonic::Request<EnqueueWriteRequest>,
    ) -> Result<tonic::Response<EnqueueWriteResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("the gateway never enqueues"))
    }
    async fn claim_writes(
        &self,
        _: tonic::Request<ClaimWritesRequest>,
    ) -> Result<tonic::Response<ClaimWritesResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("the gateway never claims"))
    }
    async fn settle_writes(
        &self,
        _: tonic::Request<SettleWritesRequest>,
    ) -> Result<tonic::Response<SettleWritesResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("the gateway never settles"))
    }
    async fn deliver_notices(
        &self,
        request: tonic::Request<DeliverNoticesRequest>,
    ) -> Result<tonic::Response<DeliverNoticesResponse>, tonic::Status> {
        self.seen.lock().unwrap().push(request.into_inner());
        let step = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| self.fallback.lock().unwrap().clone());
        tokio::time::sleep(step.delay).await;
        match step.answer {
            Ok(notices) => Ok(tonic::Response::new(DeliverNoticesResponse { notices })),
            Err(code) => Err(tonic::Status::new(
                code,
                "queue-refusal-sentinel-3e71-never-logged",
            )),
        }
    }
}

/// Serve `service` on an ephemeral port and return a lazy channel to it.
async fn serve(router: tonic::transport::server::Router) -> tonic::transport::Channel {
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().expect("addr"))
            .expect("the stub binds");
    let addr = incoming.local_addr().expect("a bound port");
    tokio::spawn(async move { router.serve_with_incoming(incoming).await });
    tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a URI")
        .connect_lazy()
}

async fn queue(script: Vec<Step>, fallback: Step) -> (crate::upstream::QueueUpstream, Arc<Queue>) {
    let stub = Arc::new(Queue {
        seen: Mutex::new(Vec::new()),
        script: Mutex::new(script.into()),
        fallback: Mutex::new(fallback),
    });
    let channel = serve(
        tonic::transport::Server::builder().add_service(QueueServiceServer::new(Arc::clone(&stub))),
    )
    .await;
    (
        crate::upstream::QueueUpstream::new(channel, Duration::from_secs(16)),
        stub,
    )
}

/// A `task` whose `find_tasks` answers an empty page after `delay`.
struct Task {
    delay: Duration,
}

#[tonic::async_trait]
impl TaskService for Task {
    async fn create_task(
        &self,
        _: tonic::Request<CreateTaskRequest>,
    ) -> Result<tonic::Response<CreateTaskResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn read_task(
        &self,
        _: tonic::Request<ReadTaskRequest>,
    ) -> Result<tonic::Response<ReadTaskResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn find_tasks(
        &self,
        _: tonic::Request<FindTasksRequest>,
    ) -> Result<tonic::Response<FindTasksResponse>, tonic::Status> {
        tokio::time::sleep(self.delay).await;
        Ok(tonic::Response::new(FindTasksResponse::default()))
    }
    async fn edit_task(
        &self,
        _: tonic::Request<EditTaskRequest>,
    ) -> Result<tonic::Response<EditTaskResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn transition_task(
        &self,
        _: tonic::Request<TransitionTaskRequest>,
    ) -> Result<tonic::Response<TransitionTaskResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn remove_task(
        &self,
        _: tonic::Request<RemoveTaskRequest>,
    ) -> Result<tonic::Response<RemoveTaskResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
}

async fn task(delay: Duration) -> crate::upstream::TaskUpstream {
    let channel = serve(
        tonic::transport::Server::builder().add_service(TaskServiceServer::new(Task { delay })),
    )
    .await;
    crate::upstream::TaskUpstream::new(channel, Duration::from_secs(16))
}

/// A `memory` that counts `SubmitMemory` and answers it with job `J`.
#[derive(Default)]
struct Memory {
    submits: Mutex<Vec<SubmitMemoryRequest>>,
    creates: Mutex<u32>,
}

#[tonic::async_trait]
impl MemoryService for Arc<Memory> {
    async fn create_memory(
        &self,
        _: tonic::Request<CreateMemoryRequest>,
    ) -> Result<tonic::Response<CreateMemoryResponse>, tonic::Status> {
        *self.creates.lock().unwrap() += 1;
        Ok(tonic::Response::new(CreateMemoryResponse::default()))
    }
    async fn submit_memory(
        &self,
        request: tonic::Request<SubmitMemoryRequest>,
    ) -> Result<tonic::Response<SubmitMemoryResponse>, tonic::Status> {
        let request = request.into_inner();
        let key = request.idempotency.clone().unwrap_or_default().key;
        self.submits.lock().unwrap().push(request);
        Ok(tonic::Response::new(SubmitMemoryResponse {
            idempotency_key: key,
            job_id: "J".into(),
        }))
    }
    async fn read_memory(
        &self,
        _: tonic::Request<ReadMemoryRequest>,
    ) -> Result<tonic::Response<ReadMemoryResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn batch_read_memories(
        &self,
        _: tonic::Request<BatchReadMemoriesRequest>,
    ) -> Result<tonic::Response<BatchReadMemoriesResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn find_memories(
        &self,
        _: tonic::Request<FindMemoriesRequest>,
    ) -> Result<tonic::Response<FindMemoriesResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn edit_memory(
        &self,
        _: tonic::Request<EditMemoryRequest>,
    ) -> Result<tonic::Response<EditMemoryResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn remove_memory(
        &self,
        _: tonic::Request<RemoveMemoryRequest>,
    ) -> Result<tonic::Response<RemoveMemoryResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn adjust_heat(
        &self,
        _: tonic::Request<AdjustHeatRequest>,
    ) -> Result<tonic::Response<AdjustHeatResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
    async fn list_heat_targets(
        &self,
        _: tonic::Request<ListHeatTargetsRequest>,
    ) -> Result<tonic::Response<ListHeatTargetsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not called here"))
    }
}

async fn memory() -> (crate::upstream::MemoryUpstream, Arc<Memory>) {
    let stub = Arc::new(Memory::default());
    let channel = serve(
        tonic::transport::Server::builder()
            .add_service(MemoryServiceServer::new(Arc::clone(&stub))),
    )
    .await;
    (
        crate::upstream::MemoryUpstream::new(channel, Duration::from_secs(16)),
        stub,
    )
}

// ── the gateway ─────────────────────────────────────────────────────────────

/// A clock the test moves.
#[derive(Clone)]
struct Manual(Arc<Mutex<Instant>>);

impl Manual {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }
    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
    fn clock(&self) -> crate::http::Clock {
        let at = Arc::clone(&self.0);
        Arc::new(move || *at.lock().unwrap())
    }
}

fn knobs(timeout_ms: u64, failures: u32, seconds: u64) -> Knobs {
    Knobs {
        timeout: Duration::from_millis(timeout_ms),
        failures,
        open_for: Duration::from_secs(seconds),
    }
}

/// A trusted-headers gateway with `task` and `memory` as given and the notice
/// hop over `queue` (none when `None`).
fn gateway(
    task: Option<crate::upstream::TaskUpstream>,
    memory: Option<crate::upstream::MemoryUpstream>,
    queue: Option<Notices>,
) -> Arc<AppState> {
    limited(task, memory, queue, "task.read=600:600")
}

/// [`gateway`], with the per-module limits `limits` (fallback 600:600) on one
/// replica, so a 1:1 bucket refuses the second call.
fn limited(
    task: Option<crate::upstream::TaskUpstream>,
    memory: Option<crate::upstream::MemoryUpstream>,
    queue: Option<Notices>,
    limits: &str,
) -> Arc<AppState> {
    let mut state = state_with(Attestation::TrustedHeaders, Vec::new());
    {
        let s = Arc::get_mut(&mut state).expect("the state is not shared yet");
        if let Some(task) = task {
            s.task = task;
        }
        if let Some(memory) = memory {
            s.memory = memory;
        }
        s.queue = queue;
        s.limiter = crate::limit::Limiter::new(
            "127.0.0.1:1",
            None,
            crate::limit::Limits::parse(limits, "600:600").expect("the limits parse"),
            Duration::from_millis(200),
            1,
            None,
        )
        .expect("the limiter opens");
    }
    state
}

fn envelope(method: &str, params: Value) -> String {
    let mut params = params;
    params["_meta"] = json!({
        meta_keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
        meta_keys::CLIENT_CAPABILITIES: {},
    });
    json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string()
}

/// The headers one call carries.
#[derive(Clone, Copy)]
struct Who<'a> {
    user: Option<&'a str>,
    project: &'a str,
    instance: Option<&'a str>,
}

const CALLER: Who<'static> = Who {
    user: Some("max"),
    project: PROJECT,
    instance: Some("i1"),
};

/// One `tools/call` of `tool`, answered as status and raw body.
async fn call_as(
    state: Arc<AppState>,
    who: Who<'_>,
    tool: &str,
    args: Value,
) -> (StatusCode, String) {
    let mut req = post()
        .header(headers::METHOD, "tools/call")
        .header(headers::NAME, tool)
        .header("x-yadgar-project", who.project);
    if let Some(user) = who.user {
        req = req.header("x-yadgar-user", user);
    }
    if let Some(instance) = who.instance {
        req = req.header("x-yadgar-instance", instance);
    }
    let req = req
        .body(Body::from(envelope(
            "tools/call",
            json!({ "name": tool, "arguments": args }),
        )))
        .expect("request");
    raw(state, req).await
}

async fn find_tasks(state: Arc<AppState>) -> (StatusCode, String) {
    call_as(state, CALLER, "find_tasks", json!({})).await
}

async fn raw(state: Arc<AppState>, req: axum::http::Request<Body>) -> (StatusCode, String) {
    let resp = crate::http::router(state)
        .oneshot(req)
        .await
        .expect("the router answers");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read the body");
    (status, String::from_utf8(bytes.to_vec()).expect("UTF-8"))
}

fn parsed(body: &str) -> Value {
    serde_json::from_str(body).expect("the body is JSON")
}

/// The notice the plan's criterion names.
fn the_notice() -> Notice {
    Notice {
        id: "n1".into(),
        stage: NoticeStage::Origin as i32,
        summary: "s".into(),
        target_urn: "yadgar:memory:t".into(),
        collapsed_count: 1,
        reason: "FAILED_PRECONDITION".into(),
        detail: "d".into(),
        idempotency_key: "k1".into(),
        ..Notice::default()
    }
}

const NOTICE_TEXT: &str = "notice FAILED_PRECONDITION: s (key k1) \u{2014} d";

/// Run `body` on a current-thread runtime under a local metrics recorder, and
/// return its output with the counters it raised.
fn measured<F: Future>(body: impl FnOnce() -> F) -> (F::Output, Counters) {
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let out = metrics::with_local_recorder(&recorder, || rt.block_on(body()));
    let counters = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter_map(|(key, _, _, value)| match value {
            metrics_util::debugging::DebugValue::Counter(n) => {
                Some((key.key().name().to_string(), n))
            }
            _ => None,
        })
        .collect();
    (out, Counters(counters))
}

struct Counters(Vec<(String, u64)>);

impl Counters {
    fn of(&self, name: &str) -> u64 {
        self.0
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v)
            .sum()
    }
}

// ── the attach ──────────────────────────────────────────────────────────────

/// One notice: exactly one text item appended, every earlier item unchanged,
/// one `_meta` entry with every field, and the attach counted.
#[test]
fn one_notice_is_one_appended_text_item_and_one_meta_entry() {
    let ((base, with), counters) = measured(|| async {
        let base = find_tasks(gateway(Some(task(Duration::ZERO).await), None, None)).await;
        let (q, _) = queue(vec![answers(vec![the_notice()])], answers(vec![])).await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            None,
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        (base, find_tasks(state).await)
    });
    assert_eq!(with.0, StatusCode::OK, "{}", with.1);
    let (base, with) = (parsed(&base.1), parsed(&with.1));
    let before = base["result"]["content"].as_array().expect("content");
    let after = with["result"]["content"].as_array().expect("content");
    assert_eq!(after.len(), before.len() + 1, "{with}");
    assert_eq!(
        &after[..before.len()],
        &before[..],
        "earlier items unchanged"
    );
    assert_eq!(
        after.last().unwrap(),
        &json!({ "type": "text", "text": NOTICE_TEXT })
    );
    assert_eq!(
        with["result"]["_meta"]["io.yadgarhq/notices"],
        json!([{
            "id": "n1",
            "reason": "FAILED_PRECONDITION",
            "summary": "s",
            "detail": "d",
            "idempotency_key": "k1",
            "stage": "ORIGIN",
            "collapsed_count": 1,
            "target_urn": "yadgar:memory:t",
        }]),
    );
    assert_eq!(counters.of(ATTACHED), 1);
}

/// A notice with no target names no `target_urn`.
#[test]
fn a_notice_with_no_target_names_no_target_urn() {
    let (with, _) = measured(|| async {
        let n = Notice {
            target_urn: String::new(),
            ..the_notice()
        };
        let (q, _) = queue(vec![answers(vec![n])], answers(vec![])).await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            None,
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        find_tasks(state).await
    });
    let entry = &parsed(&with.1)["result"]["_meta"]["io.yadgarhq/notices"][0];
    assert!(entry.get("target_urn").is_none(), "{entry}");
    assert_eq!(entry["idempotency_key"], "k1");
}

/// A tool error carries the notice the same way.
#[test]
fn a_tool_error_carries_the_notice_too() {
    let (with, counters) = measured(|| async {
        let (q, _) = queue(vec![answers(vec![the_notice()])], answers(vec![])).await;
        // `task` is unreachable in the harness: `find_tasks` is a tool error.
        find_tasks(gateway(
            None,
            None,
            Some(Notices::new(q, knobs(250, 5, 30))),
        ))
        .await
    });
    let with = parsed(&with.1);
    assert_eq!(with["result"]["isError"], true, "{with}");
    let content = with["result"]["content"].as_array().expect("content");
    assert_eq!(content.len(), 2, "{with}");
    assert_eq!(content[1]["text"], NOTICE_TEXT);
    assert_eq!(
        with["result"]["_meta"]["io.yadgarhq/notices"][0]["id"],
        "n1"
    );
    assert_eq!(counters.of(ATTACHED), 1);
}

/// With a project resolution, both `_meta` keys are present and the
/// resolution note follows the notice item.
#[test]
fn the_resolution_note_follows_the_notice_items() {
    let (with, _) = measured(|| async {
        let (q, _) = queue(vec![answers(vec![the_notice()])], answers(vec![])).await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            None,
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        let who = Who {
            project: SUBPATH,
            ..CALLER
        };
        call_as(state, who, "find_tasks", json!({})).await
    });
    let with = parsed(&with.1);
    let meta = &with["result"]["_meta"];
    assert!(meta.get("io.yadgarhq/notices").is_some(), "{with}");
    assert!(
        meta.get("io.yadgarhq/projectResolution").is_some(),
        "{with}"
    );
    let content = with["result"]["content"].as_array().expect("content");
    let n = content.len();
    assert_eq!(content[n - 2]["text"], NOTICE_TEXT, "{with}");
    assert_eq!(
        content[n - 1]["text"],
        format!("project claim \"{SUBPATH}\" resolved to \"{PROJECT}\""),
    );
}

/// No notices: the answer is the base's, byte for byte, and nothing counts.
#[test]
fn no_notices_leaves_the_answer_byte_for_byte() {
    let ((base, with), counters) = measured(|| async {
        let base = find_tasks(gateway(Some(task(Duration::ZERO).await), None, None)).await;
        let (q, stub) = queue(vec![], answers(vec![])).await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            None,
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        let with = find_tasks(state).await;
        assert_eq!(stub.deliveries(), 1, "the fetch ran");
        (base, with)
    });
    assert_eq!(with, base);
    assert_eq!(counters.of(ATTACHED), 0);
}

// ── fail open, the bound and the breaker ────────────────────────────────────

/// A `queue` that answers after 1 s, against a 250 ms bound: the answer is
/// unchanged, arrives within 300 ms, and the failure is counted. The same for
/// UNAVAILABLE.
#[test]
fn a_late_or_unavailable_queue_leaves_the_answer_unchanged() {
    let _serial = hold_the_log_line();
    for step in [
        Step {
            delay: Duration::from_secs(1),
            answer: Ok(vec![the_notice()]),
        },
        refuses(tonic::Code::Unavailable),
    ] {
        let ((base, with, took), counters) = measured(|| async {
            let base = find_tasks(gateway(Some(task(Duration::ZERO).await), None, None)).await;
            let (q, stub) = queue(vec![], step).await;
            let state = gateway(
                Some(task(Duration::ZERO).await),
                None,
                Some(Notices::new(q, knobs(250, 5, 30))),
            );
            // Warm the stub's connection, so the bound is what is timed.
            let _ = find_tasks(Arc::clone(&state)).await;
            let started = Instant::now();
            let with = find_tasks(state).await;
            assert_eq!(stub.deliveries(), 2);
            (base, with, started.elapsed())
        });
        assert_eq!(with, base, "unchanged");
        assert!(took < Duration::from_millis(300), "took {took:?}");
        assert_eq!(counters.of(FAILED), 2, "both fetches failed");
        assert_eq!(counters.of(ATTACHED), 0);
    }
}

/// N = 3, T = 30 s, a test clock and a `queue` answering UNAVAILABLE: calls
/// 1-3 fetch, calls 4-10 skip and are counted, every answer is unchanged;
/// after 30 s the next call fetches, and once it succeeds the following call
/// fetches too.
#[test]
fn the_breaker_opens_after_n_failures_for_t_seconds() {
    let _serial = hold_the_log_line();
    let clock = Manual::new();
    let ((), counters) = measured(|| async {
        let base = find_tasks(gateway(Some(task(Duration::ZERO).await), None, None)).await;
        let (q, stub) = queue(vec![], refuses(tonic::Code::Unavailable)).await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            None,
            Some(Notices::new(q, knobs(250, 3, 30)).with_clock(clock.clock())),
        );
        for n in 1..=10 {
            let answer = find_tasks(Arc::clone(&state)).await;
            assert_eq!(answer, base, "call {n} is unchanged");
            assert_eq!(stub.deliveries(), n.min(3), "after call {n}");
        }
        clock.advance(Duration::from_secs(29));
        let _ = find_tasks(Arc::clone(&state)).await;
        assert_eq!(stub.deliveries(), 3, "still open before T");
        clock.advance(Duration::from_secs(1));
        stub.answer_from_now(answers(vec![]));
        let _ = find_tasks(Arc::clone(&state)).await;
        assert_eq!(stub.deliveries(), 4, "after T the next call fetches");
        let _ = find_tasks(Arc::clone(&state)).await;
        assert_eq!(stub.deliveries(), 5, "a success closed it");
    });
    assert_eq!(counters.of(SKIPPED), 8, "calls 4-10 and the one before T");
    assert_eq!(counters.of(FAILED), 3);
}

/// Two failures, a success, two failures: the breaker never opens, because
/// the success reset the count.
#[test]
fn a_success_between_failures_keeps_the_breaker_closed() {
    let _serial = hold_the_log_line();
    let ((), counters) = measured(|| async {
        let unavailable = refuses(tonic::Code::Unavailable);
        let script = vec![
            unavailable.clone(),
            unavailable.clone(),
            answers(vec![]),
            unavailable.clone(),
            unavailable.clone(),
        ];
        let (q, stub) = queue(script, unavailable).await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            None,
            Some(Notices::new(q, knobs(250, 3, 30))),
        );
        for _ in 0..6 {
            let _ = find_tasks(Arc::clone(&state)).await;
        }
        assert_eq!(stub.deliveries(), 6, "no call skipped its fetch");
    });
    assert_eq!(counters.of(SKIPPED), 0);
}

/// A 300 ms tool and a 200 ms `queue` with one notice: the answer carries the
/// notice and arrives within 400 ms, so the fetch ran beside the tool.
#[test]
fn the_fetch_runs_beside_the_tool() {
    let ((with, took), _) = measured(|| async {
        let slow = Step {
            delay: Duration::from_millis(200),
            answer: Ok(vec![the_notice()]),
        };
        let (q, _) = queue(vec![answers(vec![])], slow).await;
        let state = gateway(
            Some(task(Duration::from_millis(300)).await),
            None,
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        // Warm both connections, so the overlap is what is timed.
        let _ = find_tasks(Arc::clone(&state)).await;
        let started = Instant::now();
        let with = find_tasks(state).await;
        (with, started.elapsed())
    });
    let with = parsed(&with.1);
    assert_eq!(
        with["result"]["_meta"]["io.yadgarhq/notices"][0]["id"],
        "n1"
    );
    assert!(took < Duration::from_millis(400), "took {took:?}");
}

// ── what the fetch carries, and where it does not run ───────────────────────

/// `x-yadgar-instance: i1` reaches `DeliverNotices` as `instance_id`, with
/// `max` 5 and the attested user and project; no header, an empty instance.
#[test]
fn the_fetch_carries_the_instance_and_max_five() {
    let ((), _) = measured(|| async {
        let (q, stub) = queue(vec![], answers(vec![])).await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            None,
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        let _ = find_tasks(Arc::clone(&state)).await;
        let anonymous = Who {
            instance: None,
            ..CALLER
        };
        let _ = call_as(state, anonymous, "find_tasks", json!({})).await;
        let seen = stub.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        let first = seen[0].scope.clone().expect("a scope");
        assert_eq!(first.instance_id, "i1");
        assert_eq!(first.user_id, "max");
        assert_eq!(first.project_id, "yadgar:project:acme/demo");
        assert_eq!(seen[0].max, 5);
        assert_eq!(seen[1].scope.clone().expect("a scope").instance_id, "");
        assert_eq!(seen[1].max, 5);
    });
}

/// `tools/list`, a JSON-RPC parse error and an `/admin/*` route fetch
/// nothing.
#[test]
fn tools_list_a_parse_error_and_admin_routes_fetch_nothing() {
    let ((), _) = measured(|| async {
        let (q, stub) = queue(vec![], answers(vec![the_notice()])).await;
        let state = gateway(None, None, Some(Notices::new(q, knobs(250, 5, 30))));
        let list = post()
            .header(headers::METHOD, "tools/list")
            .body(Body::from(envelope("tools/list", json!({}))))
            .expect("request");
        let (status, _) = raw(Arc::clone(&state), list).await;
        assert_eq!(status, StatusCode::OK);
        let broken = post().body(Body::from("{not json")).expect("request");
        let (status, _) = raw(Arc::clone(&state), broken).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        for path in [
            "/admin/list-tags",
            "/admin/create-user",
            "/admin/list-credentials",
        ] {
            let req = axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri(path)
                .header("content-type", "application/json")
                .header("x-yadgar-user", "max")
                .body(Body::from("{}"))
                .expect("request");
            let _ = raw(Arc::clone(&state), req).await;
        }
        assert_eq!(stub.deliveries(), 0);
    });
}

/// A call attestation refuses (no user under trusted headers, or an empty
/// project), or one the D74 limiter throttles, fetches nothing. An empty
/// project also never reaches `SubmitMemory` (#1271).
#[test]
fn a_refused_or_throttled_call_fetches_nothing() {
    let ((), _) = measured(|| async {
        let (q, stub) = queue(vec![], answers(vec![the_notice()])).await;
        let (mem, mem_stub) = memory().await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            Some(mem),
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        let no_user = Who {
            user: None,
            ..CALLER
        };
        let (_, body) = call_as(Arc::clone(&state), no_user, "find_tasks", json!({})).await;
        assert!(parsed(&body).get("error").is_some(), "{body}");
        let no_project = Who {
            project: "",
            ..CALLER
        };
        let args = json!({ "content": "c1", "idempotency_key": "k1" });
        let (_, body) = call_as(Arc::clone(&state), no_project, "create_memory", args).await;
        assert!(parsed(&body).get("error").is_some(), "{body}");
        assert!(
            mem_stub.submits.lock().unwrap().is_empty(),
            "no SubmitMemory"
        );
        assert_eq!(stub.deliveries(), 0, "no refused call fetched");
    });
}

/// One token in the memory write bucket: the second create is a 429, and it
/// fetches nothing.
#[test]
fn a_throttled_call_fetches_nothing() {
    let ((), _) = measured(|| async {
        let (q, stub) = queue(vec![], answers(vec![])).await;
        let (mem, _) = memory().await;
        let state = limited(
            None,
            Some(mem),
            Some(Notices::new(q, knobs(250, 5, 30))),
            "memory.write=1:1",
        );
        let args = json!({ "content": "c1" });
        let (status, _) = call_as(Arc::clone(&state), CALLER, "create_memory", args.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(stub.deliveries(), 1, "the allowed call fetched");
        let (status, body) = call_as(state, CALLER, "create_memory", args).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(stub.deliveries(), 1, "the throttled call fetched nothing");
    });
}

// ── create_memory through the router ────────────────────────────────────────

/// With a queue, `create_memory` reaches `SubmitMemory`, never
/// `CreateMemory`, and answers the job; with none, `CreateMemory` as before.
#[test]
fn create_memory_is_queued_only_where_a_queue_is_configured() {
    let ((), _) = measured(|| async {
        let (q, _) = queue(vec![], answers(vec![])).await;
        let (mem, stub) = memory().await;
        let state = gateway(
            None,
            Some(mem.clone()),
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        let args = json!({ "content": "c1", "idempotency_key": "k1" });
        let (_, body) = call_as(state, CALLER, "create_memory", args.clone()).await;
        assert_eq!(
            parsed(&body)["result"]["structuredContent"],
            json!({ "queued": true, "job_id": "J", "idempotency_key": "k1" }),
            "{body}"
        );
        assert_eq!(stub.submits.lock().unwrap().len(), 1);
        assert_eq!(*stub.creates.lock().unwrap(), 0, "never CreateMemory");

        let (_, _) = call_as(
            gateway(None, Some(mem), None),
            CALLER,
            "create_memory",
            args,
        )
        .await;
        assert_eq!(
            stub.submits.lock().unwrap().len(),
            1,
            "no SubmitMemory without a queue"
        );
        assert_eq!(
            *stub.creates.lock().unwrap(),
            1,
            "CreateMemory without a queue"
        );
    });
}

/// With a queue, `tools/list` describes `create_memory`'s queued answer; with
/// none, the description is the base's.
#[test]
fn tools_list_describes_the_queued_answer_only_with_a_queue() {
    let ((with, without), _) = measured(|| async {
        let (q, _) = queue(vec![], answers(vec![])).await;
        let list = || {
            post()
                .header(headers::METHOD, "tools/list")
                .body(Body::from(envelope("tools/list", json!({}))))
                .expect("request")
        };
        let with = raw(
            gateway(None, None, Some(Notices::new(q, knobs(250, 5, 30)))),
            list(),
        )
        .await;
        let without = raw(gateway(None, None, None), list()).await;
        (with, without)
    });
    let describe = |body: &str| -> String {
        parsed(body)["result"]["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .find(|t| t["name"] == "create_memory")
            .expect("create_memory is listed")["description"]
            .as_str()
            .expect("a description")
            .to_string()
    };
    assert!(
        describe(&with.1).contains("The write is queued"),
        "{}",
        with.1
    );
    assert!(describe(&without.1).contains("The answer carries id, version"));
    assert!(!describe(&without.1).contains("queued"));
}

// ── #1247: no notice text and no memory content in any log or record ────────

/// A `MakeWriter` that keeps every formatted log line for the test to read.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Every D67 record this thread emits, one line each.
#[derive(Clone, Default)]
struct Records(Arc<Mutex<Vec<String>>>);

impl yadgar_telemetry::record::Sink for Records {
    fn write_record(&self, line: &str) -> std::io::Result<()> {
        self.0.lock().expect("record buffer").push(line.to_string());
        Ok(())
    }
}

const SUMMARY_SENTINEL: &str = "notice-summary-sentinel-41ac-never-logged";
const DETAIL_SENTINEL: &str = "notice-detail-sentinel-9b07-never-logged";
const KEY_SENTINEL: &str = "notice-key-sentinel-c2d5-never-logged";
const CONTENT_SENTINEL: &str = "memory-content-sentinel-6f18-never-logged";

/// #1247: on an attach, a failed fetch and a queued create, no log line at
/// any level and no D67 record carries a notice's summary, detail or key, the
/// queue's refusal text, or the memory's content.
#[test]
fn no_notice_text_or_memory_content_reaches_a_log_line_or_record() {
    let _serial = hold_the_log_line();
    crate::test_logs::listen_for_logs();
    let records = Records::default();
    let _sink = yadgar_telemetry::record::set_sink(Arc::new(records.clone()));
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(captured.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();

    let ((), _) = measured(|| async {
        let n = Notice {
            summary: SUMMARY_SENTINEL.into(),
            detail: DETAIL_SENTINEL.into(),
            idempotency_key: KEY_SENTINEL.into(),
            ..the_notice()
        };
        let script = vec![answers(vec![n]), refuses(tonic::Code::PermissionDenied)];
        let (q, stub) = queue(script, answers(vec![])).await;
        let (mem, mem_stub) = memory().await;
        let state = gateway(
            Some(task(Duration::ZERO).await),
            Some(mem),
            Some(Notices::new(q, knobs(250, 5, 30))),
        );
        let (_, body) = find_tasks(Arc::clone(&state)).await;
        assert!(
            body.contains(SUMMARY_SENTINEL),
            "the notice was attached: {body}"
        );
        let _ = find_tasks(Arc::clone(&state)).await;
        let args = json!({ "content": CONTENT_SENTINEL, "idempotency_key": KEY_SENTINEL });
        let (_, body) = call_as(state, CALLER, "create_memory", args).await;
        assert!(body.contains("\"queued\":true"), "{body}");
        assert_eq!(stub.deliveries(), 3);
        assert_eq!(mem_stub.submits.lock().unwrap().len(), 1);
    });

    let logs = String::from_utf8(captured.0.lock().expect("log buffer").clone()).expect("utf8");
    assert!(
        logs.contains("the notice fetch failed") && logs.contains("PermissionDenied"),
        "the failed fetch was logged with its code, so the check saw a real line: {logs}"
    );
    let records = records.0.lock().expect("record buffer").join("\n");
    for tool in ["find_tasks", "create_memory"] {
        assert!(
            records.contains(&format!("\"tool\":\"{tool}\"")),
            "the {tool} record was captured, so the check saw it: {records}"
        );
    }
    for sentinel in [
        SUMMARY_SENTINEL,
        DETAIL_SENTINEL,
        KEY_SENTINEL,
        CONTENT_SENTINEL,
        "queue-refusal-sentinel-3e71-never-logged",
    ] {
        assert!(
            !logs.contains(sentinel),
            "{sentinel} reached a log line: {logs}"
        );
        assert!(
            !records.contains(sentinel),
            "{sentinel} reached a D67 record: {records}"
        );
    }
}
