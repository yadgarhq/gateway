//! The notice attach (queue QU8, ADR-1701 QQ4, ADR-1703 QQ11).
//!
//! Beside every attested `tools/call` the gateway asks `queue` for the
//! caller's pending notices with `DeliverNotices` (the attested `Scope`, `max`
//! [`MAX`]) and appends each to the tool answer, success or tool error. A
//! notice is acknowledged when it is attached: `queue-db` deletes it in the
//! same transaction that answers, so it is delivered at most once.
//!
//! **OPTIONAL** (ADR-1851 step 1). A deployment with no `QUEUE_HOST` has no
//! [`Notices`]; then nothing is fetched and every answer is the base's, byte
//! for byte.
//!
//! **FAIL OPEN.** A failed or late fetch leaves the answer unchanged, writes
//! one WARN line naming the gRPC code only, and adds 1 to [`FETCH_FAILED`].
//! The fetch is bounded by `queue.noticeTimeoutMilliseconds`, not by the 16 s
//! upstream default, because it runs on every call. After N consecutive
//! failures the [`Breaker`] skips the fetch for T seconds, and each skip adds
//! 1 to [`FETCH_SKIPPED`].
//!
//! **NO NOTICE TEXT IN ANY LOG LINE, METRIC LABEL OR SPAN** (#1247). A
//! notice's summary, detail and key reach the caller's answer and nothing
//! else. The counters carry no label at all.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::breaker::Breaker;
use crate::mcp::meta_keys;
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::queue::v1::{Notice, NoticeStage};
use crate::pb::yadgar::queueapi::v1::queue_service_client::QueueServiceClient;
use crate::pb::yadgar::queueapi::v1::DeliverNoticesRequest;
use crate::upstream::QueueUpstream;

/// How many notices one call asks for: the plan's `max` 5. `queue` admits
/// 1..=20; five text items is as many as one answer should carry.
pub const MAX: u32 = 5; // ADR-0569-EXCEPTION(CB): the plan's contract value for DeliverNotices.max, not a tuning knob.

/// Each notice attached to an answer (ADR-1701: "a counter records each
/// attach").
pub const ATTACHED: &str = "yadgar_gateway_notices_attached_total";
/// Each fetch that failed or ran past its bound.
pub const FETCH_FAILED: &str = "yadgar_gateway_notice_fetch_failed_total";
/// Each call whose fetch the open breaker skipped.
pub const FETCH_SKIPPED: &str = "yadgar_gateway_notice_fetch_skipped_total";

/// The three notice knobs, as the deployment set them (ADR-0569: no
/// compiled-in fallback; an unset or out-of-range value refuses the boot and
/// names the variable and its chart key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Knobs {
    /// `QUEUE_NOTICE_TIMEOUT_MILLISECONDS`, 50..=1000.
    pub timeout: Duration,
    /// `QUEUE_NOTICE_BREAKER_FAILURES`, 1..=100.
    pub failures: u32,
    /// `QUEUE_NOTICE_BREAKER_SECONDS`, 1..=600.
    pub open_for: Duration,
}

/// Each knob: its variable, its chart key, and the schema's bounds.
const TIMEOUT: (&str, &str, u64, u64) = (
    "QUEUE_NOTICE_TIMEOUT_MILLISECONDS",
    "queue.noticeTimeoutMilliseconds",
    50,
    1000,
); // ADR-0569-EXCEPTION(CB): the schema's own bounds, restated so the binary refuses what the chart refuses.
const FAILURES: (&str, &str, u64, u64) = (
    "QUEUE_NOTICE_BREAKER_FAILURES",
    "queue.noticeBreakerFailures",
    1,
    100,
); // ADR-0569-EXCEPTION(CB): the schema's own bounds.
const OPEN_FOR: (&str, &str, u64, u64) = (
    "QUEUE_NOTICE_BREAKER_SECONDS",
    "queue.noticeBreakerSeconds",
    1,
    600,
); // ADR-0569-EXCEPTION(CB): the schema's own bounds.

impl Knobs {
    /// Read the three knobs through `lookup` (the environment, in a
    /// deployment).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let read = |(var, key, min, max): (&str, &str, u64, u64)| -> Result<u64, String> {
            let Some(raw) = lookup(var).filter(|v| !v.is_empty()) else {
                return Err(format!(
                    "{var} is not set. It has no compiled-in default (ADR-0569); set the \
                     chart's {key}"
                ));
            };
            match raw.trim().parse::<u64>() {
                Ok(n) if (min..=max).contains(&n) => Ok(n),
                _ => Err(format!(
                    "{var} is {raw:?}, not a whole number in {min}..={max}; set the chart's {key}"
                )),
            }
        };
        Ok(Self {
            timeout: Duration::from_millis(read(TIMEOUT)?),
            failures: read(FAILURES)? as u32,
            open_for: Duration::from_secs(read(OPEN_FOR)?),
        })
    }
}

/// Where the breaker reads the time. `Instant::now` in a deployment; a test
/// passes its own, so the breaker's T passes without a timer.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// The notice hop as one deployment configured it.
pub struct Notices {
    queue: QueueUpstream,
    /// `queue.noticeTimeoutMilliseconds`.
    timeout: Duration,
    breaker: Mutex<Breaker>,
    clock: Clock,
}

impl Notices {
    /// The hop over `queue`: each fetch bounded by the knob's timeout, and a
    /// breaker that opens after its failures for its seconds.
    pub fn new(queue: QueueUpstream, knobs: Knobs) -> Self {
        Self {
            queue,
            timeout: knobs.timeout,
            breaker: Mutex::new(Breaker::new(knobs.failures, knobs.open_for)),
            clock: Arc::new(Instant::now),
        }
    }

    /// The same hop, with the breaker reading `clock`.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    fn breaker(&self) -> std::sync::MutexGuard<'_, Breaker> {
        // A poisoned lock means a panic while it was held; the state is two
        // integers and an instant, so it is still usable.
        self.breaker.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The caller's pending notices, or none: on a skip, a failure or a late
    /// answer the list is empty and the answer goes out unchanged.
    pub async fn fetch(&self, scope: &Scope) -> Vec<Notice> {
        if !self.breaker().allows((self.clock)()) {
            metrics::counter!(FETCH_SKIPPED).increment(1);
            return Vec::new();
        }
        let mut request = tonic::Request::new(DeliverNoticesRequest {
            scope: Some(scope.clone()),
            max: MAX,
        });
        // SENT as `grpc-timeout` (ADR-1019), and enforced here as well, so a
        // `queue` that ignores the header still cannot hold the answer.
        request.set_timeout(self.timeout);
        let mut client = QueueServiceClient::new(crate::upstream::request_id::carrying(
            self.queue.channel(),
            &scope.request_id,
        ));
        let answered = tokio::time::timeout(self.timeout, client.deliver_notices(request)).await;
        match answered {
            Ok(Ok(response)) => {
                self.breaker().succeeded();
                response.into_inner().notices
            }
            Ok(Err(status)) => {
                self.failed(&format!("{:?}", status.code()));
                Vec::new()
            }
            Err(_) => {
                self.failed("late");
                Vec::new()
            }
        }
    }

    /// Count and log one failed fetch. `why` is a gRPC code name or `late`:
    /// never the status message, which could carry a caller name, and never
    /// the scope.
    fn failed(&self, why: &str) {
        self.breaker().failed((self.clock)());
        metrics::counter!(FETCH_FAILED).increment(1);
        // A PermissionDenied here is a wiring fault (the gateway's client
        // certificate is not the caller queue admits), never a project
        // refusal (ADR-1769).
        tracing::warn!(
            code = why,
            "the notice fetch failed; the answer goes out without notices (fail open)"
        );
    }
}

/// The notices for one attested call: [`Notices::fetch`] where the deployment
/// configured a queue, none where it did not.
pub async fn fetched(notices: Option<&Notices>, scope: &Scope) -> Vec<Notice> {
    match notices {
        Some(n) => n.fetch(scope).await,
        None => Vec::new(),
    }
}

/// How a notice's stage reads: the enum name without its prefix.
fn stage(value: i32) -> &'static str {
    match NoticeStage::try_from(value) {
        Ok(NoticeStage::Origin) => "ORIGIN",
        Ok(NoticeStage::Project) => "PROJECT",
        _ => "UNSPECIFIED",
    }
}

/// One notice under `_meta`: every field a caller needs to act on it, and
/// `target_urn` only when the owner named a record.
fn view(n: &Notice) -> Value {
    let mut out = json!({
        "id": n.id,
        "reason": n.reason,
        "summary": n.summary,
        "detail": n.detail,
        "idempotency_key": n.idempotency_key,
        "stage": stage(n.stage),
        "collapsed_count": n.collapsed_count,
    });
    if !n.target_urn.is_empty() {
        out["target_urn"] = json!(n.target_urn);
    }
    out
}

/// The text item a model reads for one notice.
fn line(n: &Notice) -> String {
    format!(
        "notice {}: {} (key {}) \u{2014} {}",
        n.reason, n.summary, n.idempotency_key, n.detail
    )
}

/// Attach `notices` to a `tools/call` answer, as
/// [`super::with_resolution`] attaches its note: one text item APPENDED to
/// `result.content` per notice, and the array under
/// `result._meta["io.yadgarhq/notices"]`, merged into any `_meta` already
/// there. Existing items are never touched. No notices returns `payload`
/// untouched, so a call with nothing pending changes no byte of the answer.
pub fn with_notices(mut payload: Value, notices: &[Notice]) -> Value {
    if notices.is_empty() {
        return payload;
    }
    let Some(result) = payload.get_mut("result").and_then(Value::as_object_mut) else {
        return payload;
    };
    if let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) {
        for n in notices {
            content.push(json!({ "type": "text", "text": line(n) }));
        }
    }
    let meta = result.entry("_meta").or_insert_with(|| json!({}));
    if let Some(meta) = meta.as_object_mut() {
        let list: Vec<Value> = notices.iter().map(view).collect();
        meta.insert(meta_keys::NOTICES.to_string(), Value::Array(list));
    }
    metrics::counter!(ATTACHED).increment(notices.len() as u64);
    payload
}

#[cfg(test)]
mod tests;
