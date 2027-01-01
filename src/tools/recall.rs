//! The `recall` tool (recall R5, D77): one query over every retrieval
//! provider, through `recall`'s `RecallService`, answered in D77's compact
//! form with a handle; `recall(handle=...)` answers the full form.
//!
//! **SHAPING HAPPENS HERE** (D77): `recall` answers a whole `RecallResponse`,
//! and this gateway sends the caller `{handle, results: [{n, content, tags}]}`
//! and keeps the whole answer behind the handle ([`super::handle`]).
//!
//! **ONE PIPELINE, NO `profile` OR `mode`** (ADR-1666): either is an unknown
//! property, refused before any call.
//!
//! **ONE DEADLINE FOR THE WHOLE CALL** (ADR-1019, ADR-1667): the chart's
//! `recall.requestTimeoutSeconds` bounds the `Recall` RPC, through
//! [`super::bounded`], which sends it as `grpc-timeout`, and the handle write
//! after it runs under what is left of the SAME deadline. A write that fails or
//! is still running when it passes answers the full form inline with
//! `no_handle: "cache_unavailable"`; the call does not fail.
//!
//! **A HANDLE NEVER ENTERS A LOG OR A METRIC** (D77): nothing here logs, no
//! error text carries a handle, and the handle is in no label.
//!
//! **OPTIONAL** (ADR-1851 step 1): a deployment with no `RECALL_HOST` offers no
//! `recall` (`super::offered`), and a call of it is the unknown-tool error.

use prost::Message as _;
use serde_json::{json, Map, Value};

use super::fields::{only, present, strings};
use super::handle::{self, Handles};
use super::tags::Names;
use super::{bounded, Output, ToolError};
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::recall::v1::recall_service_client::RecallServiceClient;
use crate::pb::yadgar::recall::v1::{RecallRequest, RecallResponse};
use crate::upstream::RecallUpstream;

/// The one name.
pub const RECALL: &str = "recall";

/// The most code points a query may hold (`RecallRequest.query`: "at most
/// 4,096 bytes"; `recall` refuses a longer one by bytes).
const QUERY_MAX: usize = 4096;

/// The range `limit` takes (`RecallRequest.limit`: "above 50 means 50").
const LIMIT_MIN: u64 = 1;
const LIMIT_MAX: u64 = 50;

/// What every unusable handle answers, whichever case it was: another user's,
/// expired, evicted, or never issued (D77: no existence oracle; ADR-1667).
const GONE: &str = "the handle is expired or evicted; run the query again";

/// What an expansion answers when the cache itself cannot be read. It names
/// the cache, never the handle, so it is no oracle either.
const UNREADABLE: &str = "the handle cache cannot be read now; run the query again";

const DESCRIPTION: &str = "Search everything you can read in the retrieval providers \
     (memories, and wiki pages where the wiki is registered) with one query, ranked. Give \
     exactly one of query and handle. A query answers a compact form: handle, and results, \
     each n, content (a snippet) and tags. recall(handle=...) answers the full form behind \
     that handle while it lives (one hour unless the deployment set less): each result's \
     content, tags, score, provider and urn. The full form holds what the providers returned \
     (content, tags, scores and URNs) and no other record field; a record's other fields are \
     read by its URN with its own read tool. An answer may carry degraded (providers that \
     failed), reranked: false (the order is each provider's own) and no_handle (too_large or \
     cache_unavailable: no handle was kept, and cache_unavailable answers the full form at \
     once). A handle that is expired, evicted or not yours is refused: run the query again.";

/// A configured recall hop: the upstream and the handle cache.
pub struct Recall {
    pub upstream: RecallUpstream,
    pub handles: Handles,
}

/// The catalogue entry: title, description and `inputSchema`. No top-level
/// `oneOf`: "exactly one of query and handle" is stated in the description
/// and enforced by [`call`], because some clients refuse a combinator at the
/// top of a tool schema.
pub(super) fn definition() -> (&'static str, &'static str, Value) {
    (
        "Recall memories and wiki pages",
        DESCRIPTION,
        json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "maxLength": QUERY_MAX,
                    "description": "What to search for. Not with handle",
                },
                "limit": {
                    "type": "integer",
                    "minimum": LIMIT_MIN,
                    "maximum": LIMIT_MAX,
                    "description": "Most results; omit for recall's default. With query only",
                },
                "tags": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Only records carrying these tag names. With query only",
                },
                "handle": {
                    "type": "string",
                    "description": "A handle a query answered: answers its full form. Not \
                                    with query",
                },
            },
            "additionalProperties": false,
        }),
    )
}

/// What a call asks for.
enum Ask {
    Query {
        query: String,
        limit: i32,
        tags: Vec<String>,
    },
    Expand(String),
}

fn ask(args: &Value) -> Result<Ask, ToolError> {
    let fields = only(args, &["query", "limit", "tags", "handle"])?;
    match (present(fields, "query"), present(fields, "handle")) {
        (Some(_), Some(_)) => Err(ToolError::Invalid(
            "give exactly one of `query` and `handle`, not both".into(),
        )),
        (None, None) => Err(ToolError::Invalid(
            "give exactly one of `query` and `handle`".into(),
        )),
        (None, Some(handle)) => {
            if present(fields, "limit").is_some() || present(fields, "tags").is_some() {
                return Err(ToolError::Invalid(
                    "`limit` and `tags` go with `query`, not with `handle`".into(),
                ));
            }
            let handle = handle
                .as_str()
                .ok_or_else(|| ToolError::Invalid("`handle` must be a string".into()))?;
            Ok(Ask::Expand(handle.to_string()))
        }
        (Some(query), None) => {
            let query = query
                .as_str()
                .ok_or_else(|| ToolError::Invalid("`query` must be a string".into()))?;
            if query.chars().count() > QUERY_MAX {
                return Err(ToolError::Invalid(format!(
                    "`query` holds more than {QUERY_MAX} characters"
                )));
            }
            Ok(Ask::Query {
                query: query.to_string(),
                limit: limit(fields)?,
                tags: strings(fields, "tags")?,
            })
        }
    }
}

/// `limit`, or 0 when absent, which `recall` reads as its default
/// (ADR-0569: no default here).
fn limit(fields: &Map<String, Value>) -> Result<i32, ToolError> {
    let Some(value) = present(fields, "limit") else {
        return Ok(0);
    };
    value
        .as_u64()
        .filter(|n| (LIMIT_MIN..=LIMIT_MAX).contains(n))
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| {
            ToolError::Invalid(format!(
                "`limit` must be a whole number from {LIMIT_MIN} to {LIMIT_MAX}"
            ))
        })
}

/// Call the `recall` tool. Every argument check runs before any call, so a
/// refused call reaches neither `recall` nor the cache. The scope is the
/// attested one, forwarded unchanged; its `user_id` keys the handle.
pub(super) async fn call(hop: &Recall, scope: Scope, args: &Value) -> Result<Output, ToolError> {
    let ask = ask(args)?;
    let deadline = yadgar_dial::Deadline::after(hop.upstream.timeout());
    match ask {
        Ask::Expand(h) => expand(hop, &scope.user_id, &h, deadline).await,
        Ask::Query { query, limit, tags } => {
            let who = (scope.request_id.clone(), RECALL);
            let user_id = scope.user_id.clone();
            let mut client = RecallServiceClient::new(crate::upstream::request_id::carrying(
                hop.upstream.channel(),
                &scope.request_id,
            ));
            let request = RecallRequest {
                scope: Some(scope),
                query,
                limit,
                providers: vec![],
                require_tags: tags,
                exclude_urns: vec![],
            };
            let answer = bounded(&hop.upstream, deadline, &who, request, |r| client.recall(r))
                .await?
                .into_inner();
            Ok(kept(&hop.handles, &user_id, answer, deadline).await)
        }
    }
}

/// Keep `answer` behind a fresh handle and answer the compact form, or say
/// why no handle was kept.
async fn kept(
    handles: &Handles,
    user_id: &str,
    answer: RecallResponse,
    deadline: yadgar_dial::Deadline,
) -> Output {
    let encoded = answer.encode_to_vec();
    if encoded.len() > handles.max_bytes() {
        return shaped(answer, Form::Compact, Kept::TooLarge);
    }
    let written = match handle::mint() {
        Ok(h) => {
            let left = deadline.remaining().unwrap_or_default();
            let put = handles
                .store()
                .put(handle::key(user_id, &h), encoded, handles.ttl());
            match tokio::time::timeout(left, put).await {
                Ok(Ok(())) => Some(h),
                Ok(Err(_)) | Err(_) => None,
            }
        }
        Err(_) => None,
    };
    match written {
        Some(h) => shaped(answer, Form::Compact, Kept::Handle(h)),
        None => shaped(answer, Form::Full, Kept::Unavailable),
    }
}

async fn expand(
    hop: &Recall,
    user_id: &str,
    h: &str,
    deadline: yadgar_dial::Deadline,
) -> Result<Output, ToolError> {
    if !handle::well_formed(h) {
        return Err(ToolError::Invalid(GONE.into()));
    }
    let left = deadline.remaining().unwrap_or_default();
    let read = hop.handles.store().get(handle::key(user_id, h));
    let bytes = match tokio::time::timeout(left, read).await {
        Ok(Ok(Some(bytes))) => bytes,
        Ok(Ok(None)) => return Err(ToolError::Invalid(GONE.into())),
        Ok(Err(_)) | Err(_) => return Err(ToolError::Invalid(UNREADABLE.into())),
    };
    // An entry that does not decode was not written by this gateway's
    // `kept`; it is answered as no entry at all.
    let answer =
        RecallResponse::decode(bytes.as_slice()).map_err(|_| ToolError::Invalid(GONE.into()))?;
    Ok(shaped(answer, Form::Full, Kept::Expanded))
}

#[derive(Clone, Copy)]
enum Form {
    /// `{n, content, tags}` per result (D77).
    Compact,
    /// Those plus `score`, `provider` and `urn` (ADR-1667, RQ19).
    Full,
}

/// What became of the handle, and so which top-level key the answer carries.
enum Kept {
    Handle(String),
    TooLarge,
    Unavailable,
    /// An expansion: no handle key at all.
    Expanded,
}

fn shaped(answer: RecallResponse, form: Form, kept: Kept) -> Output {
    let names = Names::of(answer.tag_rows);
    let rows = u32::try_from(answer.hits.len()).unwrap_or(u32::MAX);
    let results: Vec<Value> = answer
        .hits
        .into_iter()
        .enumerate()
        .map(|(i, hit)| {
            let mut row = json!({
                "n": i + 1,
                "content": hit.snippet,
                "tags": names.names(&hit.tags),
            });
            if let Form::Full = form {
                row["urn"] = hit.urn.into();
                row["score"] = hit.score.into();
                row["provider"] = hit.provider.into();
            }
            row
        })
        .collect();
    let mut content = json!({ "results": results });
    match kept {
        Kept::Handle(h) => content["handle"] = h.into(),
        Kept::TooLarge => content["no_handle"] = "too_large".into(),
        Kept::Unavailable => content["no_handle"] = "cache_unavailable".into(),
        Kept::Expanded => {}
    }
    if !answer.degraded_providers.is_empty() {
        content["degraded"] = answer.degraded_providers.into();
    }
    if !answer.reranked {
        content["reranked"] = false.into();
    }
    Output {
        content: super::tags::warned(content, answer.warnings),
        rows,
    }
}
