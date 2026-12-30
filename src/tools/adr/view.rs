//! The answers the adr tools give.
//!
//! Built by hand rather than serialised from the generated types, for
//! [`super::super::TaskView`]'s reason: the generated structs carry wire shapes
//! (`Option` around every message, enums as `i32`, the digest as raw bytes).
//!
//! **NO HANDLE** (D77): every answer is the whole answer. `find_adrs` rows
//! carry no prose: use `read_adr`.

use serde_json::{json, Value};

use super::super::Output;
use crate::pb::yadgar::adr::v1::{Adr, AdrStatus, AdrSummary};
use crate::pb::yadgar::adrapi::v1::{CreateAdrResponse, FindAdrsResponse, TransitionAdrResponse};
use crate::pb::yadgar::common::v1::{Meta, Visibility};

/// A status's own name, lowercased, its prefix stripped.
fn status(status: i32) -> String {
    AdrStatus::try_from(status)
        .map(|s| {
            s.as_str_name()
                .trim_start_matches("ADR_STATUS_")
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|_| "unspecified".into())
}

/// A visibility's own name, lowercased, its prefix stripped.
fn visibility(visibility: i32) -> String {
    Visibility::try_from(visibility)
        .map(|v| {
            v.as_str_name()
                .trim_start_matches("VISIBILITY_")
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|_| "unspecified".into())
}

/// Raw digest bytes as lowercase hex, what `sha256sum` prints.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The id, version and project of a write.
fn written(meta: &Meta) -> Value {
    json!({ "id": meta.id, "version": meta.version, "project_id": meta.project_id })
}

/// `create_adr`: the write, the number assigned, and the numbers superseded now.
pub(super) fn created(resp: CreateAdrResponse) -> Output {
    let mut content = written(&resp.meta.unwrap_or_default());
    content["number"] = resp.number.into();
    content["superseded_numbers"] = resp.superseded_numbers.into();
    Output { content, rows: 1 }
}

/// `edit_adr`: the write.
pub(super) fn edited(meta: Meta) -> Output {
    Output {
        content: written(&meta),
        rows: 1,
    }
}

/// `transition_adr`: the write, the status before it, and the numbers
/// superseded by it.
pub(super) fn moved(resp: TransitionAdrResponse) -> Output {
    let mut content = written(&resp.meta.unwrap_or_default());
    content["from"] = status(resp.from).into();
    content["superseded_numbers"] = resp.superseded_numbers.into();
    Output { content, rows: 1 }
}

/// `read_adr`: the whole record.
pub(super) fn read(adr: Adr) -> Output {
    let meta = adr.meta.unwrap_or_default();
    Output {
        content: json!({
            "id": meta.id,
            "version": meta.version,
            "project_id": meta.project_id,
            "visibility": visibility(meta.visibility),
            "number": adr.number,
            "title": adr.title,
            "status": status(adr.status),
            "decided_on": adr.decided_on,
            "context": adr.context,
            "decision": adr.decision,
            "rationale": adr.rationale,
            "alternatives_rejected": adr.alternatives_rejected,
            "consequences": adr.consequences,
            "revisit_trigger": adr.revisit_trigger,
            "subsystem": adr.subsystem,
            "supersedes": adr.supersedes,
            "superseded_by": adr.superseded_by,
            "legacy_supersedes": adr.legacy_supersedes,
            "fields_sha256": hex(&adr.fields_sha256),
        }),
        rows: 1,
    }
}

fn summary(s: AdrSummary) -> Value {
    json!({
        "id": s.id,
        "version": s.version,
        "number": s.number,
        "title": s.title,
        "status": status(s.status),
        "decided_on": s.decided_on,
        "subsystem": s.subsystem,
        "supersedes_numbers": s.supersedes_numbers,
        "superseded_by_numbers": s.superseded_by_numbers,
        "legacy_supersedes": s.legacy_supersedes,
    })
}

/// `find_adrs`: the summaries, then the next page token when there is one.
pub(super) fn found(resp: FindAdrsResponse) -> Output {
    let rows = resp.adrs.len() as u32;
    let adrs: Vec<Value> = resp.adrs.into_iter().map(summary).collect();
    let mut content = json!({ "adrs": adrs });
    if !resp.next_page_token.is_empty() {
        content["next_page_token"] = resp.next_page_token.into();
    }
    Output { content, rows }
}
