//! The answers the block tools give.
//!
//! Built by hand rather than serialised from the generated types, for
//! [`super::super::TaskView`]'s reason: the generated structs carry wire shapes
//! (`Option` around every message, enums as `i32`).
//!
//! **NO HANDLE** (D77): every answer is the whole answer, never a handle to a
//! cached one. `find_blocks` rows carry no content: use `read_blocks`.

use serde_json::{json, Value};

use super::super::Output;
use crate::pb::yadgar::block::v1::{Block, BlockSummary};
use crate::pb::yadgar::blockapi::v1::{FindBlocksResponse, ReadBlocksResponse};
use crate::pb::yadgar::common::v1::{Level, Meta};

/// A level's own name, lowercased, its prefix stripped.
fn level(level: i32) -> String {
    Level::try_from(level)
        .map(|l| {
            l.as_str_name()
                .trim_start_matches("LEVEL_")
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|_| "unspecified".into())
}

/// A write's answer: the block's id, version and project.
pub(super) fn written(meta: Meta) -> Output {
    Output {
        content: json!({ "id": meta.id, "version": meta.version, "project_id": meta.project_id }),
        rows: 1,
    }
}

fn block(b: Block) -> Value {
    let meta = b.meta.unwrap_or_default();
    json!({
        "name": b.name,
        "level": level(b.level),
        "content": b.content,
        "id": meta.id,
        "version": meta.version,
    })
}

/// `read_blocks`: each block whole, in the module's order, then each
/// ambiguous name with the teams that define it.
pub(super) fn read(resp: ReadBlocksResponse) -> Output {
    let rows = resp.blocks.len() as u32;
    let blocks: Vec<Value> = resp.blocks.into_iter().map(block).collect();
    let ambiguous: Vec<Value> = resp
        .ambiguous
        .into_iter()
        .map(|a| json!({ "name": a.name, "team_ids": a.team_ids }))
        .collect();
    Output {
        content: json!({ "blocks": blocks, "ambiguous": ambiguous }),
        rows,
    }
}

fn summary(s: BlockSummary) -> Value {
    json!({
        "id": s.id,
        "version": s.version,
        "name": s.name,
        "level": level(s.level),
        "project": s.project,
        "byte_cap": s.byte_cap,
        "content_bytes": s.content_bytes,
        "shadowed": s.shadowed,
    })
}

/// `find_blocks`: the summaries, then the next page token when there is one.
pub(super) fn found(resp: FindBlocksResponse) -> Output {
    let rows = resp.blocks.len() as u32;
    let blocks: Vec<Value> = resp.blocks.into_iter().map(summary).collect();
    let mut content = json!({ "blocks": blocks });
    if !resp.next_page_token.is_empty() {
        content["next_page_token"] = resp.next_page_token.into();
    }
    Output { content, rows }
}
