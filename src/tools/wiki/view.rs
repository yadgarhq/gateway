//! A wiki page as a CLIENT sees it, and the answers the wiki tools give.
//!
//! Built by hand rather than serialised from the generated types, for the
//! memory view's reason: the generated structs carry wire shapes. Tags are
//! names where the module sent `tag_rows`, by `super::super::tags`.
//!
//! **A READ CARRIES THE WHOLE BODY** (W6): the engine's 8,192-byte cap (task
//! 1069) is not copied. A read with `anchor` carries that section only: its
//! id, version, anchor, heading path and content, and no page field `wiki`
//! did not send (W13). **A LISTING NEVER CARRIES CONTENT**: use
//! `read_wiki_page`. `warnings` (ADR-1679's `LARGE_PAGE:`, ADR-1800's
//! `TAG_NAMES_UNAVAILABLE:`) is passed through whenever the module sent any.

use serde_json::{json, Map, Value};

use super::super::tags::{resolved, time, visibility, warned, Names};
use super::super::Output;
use crate::pb::yadgar::common::v1::Meta;
use crate::pb::yadgar::tag::v1::ResolvedTag;
use crate::pb::yadgar::wiki::v1::{WikiPage, WikiPageSummary, WikiPageVersionSummary};
use crate::pb::yadgar::wikiapi::v1::{
    BatchReadWikiPagesResponse, FindWikiPagesResponse, ListWikiPageVersionsResponse,
    ReadWikiPageResponse,
};

/// A queued create's answer (queue QU12, ADR-1701): the job id `wiki`
/// returned, the key the write was queued under (the correlator a later notice
/// names) and `warnings` when `wiki` sent any (ADR-1679's `LARGE_PAGE:`).
pub(super) fn queued(job_id: &str, key: &str, warnings: Vec<String>) -> Output {
    Output {
        content: warned(
            json!({ "queued": true, "job_id": job_id, "idempotency_key": key }),
            warnings,
        ),
        rows: 1,
    }
}

/// An edit's answer: the page's id, version and project, each tag as the
/// module resolved it, and `warnings` when the module sent any.
pub(super) fn written(meta: Meta, tags: &[ResolvedTag], warnings: Vec<String>) -> Output {
    Output {
        content: warned(
            json!({
                "id": meta.id,
                "version": meta.version,
                "project_id": meta.project_id,
                "tags": resolved(tags),
            }),
            warnings,
        ),
        rows: 1,
    }
}

/// One page, every field the tools expose, the body untruncated.
fn page(p: WikiPage, names: &Names) -> Value {
    let meta = p.meta.unwrap_or_default();
    let mut out = Map::new();
    out.insert("id".into(), meta.id.into());
    out.insert("version".into(), meta.version.into());
    out.insert("project_id".into(), meta.project_id.into());
    out.insert("visibility".into(), visibility(meta.visibility).into());
    if !meta.team_id.is_empty() {
        out.insert("team_id".into(), meta.team_id.into());
    }
    out.insert("name".into(), p.name.into());
    out.insert("title".into(), p.title.into());
    out.insert("category".into(), p.category.into());
    out.insert("content".into(), p.content.into());
    out.insert("tags".into(), names.names(&p.tags).into());
    out.insert("links".into(), p.links.into());
    out.insert("created_at".into(), time(meta.created_at));
    out.insert("updated_at".into(), time(meta.updated_at));
    Value::Object(out)
}

/// `read_wiki_page` with one `id`. With `anchor`, `wiki` answers `section`
/// alone (wiki W10), and the answer is that section (wiki W13).
pub(super) fn one(resp: ReadWikiPageResponse) -> Output {
    if let Some(section) = resp.section {
        return Output {
            content: warned(
                json!({
                    "id": section.id,
                    "version": section.version,
                    "anchor": section.anchor,
                    "heading_path": section.heading_path,
                    "content": section.content,
                }),
                resp.warnings,
            ),
            rows: 1,
        };
    }
    let names = Names::of(resp.tag_rows);
    let content = resp.page.map_or(json!({}), |p| page(p, &names));
    Output {
        content: warned(content, resp.warnings),
        rows: 1,
    }
}

/// `read_wiki_page` with `ids`. Sparse and unordered, as the module sends it.
pub(super) fn many(resp: BatchReadWikiPagesResponse) -> Output {
    let names = Names::of(resp.tag_rows);
    let rows = resp.pages.len() as u32;
    let pages: Vec<Value> = resp.pages.into_iter().map(|p| page(p, &names)).collect();
    Output {
        content: warned(json!({ "pages": pages }), resp.warnings),
        rows,
    }
}

/// One `find_wiki_pages` row: no `content`, which a listing never carries.
fn summary(s: WikiPageSummary, names: &Names) -> Value {
    json!({
        "id": s.id,
        "version": s.version,
        "name": s.name,
        "title": s.title,
        "category": s.category,
        "tags": names.names(&s.tags),
        "visibility": visibility(s.visibility),
        "content_bytes": s.content_bytes,
        "updated_at": time(s.updated_at),
    })
}

/// `find_wiki_pages`' answer, with the scope's project (as `find_memories`).
pub(super) fn found(resp: FindWikiPagesResponse, project_id: &str) -> Output {
    let names = Names::of(resp.tag_rows);
    let rows = resp.pages.len() as u32;
    let pages: Vec<Value> = resp.pages.into_iter().map(|s| summary(s, &names)).collect();
    Output {
        content: warned(
            json!({
                "project_id": project_id,
                "pages": pages,
                "next_page_token": resp.next_page_token,
            }),
            resp.warnings,
        ),
        rows,
    }
}

fn version(v: WikiPageVersionSummary) -> Value {
    json!({
        "version": v.version,
        "title": v.title,
        "updated_by": v.updated_by,
        "created_at": time(v.created_at),
        "content_bytes": v.content_bytes,
    })
}

/// `find_wiki_page_versions`' answer: the page id and its versions, newest
/// first, as the module sends them.
pub(super) fn versions(resp: ListWikiPageVersionsResponse, id: &str) -> Output {
    let rows = resp.versions.len() as u32;
    let versions: Vec<Value> = resp.versions.into_iter().map(version).collect();
    Output {
        content: json!({
            "id": id,
            "versions": versions,
            "next_page_token": resp.next_page_token,
        }),
        rows,
    }
}
