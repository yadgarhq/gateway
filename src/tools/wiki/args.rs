//! The requests the wiki tools build from a caller's arguments.
//!
//! Pure functions, so the request BUILT is what a test can pin. Every refusal
//! here is a [`ToolError::Invalid`], and it comes before any upstream call.
//! The readers are the ones the memory tools use (`super::super::fields`), so
//! an unknown argument is refused, not ignored.

use prost_types::FieldMask;
use serde_json::Value;

use super::super::change::{body_digest, body_patch};
use super::super::fields::{
    expect_version, idempotency, only, optional_string, page_size, present, required_string,
    string, strings, visibility,
};
use super::super::ToolError;
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::wikiapi::v1::{
    BatchReadWikiPagesRequest, BodyPatch, CreateWikiPageRequest, EditWikiPageRequest,
    FindWikiPagesRequest, ListWikiPageVersionsRequest, ReadWikiPageRequest, RemoveWikiPageRequest,
    SubmitWikiPageRequest,
};

/// The most ids one `read_wiki_page` may name: `BatchReadWikiPagesRequest.ids`
/// says "at most 500", and wiki-db refuses more. Refused here first, so a
/// caller learns it before any upstream is called.
pub(super) const BATCH_MAX: usize = 500;

/// The fields `edit_wiki_page` may name, in the order the mask lists them.
/// They are the paths `EditWikiPageRequest.update_mask` allows.
pub(super) const EDITABLE: [&str; 7] = [
    "name", "title", "content", "category", "tags", "links", "patch",
];

/// The page fields a create and an edit share, as strings.
const TEXT: [&str; 4] = ["name", "title", "content", "category"];

/// `create_wiki_page`'s request. `mint` is called only when the caller sent
/// no key. No `visibility` sends `VISIBILITY_UNSPECIFIED`, and wiki-db applies
/// the default (ADR-1672).
pub(super) fn create(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<CreateWikiPageRequest, ToolError> {
    let fields = only(
        args,
        &[
            "name",
            "title",
            "content",
            "category",
            "tags",
            "links",
            "visibility",
            "team_id",
            "idempotency_key",
        ],
    )?;
    Ok(CreateWikiPageRequest {
        idempotency: idempotency(fields, mint)?,
        scope: Some(scope),
        name: optional_string(fields, "name")?.unwrap_or_default(),
        title: required_string(fields, "title")?,
        content: required_string(fields, "content")?,
        category: optional_string(fields, "category")?.unwrap_or_default(),
        tags: strings(fields, "tags")?,
        links: strings(fields, "links")?,
        visibility: visibility(fields)? as i32,
        team_id: optional_string(fields, "team_id")?.unwrap_or_default(),
    })
}

/// The queued form of a `create_wiki_page` request (queue QU12): every field
/// of `CreateWikiPageRequest`, at the same number, moved field by field.
/// `SubmitWikiPageRequest` carries the same fields so its bytes decode as a
/// `CreateWikiPageRequest` at the sink; a field dropped here would be dropped
/// from the stored page.
pub(super) fn submit(c: CreateWikiPageRequest) -> SubmitWikiPageRequest {
    SubmitWikiPageRequest {
        idempotency: c.idempotency,
        scope: c.scope,
        name: c.name,
        title: c.title,
        content: c.content,
        category: c.category,
        tags: c.tags,
        links: c.links,
        visibility: c.visibility,
        team_id: c.team_id,
    }
}

/// Which read RPC a `read_wiki_page` call is.
pub(super) enum Read {
    One(ReadWikiPageRequest),
    Many(BatchReadWikiPagesRequest),
}

/// `read_wiki_page`: `id` calls `ReadWikiPage` (with `version` when sent, or
/// with `anchor` for one section of the current version, ADR-1679), `ids`
/// calls `BatchReadWikiPages`. Both, neither, `version` with `ids`, an empty
/// `ids` or more than [`BATCH_MAX`] is refused here. So is `anchor` with
/// `version` (0 included: the argument is present) or with `ids`, and an
/// empty `anchor`: on the wire an empty anchor reads the whole page, so it
/// cannot name the section before the first heading (wiki W13).
pub(super) fn read(scope: Scope, args: &Value) -> Result<Read, ToolError> {
    let fields = only(args, &["id", "version", "ids", "anchor"])?;
    let version = present(fields, "version")
        .map(|v| {
            v.as_u64().ok_or_else(|| {
                ToolError::Invalid("`version` must be a non-negative integer".into())
            })
        })
        .transpose()?;
    let anchor = optional_string(fields, "anchor")?;
    if anchor.as_deref() == Some("") {
        return Err(ToolError::Invalid(
            "`anchor` must not be empty; leave it out to read the whole page".into(),
        ));
    }
    if anchor.is_some() && present(fields, "ids").is_some() {
        return Err(ToolError::Invalid(
            "`anchor` reads a section of one page; send it with `id`, not with `ids`".into(),
        ));
    }
    if anchor.is_some() && version.is_some() {
        return Err(ToolError::Invalid(
            "`anchor` reads a section of the current version; send it without `version`".into(),
        ));
    }
    match (present(fields, "id"), present(fields, "ids")) {
        (Some(id), None) => Ok(Read::One(ReadWikiPageRequest {
            scope: Some(scope),
            id: string(id, "id")?,
            version: version.unwrap_or_default(),
            anchor: anchor.unwrap_or_default(),
        })),
        (None, Some(_)) if version.is_some() => Err(ToolError::Invalid(
            "`version` reads one page; send it with `id`, not with `ids`".into(),
        )),
        (None, Some(_)) => {
            let ids = strings(fields, "ids")?;
            if ids.is_empty() || ids.len() > BATCH_MAX {
                return Err(ToolError::Invalid(format!(
                    "`ids` must hold 1 to {BATCH_MAX} ids, not {}",
                    ids.len()
                )));
            }
            Ok(Read::Many(BatchReadWikiPagesRequest {
                scope: Some(scope),
                ids,
            }))
        }
        (Some(_), Some(_)) => Err(ToolError::Invalid("give `id` or `ids`, not both".into())),
        (None, None) => Err(ToolError::Invalid("`id` or `ids` is required".into())),
    }
}

/// `find_wiki_pages`: `name` is an exact match (ADR-1670) and `tags` are sent
/// as `require_tags` (ADR-1680).
pub(super) fn find(scope: Scope, args: &Value) -> Result<FindWikiPagesRequest, ToolError> {
    let fields = only(args, &["name", "tags", "page_size", "page_token"])?;
    Ok(FindWikiPagesRequest {
        scope: Some(scope),
        page_size: page_size(fields)?,
        page_token: optional_string(fields, "page_token")?.unwrap_or_default(),
        name: optional_string(fields, "name")?,
        require_tags: strings(fields, "tags")?,
    })
}

/// `find_wiki_page_versions`: one page's versions, newest first.
pub(super) fn versions(
    scope: Scope,
    args: &Value,
) -> Result<ListWikiPageVersionsRequest, ToolError> {
    let fields = only(args, &["id", "page_size", "page_token"])?;
    Ok(ListWikiPageVersionsRequest {
        scope: Some(scope),
        id: required_string(fields, "id")?,
        page_size: page_size(fields)?,
        page_token: optional_string(fields, "page_token")?.unwrap_or_default(),
    })
}

/// `edit_wiki_page`'s request. **THE MASK IS THE SET OF FIELDS THE CALL
/// NAMES**, in [`EDITABLE`]'s order: a field the caller did not send is never
/// written. No page field is optional in the proto, so a null on one is
/// refused rather than read as "clear".
///
/// The two digests are 64 lowercase hex characters, sent as the 32 bytes they
/// encode, by `edit_task`'s readers: `expect_body_sha256` is checked here
/// against sent `content`, and forwarded unchecked with a `patch` (wiki
/// compares it with the stored body); `patch.expect_new_sha256` is checked
/// here against `patch.new` (`PATCH_NEW_SHA256_MISMATCH`).
///
/// **THE KEY IS ALWAYS MINTED**: the schema has no `idempotency_key`.
pub(super) fn edit(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<EditWikiPageRequest, ToolError> {
    let mut allowed = vec!["id", "expect_version", "expect_body_sha256"];
    allowed.extend(EDITABLE);
    let fields = only(args, &allowed)?;
    if let Some(field) = EDITABLE
        .iter()
        .find(|f| fields.get(**f).is_some_and(Value::is_null))
    {
        return Err(ToolError::Invalid(format!(
            "`{field}` cannot be null; send a value or leave it out"
        )));
    }
    let paths: Vec<String> = EDITABLE
        .iter()
        .filter(|f| fields.contains_key(**f))
        .map(|f| (*f).to_string())
        .collect();
    if paths.is_empty() {
        return Err(ToolError::Invalid(format!(
            "name at least one field to change: {}",
            EDITABLE.join(", ")
        )));
    }
    let patch = body_patch(args)?.map(|p| BodyPatch {
        old: p.old,
        new: p.new,
        expect_count: p.expect_count,
        expect_new_sha256: p.expect_new_sha256,
    });
    let [name, title, content, category] =
        TEXT.map(|f| optional_string(fields, f).map(Option::unwrap_or_default));
    let content = content?;
    let sent_content = fields.contains_key("content").then_some(content.as_str());
    Ok(EditWikiPageRequest {
        idempotency: idempotency(&serde_json::Map::new(), mint)?,
        id: required_string(fields, "id")?,
        expect_version: expect_version(fields)?,
        name: name?,
        title: title?,
        category: category?,
        tags: strings(fields, "tags")?,
        links: strings(fields, "links")?,
        update_mask: Some(FieldMask { paths }),
        expect_body_sha256: body_digest(args, sent_content, patch.is_some())?,
        patch,
        content,
        scope: Some(scope),
    })
}

/// `remove_wiki_page`'s request. The key is always minted, as for an edit.
pub(super) fn remove(
    scope: Scope,
    args: &Value,
    mint: impl FnOnce() -> String,
) -> Result<RemoveWikiPageRequest, ToolError> {
    let fields = only(args, &["id", "expect_version"])?;
    Ok(RemoveWikiPageRequest {
        idempotency: idempotency(&serde_json::Map::new(), mint)?,
        scope: Some(scope),
        id: required_string(fields, "id")?,
        expect_version: expect_version(fields)?,
    })
}
