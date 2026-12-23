//! The four tag curation bodies (tag S8), parsed strictly: an unknown key, a
//! missing field or a field of the wrong type is the route's 400, before any
//! call to `tag`.
//!
//! Its own file because `tags.rs` is at the size ceiling. The seam is the one
//! the ceiling pointed at: everything here turns request bytes into a
//! `TagService` request, and nothing here calls `tag` or renders an answer.

use super::super::super::gate::parsed;
use super::super::super::*;
use super::Curation;
use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::tag::v1::TagStatus;
use crate::pb::yadgar::tagapi::v1::{
    AliasTagRequest, ListTagsRequest, PromoteTagRequest, RetireTagRequest,
};

/// A strict JSON object: every key in `allowed`, or the 400's message.
fn strict(
    body: &Bytes,
    allowed: &[&str],
    message: &'static str,
) -> Result<serde_json::Map<String, Value>, &'static str> {
    let Some(Value::Object(fields)) = parsed(body) else {
        return Err("the body must be a JSON object");
    };
    if fields.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(message);
    }
    Ok(fields)
}

/// A required, non-empty string field.
fn required(
    fields: &serde_json::Map<String, Value>,
    key: &str,
    message: &'static str,
) -> Result<String, &'static str> {
    match fields.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err(message),
    }
}

/// `expect_version`: a JSON integer that fits `u64`.
fn expect_version(fields: &serde_json::Map<String, Value>) -> Result<u64, &'static str> {
    fields
        .get("expect_version")
        .and_then(Value::as_u64)
        .ok_or("`expect_version` is required and must be a non-negative integer")
}

/// The three fields every curation verb carries.
fn change(
    fields: &serde_json::Map<String, Value>,
) -> Result<(String, u64, Idempotency), &'static str> {
    let id = required(
        fields,
        "id",
        "`id` is required and must be a non-empty string",
    )?;
    let version = expect_version(fields)?;
    let key = required(
        fields,
        "idempotency_key",
        "`idempotency_key` is required and must be a non-empty string",
    )?;
    Ok((id, version, Idempotency { key }))
}

/// `TagStatus` from its bare name, as `list-tags` prints it.
fn status_named(name: &str) -> Option<TagStatus> {
    match name {
        "CANONICAL" => Some(TagStatus::Canonical),
        "PROPOSED" => Some(TagStatus::Proposed),
        "ALIAS" => Some(TagStatus::Alias),
        "RETIRED" => Some(TagStatus::Retired),
        _ => None,
    }
}

/// `{status?, page_token?}`. No `status` lists every status.
pub(super) fn list(body: &Bytes, scope: Scope) -> Result<Curation, &'static str> {
    let fields = strict(
        body,
        &["status", "page_token"],
        "the only accepted keys are `status` and `page_token`",
    )?;
    let status = match fields.get("status") {
        None => None,
        Some(Value::String(name)) => Some(
            status_named(name)
                .ok_or("`status` must be one of CANONICAL, PROPOSED, ALIAS or RETIRED")?
                as i32,
        ),
        Some(_) => return Err("`status` must be a string"),
    };
    let page_token = match fields.get("page_token") {
        None => String::new(),
        Some(Value::String(t)) => t.clone(),
        Some(_) => return Err("`page_token` must be a string"),
    };
    Ok(Curation::List(ListTagsRequest {
        scope: Some(scope),
        status,
        // 0 is `tag`'s default page size.
        page_size: 0,
        page_token,
    }))
}

/// `{id, expect_version, idempotency_key}`.
pub(super) fn promote(body: &Bytes, scope: Scope) -> Result<Curation, &'static str> {
    let fields = strict(
        body,
        &["id", "expect_version", "idempotency_key"],
        "the only accepted keys are `id`, `expect_version` and `idempotency_key`",
    )?;
    let (id, expect_version, idempotency) = change(&fields)?;
    Ok(Curation::Promote(PromoteTagRequest {
        idempotency: Some(idempotency),
        scope: Some(scope),
        id,
        expect_version,
    }))
}

/// `{id, canonical_urn, expect_version, idempotency_key}`.
pub(super) fn alias(body: &Bytes, scope: Scope) -> Result<Curation, &'static str> {
    let fields = strict(
        body,
        &["id", "canonical_urn", "expect_version", "idempotency_key"],
        "the only accepted keys are `id`, `canonical_urn`, `expect_version` and \
         `idempotency_key`",
    )?;
    let (id, expect_version, idempotency) = change(&fields)?;
    let canonical_urn = required(
        &fields,
        "canonical_urn",
        "`canonical_urn` is required and must be a non-empty string",
    )?;
    Ok(Curation::Alias(AliasTagRequest {
        idempotency: Some(idempotency),
        scope: Some(scope),
        id,
        canonical_urn,
        expect_version,
    }))
}

/// `{id, expect_version, idempotency_key}`.
pub(super) fn retire(body: &Bytes, scope: Scope) -> Result<Curation, &'static str> {
    let fields = strict(
        body,
        &["id", "expect_version", "idempotency_key"],
        "the only accepted keys are `id`, `expect_version` and `idempotency_key`",
    )?;
    let (id, expect_version, idempotency) = change(&fields)?;
    Ok(Curation::Retire(RetireTagRequest {
        idempotency: Some(idempotency),
        scope: Some(scope),
        id,
        expect_version,
    }))
}
