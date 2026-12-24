//! `Scope.project_class` on the wire (P15, ADR-1818): the class `task`
//! receives is the resolved row's `RegisteredPath.kind` mapped onto
//! `ScopeProjectClass`, and nothing a client sends moves it (ADR-0511).
//!
//! The expected values are LITERALS, never computed by the mapping under test.

use axum::http::StatusCode;
use serde_json::{json, Value};

use super::names_to_ids::{call_with, gateway_over};
use crate::pb::yadgar::common::v1::ScopeProjectClass;
use crate::pb::yadgar::project::v1::{ProjectKind, ProjectStatus, RegisteredPath};

const MAX: &str = "yadgar:user:01a14b5f-09cc-778e-a7d2-d73135411799";

fn row(name: &str, kind: ProjectKind, owner: &str) -> RegisteredPath {
    RegisteredPath {
        id: format!("yadgar:project:{name}"),
        path: name.to_string(),
        status: ProjectStatus::Active as i32,
        owner_user_id: owner.to_string(),
        kind: kind as i32,
        ..RegisteredPath::default()
    }
}

/// One org row, one PRIVATE row and one LOCAL row, the owned two Max's.
fn rows() -> Vec<RegisteredPath> {
    vec![
        row("yadgarhq", ProjectKind::Org, ""),
        row("yadgarhq/docs", ProjectKind::Org, ""),
        row("maxagahi/nix", ProjectKind::Private, MAX),
        row("local/notes", ProjectKind::Local, MAX),
    ]
}

/// Every attempt a client has to name a class: a header, a top-level
/// argument and a nested `scope` argument, each naming ORG (1) or OWNED (2).
fn forged(class: i32) -> (Vec<(&'static str, &'static str)>, Value) {
    let header = if class == 1 { "org" } else { "owned" };
    let headers = vec![
        ("x-yadgar-project-class", header),
        ("x-yadgar-scope-project-class", header),
    ];
    let args = json!({
        "title": "t",
        "project_class": class,
        "scope": { "project_class": class, "projectClass": class },
    });
    (headers, args)
}

/// The class `task` saw on the one `create` and the one `find` a call made.
async fn classes_for(project: &str, extra: &[(&str, &str)], args: Value) -> Vec<i32> {
    let (state, seen) = gateway_over(MAX, rows()).await;
    for tool in ["create_task", "find_tasks"] {
        let (status, body) = call_with(
            std::sync::Arc::clone(&state),
            project,
            tool,
            args.clone(),
            extra,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{project} {tool}: {body}");
    }
    ["create", "find"]
        .iter()
        .flat_map(|rpc| seen.of(rpc))
        .map(|scope| scope.project_class)
        .collect()
}

/// Each mapping arm a resolved row can reach, on a write and on a read.
#[tokio::test]
async fn task_receives_the_class_of_the_resolved_row() {
    for (project, want) in [
        ("yadgarhq/docs", ScopeProjectClass::Org),
        ("maxagahi/nix", ScopeProjectClass::Owned),
        ("local/notes", ScopeProjectClass::Owned),
    ] {
        let got = classes_for(project, &[], json!({ "title": "t" })).await;
        assert_eq!(got, vec![want as i32; 2], "{project}");
    }
}

/// A soft landing stamps the ANCESTOR row's class, with its id.
#[tokio::test]
async fn a_subpath_claim_carries_its_ancestors_class() {
    let got = classes_for("maxagahi/nix/sub/dir", &[], json!({ "title": "t" })).await;
    assert_eq!(got, vec![ScopeProjectClass::Owned as i32; 2]);
}

/// ADR-0511: the gateway builds the Scope; a class the client names, in a
/// header or in the arguments, never reaches `task`, in either direction.
#[tokio::test]
async fn a_client_cannot_set_or_move_the_class() {
    for (project, sent, want) in [
        ("maxagahi/nix", 1, ScopeProjectClass::Owned),
        ("local/notes", 1, ScopeProjectClass::Owned),
        ("yadgarhq/docs", 2, ScopeProjectClass::Org),
    ] {
        let (headers, args) = forged(sent);
        let got = classes_for(project, &headers, args).await;
        assert_eq!(got, vec![want as i32; 2], "{project} forging {sent}");
    }
}
