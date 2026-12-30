//! Doc comments that count or name things are pinned to the source they
//! describe (yaadgaar 1411).
//!
//! Rustdoc attaches a comment to the NEXT item, so a comment above the wrong
//! function documents the wrong thing. A caller count that was true when it was
//! written goes stale the day a route is added. Both are checked here by
//! reading the source.

use std::path::PathBuf;

fn source(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|why| panic!("{} must be readable: {why}", path.display()))
}

/// The `///` block directly above the first line starting with `signature`.
fn doc_above(text: &str, signature: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.starts_with(signature))
        .unwrap_or_else(|| panic!("`{signature}` must exist"));
    let mut doc: Vec<&str> = Vec::new();
    for l in lines[..at].iter().rev() {
        if l.starts_with("///") {
            doc.push(l);
        } else {
            break;
        }
    }
    doc.reverse();
    doc.join("\n")
}

#[test]
fn the_enrol_doc_comment_is_on_enrol() {
    let auth = source("src/http/auth.rs");
    let on_enrol = doc_above(&auth, "pub(super) async fn enrol(");
    assert!(
        on_enrol.contains("An enrolment secret and a chosen password"),
        "`enrol` carries no doc comment about /auth/enrol: {on_enrol:?}"
    );
    let on_fields = doc_above(&auth, "fn enrolment_fields(");
    assert!(
        !on_fields.contains("ONE FAILURE, NOT THREE"),
        "the /auth/enrol doc comment sits on `enrolment_fields`"
    );
    assert!(on_fields.contains("What `/auth/enrol`'s body must carry"));
}

#[test]
fn the_guard_docs_name_every_project_route() {
    let gate = source("src/http/gate.rs");
    let guard = doc_above(&gate, "pub(super) async fn guard(");
    let many = doc_above(&gate, "pub(super) fn too_many(");
    let routes: Vec<String> = source("src/http/project_routes.rs")
        .lines()
        .filter_map(|l| {
            let rest = l.trim().trim_start_matches(".route(").strip_prefix('"')?;
            rest.split('"').next().map(str::to_owned)
        })
        .filter(|r| r.starts_with("/project/"))
        .collect();
    assert_eq!(routes.len(), 4, "the project routes moved: {routes:?}");
    for r in &routes {
        assert!(guard.contains(r.as_str()), "`guard` docs omit {r}");
    }
    assert!(
        many.contains("/project/"),
        "`too_many` docs omit /project/*"
    );
    for doc in [&guard, &many] {
        assert!(
            !doc.contains("FOURTEEN"),
            "a caller count of fourteen misses the /project/* routes"
        );
    }
}
