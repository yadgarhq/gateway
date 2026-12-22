//! The chart's project-validation knobs, read as text.
//!
//! **`projectValidation.mode` IS REMOVED (OQ2, plans/projects-refactor-
//! 2026-12-22.md).** Name resolution is always enforced. `values.yaml` keeps the
//! key with no value, so the closed schema still names it, and
//! `templates/render-checks.yaml` fails a render that sets it, naming the plan.
//! The render itself is asserted by hand with `helm template` in the PR (no
//! Rust test here runs helm, and `scripts/tests/` is hook surface); this file
//! pins both halves as text.
//!
//! **THE LITERALS ARE SPELLED HERE (ADR-0599).**

use std::path::PathBuf;

/// The value of a scalar nested one level under a top-level key.
///
/// **ANCHORED, AND A MISSING KEY PANICS.** Both rules are
/// `tests/chart_grace_period.rs`'s and for its reasons: the keys below are also
/// NAMED in the prose above their own definitions, so a search that merely
/// contains the key reads a number out of English — and a parse that answered a
/// fallback when it found nothing would pass after somebody deleted the field,
/// which is the silence this file exists to break.
fn nested_scalar(parent: &str, key: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path)
        .unwrap_or_else(|why| panic!("{} must be readable: {why}", path.display()));

    let mut inside = false;
    let mut found: Vec<String> = Vec::new();
    for line in values.lines() {
        if let Some(rest) = line.strip_prefix(parent) {
            // A TOP-LEVEL KEY ENDS THE PREVIOUS MAP. `parent:` with nothing after
            // it opens ours; any other unindented key closes it.
            inside = rest.starts_with(':');
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('#') && !line.trim().is_empty() {
            inside = false;
        }
        if !inside {
            continue;
        }
        if let Some(rest) = line
            .trim_start()
            .strip_prefix(key)
            .and_then(|r| r.strip_prefix(':'))
        {
            found.push(
                rest.split('#')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .trim_matches('"')
                    .to_string(),
            );
        }
    }

    assert_eq!(
        found.len(),
        1,
        "expected exactly one `{key}:` under `{parent}:` in {}, found {}: {found:?}",
        path.display(),
        found.len()
    );
    found.remove(0)
}

/// The removed knob ships with no value, and any value a values file sets
/// fails the render with a message naming the plan.
#[test]
fn the_removed_mode_ships_null_and_a_set_value_fails_the_render_naming_the_plan() {
    assert_eq!(
        nested_scalar("projectValidation", "mode"),
        "null",
        "projectValidation.mode is removed; the key stays only so the closed schema names it"
    );
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/templates/render-checks.yaml");
    let checks = std::fs::read_to_string(&path).expect("render-checks.yaml is readable");
    let guard = r#"{{- if not (kindIs "invalid" .Values.projectValidation.mode) }}"#;
    let at = checks
        .find(guard)
        .expect("render-checks.yaml fails a render that sets projectValidation.mode");
    let block = &checks[at..];
    let end = block.find("{{- end }}").expect("the guard closes");
    let block = &block[..end];
    assert!(block.contains("{{- fail"), "{block}");
    assert!(
        block.contains("plans/projects-refactor-2026-12-22.md"),
        "the failure names the plan: {block}"
    );
    let deployment = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/templates/deployment.yaml"),
    )
    .expect("deployment.yaml is readable");
    assert!(
        !deployment.contains("YADGAR_PROJECT_VALIDATION_MODE"),
        "the binary no longer reads the mode, so the chart no longer renders it"
    );
}

/// **THE SHIPPED `orgGrants` IS `counting`, WHICH SERVES EVERY CALL AS TODAY**
/// (team access stage 8, ADR-0963 (4)). Reddening here is the intended
/// behaviour of the deliberate flip (stage 12), after the stage 11 window
/// reads zero on `yadgar_gateway_project_grant_shadow_total`; anything else
/// that moves this value is the flip arriving as a side effect.
///
/// THROUGH THE BINARY'S OWN PARSE as well, so the rendered word is one the
/// binary accepts — an unknown word refuses the boot (ADR-0569).
#[test]
fn the_chart_ships_org_grants_counting_and_the_binary_accepts_it() {
    let rendered = nested_scalar("projectValidation", "orgGrants");
    assert_eq!(
        rendered, "counting",
        "the chart's orgGrants moved; `enforcing` refuses every caller whose teams hold no grant"
    );
    assert_eq!(
        yadgar_gateway::project::OrgGrants::from_lookup(|_| Some(rendered.clone()))
            .expect("the chart's orgGrants must be one this binary accepts"),
        yadgar_gateway::project::OrgGrants::Counting
    );
}

/// The cadence is a whole number of seconds greater than zero, which is what the
/// binary will accept.
///
/// A chart that rendered `0`, an empty value or a word would be refused at boot
/// by `crate::project::poll_from_lookup` — correctly, and after the rollout has
/// already started. This is the same check, before the image moves.
#[test]
fn the_chart_renders_a_load_cadence_this_binary_accepts() {
    let rendered = nested_scalar("projectValidation", "registryPollSeconds");
    let seconds: u64 = rendered.parse().unwrap_or_else(|why| {
        panic!("`projectValidation.registryPollSeconds: {rendered}` must be a number: {why}")
    });
    assert!(
        seconds > 0,
        "a load every zero seconds is a busy loop against `project`, and the binary refuses to \
         boot on it (ADR-0569)"
    );

    // THROUGH THE BINARY'S OWN PARSE, because agreeing with the number is not the
    // same as being accepted by the reader: the chart's value is an INPUT to
    // `poll_from_lookup`, and this is the one place both halves are in scope.
    assert_eq!(
        yadgar_gateway::project::poll_from_lookup(|_| Some(rendered.clone()))
            .expect("the chart's cadence must be one this binary accepts")
            .as_secs(),
        seconds
    );
}

/// The registry hop names the Service `project` publishes.
///
/// A `PROJECT_HOST` naming something that does not resolve is not a boot failure —
/// the dial is lazy — so the symptom would be a registry that never loads on a
/// cluster where everything is deployed and healthy.
///
/// **THE PORT IS NOT ASSERTED HERE ANY MORE, AND THAT IS LEDGER 890'S WHOLE
/// LESSON.** This test used to pin the bare literal `50051` with a comment saying
/// "`project`'s own chart serves 50051". It does not: `svc/project` serves 50052
/// and 50051 is `project-db`'s. The assertion was green for as long as the defect
/// shipped, because a literal restating the value it checks certifies whatever the
/// author believed. The port is pinned in `tests/chart_upstream_ports.rs` instead,
/// as the convention `task` and `iam` already embody — one rule over every
/// upstream, so the next block copied out of a store's values reds too.
#[test]
fn the_chart_points_at_the_host_project_serves() {
    assert_eq!(nested_scalar("project", "host"), "project");
}
