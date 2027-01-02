//! Every gRPC upstream this chart dials serves the MODULE port, and no store's.
//!
//! **LEDGER 890: `project.port` SHIPPED AS `50051`, WHICH IS `project-db`'s.**
//! `svc/project` serves `50052`; `svc/project-db` serves `50051`. The dial is lazy
//! and `project` resolves, so nothing failed to boot and nothing was unhealthy:
//! the gateway logged `project channel ready`, every connection attempt against a
//! `project` pod was refused, and the registry never loaded. That made ledger
//! 881's whole chain inert on a cluster where `helm` and Argo both reported
//! everything fine, and the one instrument that would have said so —
//! `yadgar_gateway_project_registry_loaded` — was absent from the scrape for the
//! separate reason ADR-0677 rules on.
//!
//! **A TEST ALREADY PINNED THIS VALUE, AND PINNED IT WRONG.**
//! `tests/chart_project_validation.rs` asserted the bare literal `50051` with a
//! comment reading "`project`'s own chart serves 50051". It was green for as long
//! as the defect shipped. That is what a bare literal buys: it pins whatever the
//! author believed, and it restates the value it is meant to be checking, so the
//! copy-paste that produced the wrong number produces the wrong assertion too.
//!
//! **SO THIS FILE ENCODES THE CONVENTION INSTEAD, OVER EVERY UPSTREAM.** In this
//! estate a MODULE's gRPC service serves `50052` and only a `-db` store serves
//! `50051`. `task` and `iam` already embody it in this same file, and they are the
//! hops that work. Checking all of them, rather than the one that broke, is what
//! makes the next block copied from a store's values red here rather than in
//! production.
//!
//! **WHAT IT CANNOT DO, stated rather than left to be found.** Nothing in this
//! repository can read `project`'s own chart, so this asserts AGREEMENT WITH A
//! CONVENTION and not agreement with the server. A module that moved its own port
//! would leave this green. The cross-repository guard belongs where both halves are
//! in scope — `yadgarhq/config` — and is not this test.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// The port every module's gRPC service serves in this estate.
const MODULE_GRPC: &str = "50052";

/// The port every `-db` store serves. The value ledger 890 shipped.
const STORE_GRPC: &str = "50051";

/// Every top-level block carrying a `port:` and a `requestTimeoutSeconds:` —
/// this chart's spelling of "a service this gateway dials": every hop has a
/// request bound (ADR-0925 Q-C1), and this gateway's own listener has none.
/// The value is `(host, port)`; the host is `None` where the chart ships no
/// default for it (memory M6: `memory.host`, ADR-0705 R-c), which the template
/// refuses absent.
///
/// **DISCOVERED RATHER THAN ENUMERATED.** A fixed list would be a list the next
/// upstream is added beside rather than into. `service:` carries a `port` and no
/// request bound, which is what keeps this gateway's OWN listener out of the set.
///
/// **DIRECT CHILDREN ONLY**, at exactly two spaces: `task.tls` and its twins are
/// nested maps, and one of them naming a `host` later must not be read as
/// another upstream.
fn upstreams() -> BTreeMap<String, (Option<String>, String)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path)
        .unwrap_or_else(|why| panic!("{} must be readable: {why}", path.display()));

    let mut blocks: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut block: Option<String> = None;

    for line in values.lines() {
        let unindented =
            !line.starts_with(' ') && !line.starts_with('#') && !line.trim().is_empty();
        if unindented {
            // `name:` and nothing else opens a block; any other unindented key —
            // `replicaCount: 2`, `preStopSleepSeconds: 5` — closes the previous one.
            block = line
                .strip_suffix(':')
                .filter(|name| !name.contains(' '))
                .map(str::to_string);
            continue;
        }
        let Some(name) = block.as_deref() else {
            continue;
        };
        // EXACTLY TWO SPACES. Deeper is a nested map; a comment at this depth is
        // prose that happens to contain a colon.
        let Some(child) = line.strip_prefix("  ") else {
            continue;
        };
        if child.starts_with(' ') || child.trim_start().starts_with('#') {
            continue;
        }
        let Some((key, rest)) = child.split_once(':') else {
            continue;
        };
        let value = rest
            .split('#')
            .next()
            .unwrap_or_default()
            .trim()
            .trim_matches('"')
            .to_string();
        blocks
            .entry(name.to_string())
            .or_default()
            .insert(key.trim().to_string(), value);
    }

    blocks
        .into_iter()
        .filter_map(|(name, children)| {
            children.get("requestTimeoutSeconds")?;
            let host = children.get("host").cloned();
            let port = children.get("port")?.clone();
            Some((name, (host, port)))
        })
        .collect()
}

/// **THE KNOWN UPSTREAMS ARE FOUND, all six, so nothing below passes vacuously.**
///
/// A parser that matched no block would make every assertion in this file true of
/// an empty set — "passed, having checked nothing", which is the failure the
/// `actionlint` hook in `.pre-commit-config.yaml` already argues against at
/// length. If this reds because an upstream was RENAMED, rename it here; if it
/// reds because one was removed, delete it here in the same pull request.
#[test]
fn every_upstream_this_chart_dials_is_discovered() {
    let found = upstreams();
    // `tag` since tag S8, `memory` since memory M6 and `block` since block B6,
    // each a module port.
    for expected in ["task", "iam", "project", "tag", "memory", "block"] {
        assert!(
            found.contains_key(expected),
            "`{expected}:` is no longer a top-level block with a `port:` and a `requestTimeoutSeconds:` in \
             chart/values.yaml — found {:?}. This file can only check upstreams it discovers",
            found.keys().collect::<Vec<_>>()
        );
    }
}

/// **EVERY UPSTREAM SERVES THE MODULE PORT, AND NONE SERVES A STORE'S.**
///
/// The gateway reaches no module's database (D4), so a `50051` in this file is
/// always a block copied from a store's values — which is what ledger 890 was. The
/// symptom is not a failed boot: the dial is lazy, the name resolves, the pod is
/// Ready, Argo is Healthy, and every connection to the port is refused.
///
/// If a module genuinely moves its gRPC port, this test reds and it should: change
/// `MODULE_GRPC` and that module's chart in the same release, never one of them.
#[test]
fn no_upstream_points_at_a_store_port() {
    let found = upstreams();
    assert!(!found.is_empty(), "no upstream was discovered at all");

    for (name, (host, port)) in found {
        // ABSENT is the no-default shape the template refuses at render
        // (`memory.host`); PRESENT AND EMPTY is a port on nothing.
        assert!(
            host.as_deref() != Some(""),
            "`{name}.host` is empty, so `{name}.port` is a port on nothing"
        );
        assert_ne!(
            port, STORE_GRPC,
            "`{name}.port: {STORE_GRPC}` is `{name}-db`'s port, not `{name}`'s. Every module's \
             gRPC service in this estate serves {MODULE_GRPC} and only a `-db` store serves \
             {STORE_GRPC}; the gateway reaches no module's database (D4). The dial is lazy, so \
             this ships as a pod that is Ready with an upstream that refuses every connection \
             (ledger 890)"
        );
        assert_eq!(
            port, MODULE_GRPC,
            "`{name}.port: {port}` is not the port a module's gRPC service serves in this \
             estate. If `{name}` really moved, change MODULE_GRPC and that module's chart \
             together"
        );
    }
}

/// Memory M6: `memory.port` is the module port, `50052`, beside the other
/// hops, and `memory.host` ships no default (ADR-0705 R-c).
#[test]
fn memory_serves_the_module_port_and_ships_no_host() {
    let found = upstreams();
    let (host, port) = found.get("memory").expect("a `memory:` block");
    assert_eq!(port, MODULE_GRPC);
    assert_eq!(host, &None, "memory.host has no chart default");
}

/// Wiki W6, ADR-1851 step 1: `wiki` ships NO default host and NO default port,
/// so it is not discovered as an upstream above, and a values file with no
/// `wiki.host` renders nothing for it. The operator states `wiki.port`, the
/// module port, with the host (MIGRATION_NOTES.md).
#[test]
fn wiki_ships_no_default_host_or_port() {
    assert!(
        !upstreams().contains_key("wiki"),
        "wiki has a default port; ADR-1851 step 1 forbids it"
    );
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let children: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "wiki:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter(|l| {
            l.starts_with("  ") && !l.starts_with("   ") && !l.trim_start().starts_with('#')
        })
        .collect();
    assert!(
        children
            .iter()
            .any(|l| l.starts_with("  requestTimeoutSeconds:")),
        "the parser found the block: {children:?}"
    );
    for key in ["  host:", "  port:"] {
        assert!(
            !children.iter().any(|l| l.starts_with(key)),
            "wiki states {key}: {children:?}"
        );
    }
}

/// Agent-prompt AP6, ADR-1851 step 1: `agentPrompt` ships NO default host and
/// NO default port, as `wiki`, so it is not discovered as an upstream above,
/// and a values file with no `agentPrompt.host` renders nothing for it. The
/// operator states `agentPrompt.port: 50052`, the module port, with the host
/// (MIGRATION_NOTES.md).
#[test]
fn agent_prompt_ships_no_default_host_or_port() {
    assert!(
        !upstreams().contains_key("agentPrompt"),
        "agentPrompt has a default port; ADR-1851 step 1 forbids it"
    );
    let children = children_of("agentPrompt");
    assert!(
        children
            .iter()
            .any(|l| l.starts_with("  requestTimeoutSeconds:")),
        "the parser found the block: {children:?}"
    );
    for key in ["  host:", "  port:"] {
        assert!(
            !children.iter().any(|l| l.starts_with(key)),
            "agentPrompt states {key}: {children:?}"
        );
    }
}

/// Audit AU10 (the plan's "`audit.port` is `50052`", kept as no default):
/// `audit` ships NO default host and NO default port, as `agentPrompt`. Since
/// ADR-1851 step 3 both are template-`required`, so a values file with no
/// `audit.host` or `audit.port` fails to render. The operator states
/// `audit.port: 50052`, the module port, with the host (MIGRATION_NOTES.md).
#[test]
fn audit_ships_no_default_host_or_port() {
    assert!(
        !upstreams().contains_key("audit"),
        "audit has a default port; ADR-0705 lists none (required, no default)"
    );
    let children = children_of("audit");
    assert!(
        children
            .iter()
            .any(|l| l.starts_with("  requestTimeoutSeconds:")),
        "the parser found the block: {children:?}"
    );
    for key in ["  host:", "  port:"] {
        assert!(
            !children.iter().any(|l| l.starts_with(key)),
            "audit states {key}: {children:?}"
        );
    }
}

/// Adr S7, ADR-1851 step 1 (the deploy-safety override of the plan's
/// "`adr.port` is `50052`"): `adr` ships NO default host and NO default port,
/// as `audit`, so a values file with no `adr.host` renders nothing for it. The
/// operator states `adr.port: 50052`, the module port, with the host
/// (MIGRATION_NOTES.md).
#[test]
fn adr_ships_no_default_host_or_port() {
    assert!(
        !upstreams().contains_key("adr"),
        "adr has a default port; ADR-1851 step 1 forbids it"
    );
    let children = children_of("adr");
    assert!(
        children
            .iter()
            .any(|l| l.starts_with("  requestTimeoutSeconds:")),
        "the parser found the block: {children:?}"
    );
    for key in ["  host:", "  port:"] {
        assert!(
            !children.iter().any(|l| l.starts_with(key)),
            "adr states {key}: {children:?}"
        );
    }
}

/// Recall R5, ADR-1851 step 1 (the deploy-safety override of the plan's
/// "`recall.port` is `50052`"): `recall` ships NO default host and NO default
/// port, as `adr`, so a values file with no `recall.host` renders nothing for
/// it. The operator states `recall.port: 50052`, the module port, with the
/// host (MIGRATION_NOTES.md); `chart/ci/values.yaml` states it so, and
/// `render-checks.yaml` range-checks it beside `adr.port`.
#[test]
fn recall_ships_no_default_host_or_port() {
    assert!(
        !upstreams().contains_key("recall"),
        "recall has a default port; ADR-1851 step 1 forbids it"
    );
    let children = children_of("recall");
    assert!(
        children
            .iter()
            .any(|l| l.starts_with("  requestTimeoutSeconds:")),
        "the parser found the block: {children:?}"
    );
    for key in ["  host:", "  port:"] {
        assert!(
            !children.iter().any(|l| l.starts_with(key)),
            "recall states {key}: {children:?}"
        );
    }
    let ci = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/ci/values.yaml"),
    )
    .expect("chart/ci/values.yaml must be readable");
    let stated: Vec<&str> = ci
        .lines()
        .skip_while(|l| *l != "recall:")
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .filter_map(|l| l.strip_prefix("  port:"))
        .map(str::trim)
        .collect();
    assert_eq!(stated, ["50052"], "the module port, as the other modules'");
}

/// The direct children of one top-level block of `chart/values.yaml`.
fn children_of(block: &str) -> Vec<String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let header = format!("{block}:");
    values
        .lines()
        .skip_while(|l| *l != header)
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter(|l| {
            l.starts_with("  ") && !l.starts_with("   ") && !l.trim_start().starts_with('#')
        })
        .map(str::to_string)
        .collect()
}

/// Queue QU8, ADR-1851 step 1: `queue` ships NO default host and NO default
/// port, so it is not discovered as an upstream above. The plan's
/// `queue.port` 50052 is what the operator states with the host
/// (MIGRATION_NOTES.md); step 3 ships it as the default.
#[test]
fn queue_ships_no_default_host_or_port() {
    assert!(
        !upstreams().contains_key("queue"),
        "queue has a default port; ADR-1851 step 1 forbids it"
    );
    let children = children_of("queue");
    assert!(
        children
            .iter()
            .any(|l| l.starts_with("  noticeTimeoutMilliseconds:")),
        "the parser found the block: {children:?}"
    );
    for key in ["  host:", "  port:"] {
        assert!(
            !children.iter().any(|l| l.starts_with(key)),
            "queue states {key}: {children:?}"
        );
    }
}

/// Queue QU8: the three notice knobs ship the plan's values, and the schema
/// requires each as an integer in the plan's bounds; `queue.tls.enabled` is a
/// boolean, declared and not required (ADR-1851 step 1).
#[test]
fn queue_notice_knobs_ship_the_plan_values_and_bounds() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.schema.json");
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("the schema reads"))
            .expect("the schema parses");
    let queue = &schema["properties"]["queue"];
    let children = children_of("queue");
    for (key, value, min, max) in [
        ("noticeTimeoutMilliseconds", 250, 50, 1000),
        ("noticeBreakerFailures", 5, 1, 100),
        ("noticeBreakerSeconds", 30, 1, 600),
    ] {
        let knob = &queue["properties"][key];
        assert_eq!(knob["type"], "integer", "{key}");
        assert_eq!(knob["minimum"], min, "{key}");
        assert_eq!(knob["maximum"], max, "{key}");
        assert!(
            queue["required"]
                .as_array()
                .expect("a required list")
                .iter()
                .any(|r| r == key),
            "{key} is required"
        );
        assert!(
            children.contains(&format!("  {key}: {value}")),
            "{key} ships {value}: {children:?}"
        );
    }
    assert_eq!(
        queue["properties"]["tls"]["properties"]["enabled"]["type"],
        "boolean"
    );
    assert!(queue["properties"]["tls"].get("required").is_none());
    assert_eq!(queue["additionalProperties"], false);
}

/// Block B6: `block.port` is the module port, `50052`, beside the other hops,
/// and `block.host` ships no default (ADR-0705 R-c).
#[test]
fn block_serves_the_module_port_and_ships_no_host() {
    let found = upstreams();
    let (host, port) = found.get("block").expect("a `block:` block");
    assert_eq!(port, MODULE_GRPC);
    assert_eq!(host, &None, "block.host has no chart default");
}
