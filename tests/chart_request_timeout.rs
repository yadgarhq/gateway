//! The chart's range for each `<upstream>.requestTimeoutSeconds` agrees with
//! `yadgar_dial`'s (ADR-0925 Q-C1).
//!
//! The binary refuses a value outside `min_request_timeout()..=
//! max_request_timeout()`. A schema minimum below the crate's would let a
//! chart render a pod that crash-loops. So the minimum is pinned to the
//! CRATE'S value, not restated as a literal, and a dial release that moves it
//! reds here.
//!
//! `task`'s maximum is deliberately BELOW the crate's: the ledger 1284
//! ordering, pinned in `src/http/tests/request_deadlines.rs`. `memory`
//! (memory M6) and `block` (block B6) are a client's `tools/call` path too and
//! take `task`'s range.
//! `iam`, `project` and `tag` (tag S8) take the crate's whole range.

use std::path::PathBuf;

use serde_json::Value;

fn schema() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.schema.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|why| panic!("{} must be readable: {why}", path.display()));
    serde_json::from_str(&text).expect("values.schema.json must be JSON")
}

fn knob(schema: &Value, upstream: &str) -> Value {
    schema["properties"][upstream]["properties"]["requestTimeoutSeconds"].clone()
}

#[test]
fn every_upstream_requires_an_integer_request_timeout() {
    let schema = schema();
    for upstream in ["task", "iam", "project", "tag", "memory", "block"] {
        let block = &schema["properties"][upstream];
        let required = block["required"].as_array().cloned().unwrap_or_default();
        assert!(
            required.contains(&Value::from("requestTimeoutSeconds")),
            "{upstream}.requestTimeoutSeconds must be schema-required (ADR-0569)"
        );
        assert_eq!(knob(&schema, upstream)["type"], "integer", "{upstream}");
    }
}

#[test]
fn every_schema_minimum_is_the_crates_minimum() {
    let schema = schema();
    let min = yadgar_dial::min_request_timeout().as_secs();
    for upstream in ["task", "iam", "project", "tag", "memory", "block"] {
        assert_eq!(
            knob(&schema, upstream)["minimum"].as_u64(),
            Some(min),
            "{upstream}.requestTimeoutSeconds minimum must be dial's min_request_timeout()"
        );
    }
}

#[test]
fn iam_project_and_tag_take_the_crates_maximum() {
    let schema = schema();
    let max = yadgar_dial::max_request_timeout().as_secs();
    for upstream in ["iam", "project", "tag"] {
        assert_eq!(
            knob(&schema, upstream)["maximum"].as_u64(),
            Some(max),
            "{upstream}.requestTimeoutSeconds maximum must be dial's max_request_timeout()"
        );
    }
}

#[test]
fn the_task_maximum_sits_inside_the_crates_range() {
    let schema = schema();
    let task_max = knob(&schema, "task")["maximum"]
        .as_u64()
        .expect("task.requestTimeoutSeconds must declare a maximum");
    assert!(
        (yadgar_dial::min_request_timeout().as_secs()
            ..=yadgar_dial::max_request_timeout().as_secs())
            .contains(&task_max),
        "a task maximum the binary refuses would make the chart's top value crash-loop"
    );
}

/// Tag S8: `chart/values.yaml` ships `tag.requestTimeoutSeconds: 30`, a value
/// inside the crate's range, so the chart's own default boots.
#[test]
fn the_chart_ships_tag_request_timeout_30() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let block: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "tag:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .collect();
    assert!(
        !block.is_empty(),
        "chart/values.yaml must carry a top-level `tag:` block"
    );
    let set: Vec<&str> = block
        .iter()
        .filter_map(|l| l.strip_prefix("  requestTimeoutSeconds:"))
        .map(str::trim)
        .collect();
    assert_eq!(set, ["30"], "tag.requestTimeoutSeconds must be 30");
}

/// Memory M6: `memory.requestTimeoutSeconds` is a `required` integer, 14..=18,
/// exactly `task`'s bounds, and the chart ships 16, `task`'s value.
#[test]
fn memory_takes_the_task_range_and_ships_16() {
    let schema = schema();
    let (memory, task) = (knob(&schema, "memory"), knob(&schema, "task"));
    assert_eq!(memory["type"], "integer");
    assert_eq!(memory["minimum"], task["minimum"]);
    assert_eq!(memory["maximum"], task["maximum"]);
    assert_eq!(memory["maximum"].as_u64(), Some(18));
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let set: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "memory:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("  requestTimeoutSeconds:"))
        .map(str::trim)
        .collect();
    assert_eq!(set, ["16"], "memory.requestTimeoutSeconds must be 16");
}

/// Memory M6, ADR-0845: `memory.tls.enabled` is a `required` boolean with no
/// chart default.
#[test]
fn memory_tls_enabled_is_a_required_boolean() {
    let schema = schema();
    let tls = &schema["properties"]["memory"]["properties"]["tls"];
    assert_eq!(tls["properties"]["enabled"]["type"], "boolean");
    assert!(tls["required"]
        .as_array()
        .is_some_and(|r| r.iter().any(|k| k == "enabled")));
}

/// Wiki W6: `wiki.requestTimeoutSeconds` is a `required` integer, 14..=18,
/// exactly `task`'s bounds, and the chart ships 16, `task`'s value. It has a
/// default, so `required` holds at every pin (ADR-1851 applies to keys with no
/// default).
#[test]
fn wiki_takes_the_task_range_and_ships_16() {
    let schema = schema();
    let (wiki, task) = (knob(&schema, "wiki"), knob(&schema, "task"));
    assert_eq!(wiki["type"], "integer");
    assert_eq!(wiki["minimum"], task["minimum"]);
    assert_eq!(wiki["maximum"], task["maximum"]);
    let required = schema["properties"]["wiki"]["required"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(required.iter().any(|k| k == "requestTimeoutSeconds"));
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let set: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "wiki:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("  requestTimeoutSeconds:"))
        .map(str::trim)
        .collect();
    assert_eq!(set, ["16"], "wiki.requestTimeoutSeconds must be 16");
}

/// Wiki W6, ADR-1851 step 1: `wiki.tls.enabled` is a boolean and is NOT
/// required yet. The template requires it only once `wiki.host` is set.
#[test]
fn wiki_tls_enabled_is_an_optional_boolean() {
    let schema = schema();
    let tls = &schema["properties"]["wiki"]["properties"]["tls"];
    assert_eq!(tls["properties"]["enabled"]["type"], "boolean");
    assert!(!tls["required"]
        .as_array()
        .is_some_and(|r| r.iter().any(|k| k == "enabled")));
}

/// Agent-prompt AP6: `agentPrompt.requestTimeoutSeconds` is a `required`
/// integer, 14..=18, exactly `task`'s bounds, and the chart ships 16. It has a
/// default, so `required` holds at every pin (ADR-1851 applies to keys with no
/// default).
#[test]
fn agent_prompt_takes_the_task_range_and_ships_16() {
    let schema = schema();
    let (agent_prompt, task) = (knob(&schema, "agentPrompt"), knob(&schema, "task"));
    assert_eq!(agent_prompt["type"], "integer");
    assert_eq!(agent_prompt["minimum"].as_u64(), Some(14));
    assert_eq!(agent_prompt["maximum"].as_u64(), Some(18));
    assert_eq!(agent_prompt["minimum"], task["minimum"]);
    assert_eq!(agent_prompt["maximum"], task["maximum"]);
    let required = schema["properties"]["agentPrompt"]["required"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(required.iter().any(|k| k == "requestTimeoutSeconds"));
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let set: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "agentPrompt:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("  requestTimeoutSeconds:"))
        .map(str::trim)
        .collect();
    assert_eq!(set, ["16"], "agentPrompt.requestTimeoutSeconds must be 16");
}

/// Agent-prompt AP6, ADR-1851 step 3: `agentPrompt.tls.enabled` is a boolean
/// and is REQUIRED with no chart default (ADR-0845), as `block.tls.enabled` is.
#[test]
fn agent_prompt_tls_enabled_is_a_required_boolean() {
    let schema = schema();
    let tls = &schema["properties"]["agentPrompt"]["properties"]["tls"];
    assert_eq!(tls["properties"]["enabled"]["type"], "boolean");
    assert_eq!(tls["required"], serde_json::json!(["enabled"]));
}

/// Audit AU10: `audit.requestTimeoutSeconds` is an integer, 14..=18, exactly
/// `task`'s bounds, and the chart ships 16. It is the block's one schema
/// `required` key: it has a default, so the parent chart renders at every pin
/// (ADR-1851 applies to keys with no default), as `agentPrompt`'s does.
#[test]
fn audit_takes_the_task_range_and_ships_16() {
    let schema = schema();
    let (audit, task) = (knob(&schema, "audit"), knob(&schema, "task"));
    assert_eq!(audit["type"], "integer");
    assert_eq!(audit["minimum"].as_u64(), Some(14));
    assert_eq!(audit["maximum"].as_u64(), Some(18));
    assert_eq!(audit["minimum"], task["minimum"]);
    assert_eq!(audit["maximum"], task["maximum"]);
    let required = schema["properties"]["audit"]["required"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(required, ["requestTimeoutSeconds"]);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let set: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "audit:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("  requestTimeoutSeconds:"))
        .map(str::trim)
        .collect();
    assert_eq!(set, ["16"], "audit.requestTimeoutSeconds must be 16");
}

/// Audit AU10, ADR-1851 step 1 (the deploy-safety override of the plan's
/// "`audit.tls.enabled` is a `required` boolean"): a boolean that is NOT
/// required yet. The template requires it only once `audit.host` is set.
#[test]
fn audit_tls_enabled_is_an_optional_boolean() {
    let schema = schema();
    let tls = &schema["properties"]["audit"]["properties"]["tls"];
    assert_eq!(tls["properties"]["enabled"]["type"], "boolean");
    assert!(!tls["required"]
        .as_array()
        .is_some_and(|r| r.iter().any(|k| k == "enabled")));
}

/// Adr S7: `adr.requestTimeoutSeconds` is an integer, 14..=18, exactly
/// `task`'s bounds (ADR-0925), and the chart ships 16. It is the block's one
/// schema `required` key: it has a default, so the parent chart renders at
/// every pin (ADR-1851 applies to keys with no default), as `audit`'s does.
#[test]
fn adr_takes_the_task_range_and_ships_16() {
    let schema = schema();
    let (adr, task) = (knob(&schema, "adr"), knob(&schema, "task"));
    assert_eq!(adr["type"], "integer");
    assert_eq!(adr["minimum"].as_u64(), Some(14));
    assert_eq!(adr["maximum"].as_u64(), Some(18));
    assert_eq!(adr["minimum"], task["minimum"]);
    assert_eq!(adr["maximum"], task["maximum"]);
    let required = schema["properties"]["adr"]["required"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(required, ["requestTimeoutSeconds"]);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let set: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "adr:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("  requestTimeoutSeconds:"))
        .map(str::trim)
        .collect();
    assert_eq!(set, ["16"], "adr.requestTimeoutSeconds must be 16");
}

/// Adr S7, ADR-1851 step 1 (the deploy-safety override of the plan's
/// "`adr.tls.enabled` is a `required` boolean"): a boolean that is NOT
/// required yet. The template requires it only once `adr.host` is set.
#[test]
fn adr_tls_enabled_is_an_optional_boolean() {
    let schema = schema();
    let tls = &schema["properties"]["adr"]["properties"]["tls"];
    assert_eq!(tls["properties"]["enabled"]["type"], "boolean");
    assert!(!tls["required"]
        .as_array()
        .is_some_and(|r| r.iter().any(|k| k == "enabled")));
}

/// Recall R5: `recall.requestTimeoutSeconds` is an integer, 14..=18, exactly
/// `task`'s bounds (ADR-0925), and the chart ships 16. It and the two handle
/// knobs are the block's schema `required` keys: each has a default, so the
/// parent chart renders at every pin (ADR-1851 applies to keys with no
/// default), as `adr`'s timeout does.
#[test]
fn recall_takes_the_task_range_and_ships_16() {
    let schema = schema();
    let (recall, task) = (knob(&schema, "recall"), knob(&schema, "task"));
    assert_eq!(recall["type"], "integer");
    assert_eq!(recall["minimum"].as_u64(), Some(14));
    assert_eq!(recall["maximum"].as_u64(), Some(18));
    assert_eq!(recall["minimum"], task["minimum"]);
    assert_eq!(recall["maximum"], task["maximum"]);
    let required = schema["properties"]["recall"]["required"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        required,
        [
            "requestTimeoutSeconds",
            "handleTtlSeconds",
            "handleMaxBytes"
        ]
    );
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let block: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "recall:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .collect();
    let value = |key: &str| -> Vec<&str> {
        block
            .iter()
            .filter_map(|l| l.strip_prefix(key))
            .map(|v| v.trim())
            .collect()
    };
    assert_eq!(value("  requestTimeoutSeconds:"), ["16"]);
    // D77: "One hour by default, configurable down"; ADR-1667: 131,072 bytes.
    assert_eq!(value("  handleTtlSeconds:"), ["3600"]);
    assert_eq!(value("  handleMaxBytes:"), ["131072"]);
    let handle = |key: &str| &schema["properties"]["recall"]["properties"][key];
    assert_eq!(handle("handleTtlSeconds")["minimum"].as_u64(), Some(60));
    assert_eq!(handle("handleTtlSeconds")["maximum"].as_u64(), Some(3600));
    assert_eq!(handle("handleMaxBytes")["maximum"].as_u64(), Some(131_072));
}

/// Recall R5, ADR-1851 step 1 (the deploy-safety override of the plan's
/// "`recall.tls.enabled` is a `required` boolean"): a boolean that is NOT
/// required yet. The template requires it only once `recall.host` is set.
#[test]
fn recall_tls_enabled_is_an_optional_boolean() {
    let schema = schema();
    let tls = &schema["properties"]["recall"]["properties"]["tls"];
    assert_eq!(tls["properties"]["enabled"]["type"], "boolean");
    assert!(!tls["required"]
        .as_array()
        .is_some_and(|r| r.iter().any(|k| k == "enabled")));
}

/// Block B6: `block.requestTimeoutSeconds` is a `required` integer, 14..=18,
/// exactly `task`'s bounds, and the chart ships 16, `task`'s value.
#[test]
fn block_takes_the_task_range_and_ships_16() {
    let schema = schema();
    let (block, task) = (knob(&schema, "block"), knob(&schema, "task"));
    assert_eq!(block["type"], "integer");
    assert_eq!(block["minimum"], task["minimum"]);
    assert_eq!(block["maximum"], task["maximum"]);
    assert_eq!(block["minimum"].as_u64(), Some(14));
    assert_eq!(block["maximum"].as_u64(), Some(18));
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.yaml");
    let values = std::fs::read_to_string(&path).expect("chart/values.yaml must be readable");
    let set: Vec<&str> = values
        .lines()
        .skip_while(|l| *l != "block:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("  requestTimeoutSeconds:"))
        .map(str::trim)
        .collect();
    assert_eq!(set, ["16"], "block.requestTimeoutSeconds must be 16");
}

/// Block B6, ADR-0845: `block.tls.enabled` is a `required` boolean with no
/// chart default.
#[test]
fn block_tls_enabled_is_a_required_boolean() {
    let schema = schema();
    let tls = &schema["properties"]["block"]["properties"]["tls"];
    assert_eq!(tls["properties"]["enabled"]["type"], "boolean");
    assert!(tls["required"]
        .as_array()
        .is_some_and(|r| r.iter().any(|k| k == "enabled")));
}
