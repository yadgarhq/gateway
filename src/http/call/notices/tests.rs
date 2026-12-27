//! The notice attach's pure parts: the knobs and the payload merge.

use serde_json::json;

use super::*;

fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |name| {
        pairs
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| (*v).to_string())
    }
}

const ALL: [(&str, &str); 3] = [
    ("QUEUE_NOTICE_TIMEOUT_MILLISECONDS", "250"),
    ("QUEUE_NOTICE_BREAKER_FAILURES", "5"),
    ("QUEUE_NOTICE_BREAKER_SECONDS", "30"),
];

#[test]
fn the_three_knobs_read_as_the_chart_ships_them() {
    assert_eq!(
        Knobs::from_lookup(env(&ALL)),
        Ok(Knobs {
            timeout: Duration::from_millis(250),
            failures: 5,
            open_for: Duration::from_secs(30),
        })
    );
}

/// Each knob unset refuses, naming its variable and its chart key.
#[test]
fn an_unset_knob_refuses_naming_it() {
    for (i, (var, _)) in ALL.iter().enumerate() {
        let mut pairs = ALL.to_vec();
        pairs.remove(i);
        let err = Knobs::from_lookup(env(&pairs)).expect_err(var);
        assert!(err.contains(var), "{err}");
        assert!(err.contains("queue.notice"), "{err}");
    }
}

/// Each bound, as the schema states it: one below and one above refuse.
#[test]
fn a_knob_outside_the_schema_bounds_refuses_naming_it() {
    for (var, bad) in [
        ("QUEUE_NOTICE_TIMEOUT_MILLISECONDS", "49"),
        ("QUEUE_NOTICE_TIMEOUT_MILLISECONDS", "1001"),
        ("QUEUE_NOTICE_BREAKER_FAILURES", "0"),
        ("QUEUE_NOTICE_BREAKER_FAILURES", "101"),
        ("QUEUE_NOTICE_BREAKER_SECONDS", "0"),
        ("QUEUE_NOTICE_BREAKER_SECONDS", "601"),
        ("QUEUE_NOTICE_BREAKER_SECONDS", "ten"),
    ] {
        let pairs: Vec<(&str, &str)> = ALL
            .iter()
            .map(|&(k, v)| if k == var { (k, bad) } else { (k, v) })
            .collect();
        let err = Knobs::from_lookup(env(&pairs)).expect_err(bad);
        assert!(err.contains(var), "{err}");
    }
    for (var, edge) in [
        ("QUEUE_NOTICE_TIMEOUT_MILLISECONDS", "50"),
        ("QUEUE_NOTICE_TIMEOUT_MILLISECONDS", "1000"),
        ("QUEUE_NOTICE_BREAKER_FAILURES", "1"),
        ("QUEUE_NOTICE_BREAKER_FAILURES", "100"),
        ("QUEUE_NOTICE_BREAKER_SECONDS", "1"),
        ("QUEUE_NOTICE_BREAKER_SECONDS", "600"),
    ] {
        let pairs: Vec<(&str, &str)> = ALL
            .iter()
            .map(|&(k, v)| if k == var { (k, edge) } else { (k, v) })
            .collect();
        assert!(Knobs::from_lookup(env(&pairs)).is_ok(), "{var}={edge}");
    }
}

fn answer() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{ "type": "text", "text": "{}" }],
            "structuredContent": {},
        },
    })
}

fn notice(id: &str) -> Notice {
    Notice {
        id: id.into(),
        stage: NoticeStage::Project as i32,
        summary: "create_memory: x".into(),
        reason: "GAVE_UP".into(),
        detail: "attempts exhausted".into(),
        idempotency_key: "k9".into(),
        collapsed_count: 3,
        ..Notice::default()
    }
}

#[test]
fn no_notices_returns_the_payload_untouched() {
    assert_eq!(with_notices(answer(), &[]), answer());
}

/// Two notices: two text items in order, after the existing one, and an
/// array of two under `_meta`, merged beside a key already there.
#[test]
fn each_notice_is_one_item_and_one_entry_merged_into_meta() {
    let mut payload = answer();
    payload["result"]["_meta"] = json!({ "io.yadgarhq/projectResolution": { "exact": true } });
    let out = with_notices(payload, &[notice("n1"), notice("n2")]);
    let content = out["result"]["content"].as_array().expect("content");
    assert_eq!(content.len(), 3);
    assert_eq!(content[0], json!({ "type": "text", "text": "{}" }));
    assert_eq!(
        content[1]["text"],
        "notice GAVE_UP: create_memory: x (key k9) \u{2014} attempts exhausted"
    );
    let meta = &out["result"]["_meta"];
    assert_eq!(
        meta["io.yadgarhq/projectResolution"],
        json!({ "exact": true })
    );
    let list = meta["io.yadgarhq/notices"].as_array().expect("an array");
    assert_eq!(list.len(), 2);
    assert_eq!(list[1]["id"], "n2");
    assert_eq!(list[0]["stage"], "PROJECT");
    assert_eq!(list[0]["collapsed_count"], 3);
}

#[test]
fn the_meta_key_is_io_yadgarhq_notices() {
    assert_eq!(crate::mcp::meta_keys::NOTICES, "io.yadgarhq/notices");
}
