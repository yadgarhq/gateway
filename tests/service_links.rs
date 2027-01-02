//! Kubernetes service links on the optional hops (yaadgaar #1283, ADR-1804).
//!
//! A pod with `enableServiceLinks` true (the default) gets, for every Service
//! in its namespace, `<SVC>_PORT=tcp://<ip>:<port>` and no `<SVC>_HOST`. Once a
//! Service named `queue` or `wiki` exists, every NEW gateway pod therefore
//! carries `QUEUE_PORT` or `WIKI_PORT` that no operator wrote. The ruling: a
//! `<HOP>_PORT` in service-link form (`tcp://`, `udp://`, `sctp://`) while
//! `<HOP>_HOST` is unset is not operator configuration, and the hop stays off
//! exactly as with both unset. A real half configuration, any other port value
//! included, still refuses the boot.
//!
//! The "both set: hop on" half lives in `boot_message.rs`
//! (`a_queue_that_nothing_answers_does_not_stop_the_boot`,
//! `a_wiki_that_nothing_answers_does_not_stop_the_boot`).

mod support;

use support::{cleartext_env, run_to_exit, Booted, BOOT_DEADLINE};

/// The variables Kubernetes injects for the Service behind `prefix` at 10.0.0.5:`port`.
fn injected(prefix: &'static str, port: &'static str) -> Vec<(String, String)> {
    let url = format!("tcp://10.0.0.5:{port}");
    vec![
        (format!("{prefix}_SERVICE_HOST"), "10.0.0.5".into()),
        (format!("{prefix}_SERVICE_PORT"), port.into()),
        (format!("{prefix}_PORT"), url.clone()),
        (format!("{prefix}_PORT_{port}_TCP"), url),
        (format!("{prefix}_PORT_{port}_TCP_PROTO"), "tcp".into()),
        (format!("{prefix}_PORT_{port}_TCP_PORT"), port.into()),
        (format!("{prefix}_PORT_{port}_TCP_ADDR"), "10.0.0.5".into()),
    ]
}

/// Boot with only the injected service-link variables for `prefix`, and
/// prove the hop is off: the "no <hop> configured" line, a listener, and no
/// channel line.
fn boots_with_hop_off(prefix: &'static str, port: &'static str, hop: &str) {
    let base = cleartext_env();
    assert!(base.iter().all(|(k, _)| !k.starts_with(prefix)));
    let extra = injected(prefix, port);
    let mut vars: Vec<(&str, &str)> = base;
    vars.extend(extra.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let mut gateway = Booted::start(&vars);
    let off = format!("no {hop} configured");
    gateway.wait_for_line("the hop-off line", BOOT_DEADLINE, |l| l.contains(&off));
    gateway.wait_until_listening();
    let ready = format!("{hop} channel ready");
    assert!(
        !gateway.seen().iter().any(|l| l.contains(&ready)),
        "an injected {prefix}_PORT must not dial a {hop}"
    );
    gateway.terminate();
}

/// The `Error: ` line of a refused boot.
fn refusal(vars: &[(&str, &str)]) -> String {
    let (status, stderr) = run_to_exit(vars);
    assert!(!status.success(), "the boot must refuse: {stderr}");
    stderr
        .lines()
        .rfind(|l| l.starts_with("Error: "))
        .unwrap_or_else(|| panic!("no `Error: ` line on stderr: {stderr}"))
        .to_string()
}

#[test]
fn an_injected_queue_port_alone_leaves_the_queue_off() {
    boots_with_hop_off("QUEUE", "50052", "queue");
}

#[test]
fn an_injected_wiki_port_alone_leaves_the_wiki_off() {
    boots_with_hop_off("WIKI", "50051", "wiki");
}

/// Adr S7: a Service named `adr` puts `ADR_PORT=tcp://…` and no `ADR_HOST`
/// into every new gateway pod. That must leave the hop off, never refuse the
/// boot.
#[test]
fn an_injected_adr_port_alone_leaves_the_adr_off() {
    boots_with_hop_off("ADR", "50052", "adr");
}

/// Recall R5: a Service named `recall` puts `RECALL_PORT=tcp://…` and no
/// `RECALL_HOST` into every new gateway pod. That must leave the hop off, never
/// refuse the boot.
#[test]
fn an_injected_recall_port_alone_leaves_the_recall_off() {
    boots_with_hop_off("RECALL", "50052", "recall");
}

/// A plain-number `<HOP>_PORT` is the operator's form: alone, it is a half
/// configuration and the boot fails naming `<HOP>_HOST`.
#[test]
fn a_plain_port_alone_refuses_boot_naming_the_host() {
    for (port, host) in [
        ("QUEUE_PORT", "QUEUE_HOST"),
        ("WIKI_PORT", "WIKI_HOST"),
        ("ADR_PORT", "ADR_HOST"),
    ] {
        let mut vars = cleartext_env();
        vars.push((port, "50052"));
        let line = refusal(&vars);
        assert!(line.contains(host), "the refusal must name {host}: {line}");
    }
}

/// Only the service-link form is set aside. An empty or mistyped `<HOP>_PORT`
/// with no host is still a half configuration, and the boot fails naming
/// `<HOP>_HOST`, as before #1283.
#[test]
fn an_empty_or_mistyped_port_alone_refuses_boot_naming_the_host() {
    for (port, host) in [("QUEUE_PORT", "QUEUE_HOST"), ("WIKI_PORT", "WIKI_HOST")] {
        for value in ["", "5005x"] {
            let mut vars = cleartext_env();
            vars.push((port, value));
            let line = refusal(&vars);
            assert!(
                line.contains(host),
                "{port}={value:?}: the refusal must name {host}: {line}"
            );
        }
    }
}

/// `<HOP>_HOST` alone is a half configuration: the boot fails naming the port.
#[test]
fn a_host_alone_refuses_boot_naming_the_port() {
    for (host, port) in [("QUEUE_HOST", "QUEUE_PORT"), ("WIKI_HOST", "WIKI_PORT")] {
        let mut vars = cleartext_env();
        vars.push((host, "127.0.0.1"));
        let line = refusal(&vars);
        assert!(line.contains(port), "the refusal must name {port}: {line}");
    }
}

/// With `<HOP>_HOST` set, the operator configured the hop, so a service-link
/// value in `<HOP>_PORT` is not ignored: it is not a port number and the boot
/// refuses. (The chart renders `<HOP>_PORT` whenever it renders the host, and
/// the explicit value overrides the injected one.)
#[test]
fn a_host_with_an_injected_port_refuses_boot() {
    let queue = [
        ("QUEUE_HOST", "127.0.0.1"),
        ("QUEUE_PORT", "tcp://10.0.0.5:50052"),
        ("QUEUE_NOTICE_TIMEOUT_MILLISECONDS", "250"),
        ("QUEUE_NOTICE_BREAKER_FAILURES", "5"),
        ("QUEUE_NOTICE_BREAKER_SECONDS", "30"),
        ("QUEUE_TLS_ENABLED", "0"),
    ];
    let wiki = [
        ("WIKI_HOST", "127.0.0.1"),
        ("WIKI_PORT", "tcp://10.0.0.5:50051"),
        ("WIKI_REQUEST_TIMEOUT_SECONDS", "16"),
        ("WIKI_TLS_ENABLED", "0"),
    ];
    for (hop, port) in [(&queue[..], "QUEUE_PORT"), (&wiki[..], "WIKI_PORT")] {
        let mut vars = cleartext_env();
        vars.extend(hop.iter().copied());
        let line = refusal(&vars);
        assert!(
            line.contains(&format!("{port} is not a port number")),
            "the refusal must name {port}: {line}"
        );
    }
}

/// `agent-prompt` is a required hop (ADR-1851 step 3), so there is no
/// "hop off" for it: a Service named `agent-prompt` injects
/// `AGENT_PROMPT_PORT=tcp://<ip>:50052`, and the chart's explicit value normally
/// overrides it. If the injected value did reach the gateway beside a configured
/// `AGENT_PROMPT_HOST`, it is not a port number and the boot refuses naming the
/// variable. It is never parsed as an address, never dialled, never ignored.
#[test]
fn a_host_with_an_injected_agent_prompt_port_refuses_boot() {
    let mut vars: Vec<(&str, &str)> = cleartext_env()
        .into_iter()
        .filter(|(k, _)| *k != "AGENT_PROMPT_PORT")
        .collect();
    vars.push(("AGENT_PROMPT_PORT", "tcp://10.0.0.1:50052"));
    let line = refusal(&vars);
    assert!(
        line.contains("AGENT_PROMPT_PORT is not a port number"),
        "the refusal must name AGENT_PROMPT_PORT: {line}"
    );
}

/// `block` is a required hop too (ADR-1851 step 3), so the same collision
/// applies: a Service named `block` injects `BLOCK_PORT=tcp://<ip>:<port>`, and
/// the chart's explicit value normally overrides it. If the injected value did
/// reach the gateway beside a configured `BLOCK_HOST`, the boot refuses naming
/// the variable.
#[test]
fn a_host_with_an_injected_block_port_refuses_boot() {
    let mut vars: Vec<(&str, &str)> = cleartext_env()
        .into_iter()
        .filter(|(k, _)| *k != "BLOCK_PORT")
        .collect();
    vars.push(("BLOCK_PORT", "tcp://10.0.0.1:50056"));
    let line = refusal(&vars);
    assert!(
        line.contains("BLOCK_PORT is not a port number"),
        "the refusal must name BLOCK_PORT: {line}"
    );
}

/// `audit` is a required hop since ADR-1851 step 3 (yaadgaar #1306), so the
/// "hop off" case above is gone for it and the block collision applies: the
/// Service named `audit` injects `AUDIT_PORT=tcp://<ip>:50052`, and the chart's
/// explicit value normally overrides it. If the injected value did reach the
/// gateway beside a configured `AUDIT_HOST`, the boot refuses naming the
/// variable.
#[test]
fn a_host_with_an_injected_audit_port_refuses_boot() {
    let mut vars: Vec<(&str, &str)> = cleartext_env()
        .into_iter()
        .filter(|(k, _)| *k != "AUDIT_PORT")
        .collect();
    vars.push(("AUDIT_PORT", "tcp://10.0.0.1:50052"));
    let line = refusal(&vars);
    assert!(
        line.contains("AUDIT_PORT is not a port number"),
        "the refusal must name AUDIT_PORT: {line}"
    );
}
