//! What an operator reads when the boot refuses (ledger 1258).
//!
//! `main` used to return `Result<(), Box<dyn Error>>`, and Rust prints a `main`
//! that returns `Err` with DEBUG. Every refusal in `src/boot/` was already
//! converted to its sentence, so it did not arrive as a variant name — it
//! arrived as a quoted, escaped string: `Error: "TASK_TLS_ENABLED is set but
//! …"`, every inner quote a `\"`. `main` now calls `run()` and prints
//! `Error: {e}` with Display. The unit tests under `src/` prove the sentences
//! exist; only running the BINARY proves they reach the operator as written.
//!
//! **The exit code is not what these tests discriminate.** An `Err` from
//! `main` exits 1 and so does `ExitCode::FAILURE`, so reverting to
//! `-> Result` turns the Display assertion red and leaves the exit code alone.

mod support;

use std::process::Command;

use support::{
    cleartext_env, mountinfo, run_to_exit, run_to_exit_with_document, Booted, BIN, BOOT_DEADLINE,
};

/// The `Error: ` line from a refused boot, held to plain Display.
fn refusal_line(status: std::process::ExitStatus, stderr: &str) -> String {
    assert!(
        !status.success(),
        "a refused boot must exit non-zero: {status:?}"
    );
    let line = stderr
        .lines()
        .rfind(|l| l.starts_with("Error: "))
        .unwrap_or_else(|| panic!("no `Error: ` line on stderr: {stderr}"))
        .to_string();
    assert!(
        !line.starts_with("Error: \"") && !line.contains("\\\""),
        "the refusal was printed as a Debug string: {line}"
    );
    line
}

/// Run the binary directly, for a refusal that comes before either mounted
/// document is read and so needs no mount namespace.
fn refusal_without_mounts(vars: &[(&str, &str)]) -> String {
    let out = Command::new(BIN)
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .expect("the test rig could not start the binary");
    refusal_line(out.status, &String::from_utf8_lossy(&out.stderr))
}

/// A TYPED error: `upstream::TlsConfigError::NoCaFile`, reached at the first
/// line of `boot::wiring` — `transports()` — before either mounted document is
/// read. Debug of the error would print `NoCaFile("TASK")`; Debug of its
/// sentence printed the sentence in quotes. Display prints the sentence.
#[test]
fn a_typed_refusal_is_printed_as_its_sentence() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "TASK_TLS_ENABLED");
    vars.push(("TASK_TLS_ENABLED", "1"));
    let line = refusal_without_mounts(&vars);
    assert!(
        line.contains("TASK_TLS_ENABLED is set but TASK_TLS_CA_FILE names no CA bundle"),
        "the refusal must name both variables: {line}"
    );
}

/// ADR-0845: `TASK_TLS_ENABLED` has no compiled-in default, so leaving it
/// out of the environment entirely refuses the boot naming both the
/// variable and the chart key that sources it, rather than falling back to
/// cleartext.
#[test]
fn an_absent_tls_enabled_refuses_boot_naming_the_chart_key() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "TASK_TLS_ENABLED");
    let line = refusal_without_mounts(&vars);
    assert!(
        line.contains("TASK_TLS_ENABLED") && line.contains("task.tls.enabled"),
        "the refusal must name both the variable and its chart key: {line}"
    );
}

/// ADR-0569: `YADGAR_CREDENTIAL_TTL_SECONDS` has no compiled-in default
/// either, so an absent value refuses the boot naming it and the chart key
/// that sources it, rather than quietly reusing a compiled-in 30 seconds.
#[test]
fn an_absent_credential_ttl_refuses_boot_naming_the_chart_key() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "YADGAR_CREDENTIAL_TTL_SECONDS");
    let line = refusal_without_mounts(&vars);
    assert!(
        line.contains("YADGAR_CREDENTIAL_TTL_SECONDS")
            && line.contains("credentialCache.ttlSeconds"),
        "the refusal must name both the variable and its chart key: {line}"
    );
}

/// `METRICS_LISTEN` is parsed FIRST of all — PHASE 0 in `run`, ahead of
/// `install_prometheus` (ADR-0677) and ahead of either mounted document — so
/// this case needs no mount namespace, like the typed refusal above.
#[test]
fn an_unparsable_metrics_listen_names_the_variable() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "METRICS_LISTEN");
    vars.push(("METRICS_LISTEN", "notanaddr"));
    let line = refusal_without_mounts(&vars);
    assert!(
        line.contains("METRICS_LISTEN is not a host:port address"),
        "the refusal must name the variable: {line}"
    );
}

/// A bare parse, named on the way out: `TASK_PORT` is read inside
/// `boot::wiring`'s `upstreams()`, after both mounted documents, so this case
/// needs the mount namespace to get that far.
#[test]
fn an_unparsable_task_port_names_the_variable() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "TASK_PORT");
    vars.push(("TASK_PORT", "abc"));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("TASK_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );
    assert!(
        !line.contains("ParseIntError"),
        "the operator got the Debug of the parse error: {line}"
    );
}

/// `IAM_PORT` and `PROJECT_PORT` are `TASK_PORT`'s two siblings in the same
/// `upstreams()`, parsed second and third — so each also needs the mount
/// namespace, and each needs the OTHER two ports left valid to be sure it is
/// THIS variable the refusal names.
#[test]
fn an_unparsable_iam_or_project_port_names_the_variable() {
    let mut iam_vars = cleartext_env();
    iam_vars.retain(|(k, _)| *k != "IAM_PORT");
    iam_vars.push(("IAM_PORT", "abc"));
    let (status, stderr) = run_to_exit(&iam_vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("IAM_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );

    let mut project_vars = cleartext_env();
    project_vars.retain(|(k, _)| *k != "PROJECT_PORT");
    project_vars.push(("PROJECT_PORT", "abc"));
    let (status, stderr) = run_to_exit(&project_vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("PROJECT_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );
}

/// ADR-0925 Q-C1: each upstream's request timeout has no compiled-in default
/// (ADR-0569). Read inside `upstreams()`, after both mounted documents, so
/// this needs the mount namespace. Each case drops ONE variable and leaves
/// the others valid, so the refusal is known to name THAT variable.
#[test]
fn an_absent_request_timeout_refuses_boot_naming_the_chart_key() {
    for (var, key) in [
        ("TASK_REQUEST_TIMEOUT_SECONDS", "task.requestTimeoutSeconds"),
        ("IAM_REQUEST_TIMEOUT_SECONDS", "iam.requestTimeoutSeconds"),
        (
            "PROJECT_REQUEST_TIMEOUT_SECONDS",
            "project.requestTimeoutSeconds",
        ),
        ("TAG_REQUEST_TIMEOUT_SECONDS", "tag.requestTimeoutSeconds"),
        (
            "MEMORY_REQUEST_TIMEOUT_SECONDS",
            "memory.requestTimeoutSeconds",
        ),
        (
            "BLOCK_REQUEST_TIMEOUT_SECONDS",
            "block.requestTimeoutSeconds",
        ),
    ] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(var) && line.contains(key),
            "the refusal must name both the variable and its chart key: {line}"
        );
    }
}

/// Tag S8: `TAG_HOST` and `TAG_PORT` are `env_required` exactly as
/// `PROJECT_HOST` and `PROJECT_PORT` are. Each case drops ONE variable and
/// leaves every other valid, so the refusal is known to name THAT variable.
#[test]
fn an_absent_tag_host_or_port_refuses_boot_naming_the_variable() {
    for var in ["TAG_HOST", "TAG_PORT"] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(var) && line.contains("NOT SET"),
            "the refusal must name {var}: {line}"
        );
    }
}

/// `TAG_PORT` is the fourth port parsed in the same `upstreams()`.
#[test]
fn an_unparsable_tag_port_names_the_variable() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "TAG_PORT");
    vars.push(("TAG_PORT", "abc"));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("TAG_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );
}

/// Tag S8, #727 item 3: 13 and 60 are each one step outside `yadgar_dial`'s
/// 14..=59, and each refuses the boot naming `TAG_REQUEST_TIMEOUT_SECONDS`.
/// The accepted value is the boot every other case here makes: `cleartext_env`
/// carries 30, and `a_tag_that_nothing_answers_does_not_stop_the_boot` below
/// boots on it.
#[test]
fn a_tag_request_timeout_outside_the_range_refuses_boot_naming_the_variable() {
    for value in ["13", "60"] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != "TAG_REQUEST_TIMEOUT_SECONDS");
        vars.push(("TAG_REQUEST_TIMEOUT_SECONDS", value));
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains("TAG_REQUEST_TIMEOUT_SECONDS"),
            "{value} must refuse naming the variable: {line}"
        );
    }
}

/// Tag S8: `TAG_HOST` and `TAG_PORT` name an address where nothing listens,
/// and the boot still reaches the listener. The dial is lazy (ADR-0532), so an
/// absent `tag` costs the four `/admin/*-tag` routes a 503 and never the boot.
/// The boot line names the hop and the timeout it was dialled with.
#[test]
fn a_tag_that_nothing_answers_does_not_stop_the_boot() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "TAG_PORT");
    // Port 1: nothing listens there, and a refusal is immediate.
    vars.push(("TAG_PORT", "1"));
    let mut gateway = Booted::start(&vars);
    let line = gateway.wait_for_line("the tag channel line", BOOT_DEADLINE, |l| {
        l.contains("tag channel ready")
    });
    assert!(
        line.contains("\"request_timeout_secs\":30"),
        "the boot line carries the bound it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// Memory M6: `MEMORY_HOST` and `MEMORY_PORT` are `env_required` as `TAG_HOST`
/// and `TAG_PORT` are, and `MEMORY_TLS_ENABLED` is required as every hop's
/// switch is. Each case drops ONE variable and leaves every other valid, so the
/// refusal is known to name THAT variable.
#[test]
fn an_absent_memory_variable_refuses_boot_naming_it() {
    for var in ["MEMORY_HOST", "MEMORY_PORT", "MEMORY_TLS_ENABLED"] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        // `env_required` says "NOT SET"; the TLS switch's own refusal says
        // "is not set" and names the chart key.
        assert!(
            line.contains(var) && line.to_ascii_uppercase().contains("NOT SET"),
            "the refusal must name {var}: {line}"
        );
    }
}

/// `MEMORY_PORT` is the fifth port parsed in the same `upstreams()`.
#[test]
fn an_unparsable_memory_port_names_the_variable() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "MEMORY_PORT");
    vars.push(("MEMORY_PORT", "abc"));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("MEMORY_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );
}

/// Memory M6: `MEMORY_HOST` and `MEMORY_PORT` name an address where nothing
/// listens, and the boot still reaches the listener. The dial is lazy
/// (ADR-0532), so an absent `memory` costs the five memory tools a tool error
/// and never the boot; `http::tests::task_tools` holds the other half, that
/// the task tools still answer and `read_memory` answers `TRANSPORT_FAILED`.
#[test]
fn a_memory_that_nothing_answers_does_not_stop_the_boot() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "MEMORY_PORT");
    // Port 1: nothing listens there, and a refusal is immediate.
    vars.push(("MEMORY_PORT", "1"));
    let mut gateway = Booted::start(&vars);
    let line = gateway.wait_for_line("the memory channel line", BOOT_DEADLINE, |l| {
        l.contains("memory channel ready")
    });
    assert!(
        line.contains("\"request_timeout_secs\":16"),
        "the boot line carries the bound it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// The four variables of a configured wiki (wiki W6): every one valid, port 1
/// where nothing listens.
fn with_wiki() -> Vec<(&'static str, &'static str)> {
    let mut vars = cleartext_env();
    vars.extend([
        ("WIKI_HOST", "127.0.0.1"),
        ("WIKI_PORT", "1"),
        ("WIKI_REQUEST_TIMEOUT_SECONDS", "16"),
        ("WIKI_TLS_ENABLED", "0"),
    ]);
    vars
}

/// Wiki W6, ADR-1851 step 1: with no `WIKI_*` variable at all the gateway
/// boots, says it has no wiki, and dials none. `cleartext_env` sets none.
#[test]
fn a_gateway_with_no_wiki_variable_boots_without_a_wiki() {
    let vars = cleartext_env();
    assert!(vars.iter().all(|(k, _)| !k.starts_with("WIKI_")));
    let mut gateway = Booted::start(&vars);
    gateway.wait_for_line("the no-wiki line", BOOT_DEADLINE, |l| {
        l.contains("no wiki configured")
    });
    gateway.wait_until_listening();
    assert!(
        !gateway
            .seen()
            .iter()
            .any(|l| l.contains("wiki channel ready")),
        "no wiki is dialled"
    );
    gateway.terminate();
}

/// Wiki W6: once `WIKI_HOST` or `WIKI_PORT` is set, each of the four is
/// required, and the boot fails naming the one missing. Each case drops ONE
/// variable from a full set.
#[test]
fn a_half_configured_wiki_refuses_boot_naming_the_missing_variable() {
    for var in [
        "WIKI_HOST",
        "WIKI_PORT",
        "WIKI_REQUEST_TIMEOUT_SECONDS",
        "WIKI_TLS_ENABLED",
    ] {
        let mut vars = with_wiki();
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(line.contains(var), "the refusal must name {var}: {line}");
    }
}

/// Wiki W6: `WIKI_HOST` and `WIKI_PORT` name an address where nothing listens,
/// and the boot still reaches the listener (lazy dial, ADR-0532). The boot
/// line names the hop and the timeout it was dialled with.
#[test]
fn a_wiki_that_nothing_answers_does_not_stop_the_boot() {
    let mut gateway = Booted::start(&with_wiki());
    let line = gateway.wait_for_line("the wiki channel line", BOOT_DEADLINE, |l| {
        l.contains("wiki channel ready")
    });
    assert!(
        line.contains("\"request_timeout_secs\":16"),
        "the boot line carries the bound it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// Agent-prompt, ADR-1851 step 3: `AGENT_PROMPT_HOST` and `AGENT_PROMPT_PORT`
/// are `env_required` as `BLOCK_HOST` and `BLOCK_PORT` are, and
/// `AGENT_PROMPT_TLS_ENABLED` is required as every hop's switch is. Each case
/// drops ONE variable from the full set `cleartext_env` carries, so the refusal
/// is known to name THAT variable.
#[test]
fn an_absent_agent_prompt_variable_refuses_boot_naming_it() {
    for var in [
        "AGENT_PROMPT_HOST",
        "AGENT_PROMPT_PORT",
        "AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS",
        "AGENT_PROMPT_TLS_ENABLED",
    ] {
        let mut vars = cleartext_env();
        assert!(
            vars.iter().any(|(k, _)| *k == var),
            "{var} is in the base set"
        );
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(var) && line.to_ascii_uppercase().contains("NOT SET"),
            "the refusal must name {var}: {line}"
        );
    }
}

/// Agent-prompt, ADR-1851 step 3: a gateway with no `AGENT_PROMPT_HOST`
/// no longer boots without the hop, and one with neither host nor port
/// (the keys a values file that stated no `agentPrompt.host` would have left
/// out) is refused naming the host.
#[test]
fn a_gateway_with_no_agent_prompt_host_or_port_refuses_boot_naming_the_host() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "AGENT_PROMPT_HOST" && *k != "AGENT_PROMPT_PORT");
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("AGENT_PROMPT_HOST") && line.to_ascii_uppercase().contains("NOT SET"),
        "the refusal must name AGENT_PROMPT_HOST: {line}"
    );
}

/// Agent-prompt: `AGENT_PROMPT_HOST` and `AGENT_PROMPT_PORT` name an address
/// where nothing listens, and the boot still reaches the listener (lazy dial,
/// ADR-0532). The tool error that follows is pinned in
/// `src/http/tests/agent_prompt_tools.rs`.
#[test]
fn an_agent_prompt_that_nothing_answers_does_not_stop_the_boot() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "AGENT_PROMPT_PORT");
    // Port 1: nothing listens there, and a refusal is immediate.
    vars.push(("AGENT_PROMPT_PORT", "1"));
    let mut gateway = Booted::start(&vars);
    let line = gateway.wait_for_line("the agent-prompt channel line", BOOT_DEADLINE, |l| {
        l.contains("agent-prompt channel ready")
    });
    assert!(
        line.contains("\"request_timeout_secs\":16"),
        "the boot line carries the bound it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// `AGENT_PROMPT_PORT` is parsed as every other upstream port is.
#[test]
fn an_unparsable_agent_prompt_port_names_the_variable() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "AGENT_PROMPT_PORT");
    vars.push(("AGENT_PROMPT_PORT", "abc"));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("AGENT_PROMPT_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );
}

/// Audit, ADR-1851 step 3: `AUDIT_HOST`, `AUDIT_PORT` and
/// `AUDIT_REQUEST_TIMEOUT_SECONDS` are `env_required` as the agent-prompt
/// variables are, and `AUDIT_TLS_ENABLED` is required as every hop's switch
/// is. Each case drops ONE variable from the full set `cleartext_env` carries,
/// so the refusal is known to name THAT variable.
#[test]
fn an_absent_audit_variable_refuses_boot_naming_it() {
    for var in [
        "AUDIT_HOST",
        "AUDIT_PORT",
        "AUDIT_REQUEST_TIMEOUT_SECONDS",
        "AUDIT_TLS_ENABLED",
    ] {
        let mut vars = cleartext_env();
        assert!(
            vars.iter().any(|(k, _)| *k == var),
            "{var} is in the base set"
        );
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(var) && line.to_ascii_uppercase().contains("NOT SET"),
            "the refusal must name {var}: {line}"
        );
    }
}

/// Audit, ADR-1851 step 3: a gateway with no `AUDIT_HOST` no longer boots
/// without the hop, and one with neither host nor port (the keys a values file
/// that stated no `audit.host` would have left out) is refused naming the host.
#[test]
fn a_gateway_with_no_audit_host_or_port_refuses_boot_naming_the_host() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "AUDIT_HOST" && *k != "AUDIT_PORT");
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("AUDIT_HOST") && line.to_ascii_uppercase().contains("NOT SET"),
        "the refusal must name AUDIT_HOST: {line}"
    );
}

/// Audit AU10: `AUDIT_HOST` and `AUDIT_PORT` name an address where nothing
/// listens, and the boot still reaches the listener (lazy dial, ADR-0532).
/// The 503 that follows is pinned in `src/http/admin/tests/auth_events.rs`.
#[test]
fn an_audit_that_nothing_answers_does_not_stop_the_boot() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "AUDIT_PORT");
    // Port 1: nothing listens there, and a refusal is immediate.
    vars.push(("AUDIT_PORT", "1"));
    let mut gateway = Booted::start(&vars);
    let line = gateway.wait_for_line("the audit channel line", BOOT_DEADLINE, |l| {
        l.contains("audit channel ready")
    });
    assert!(
        line.contains("\"request_timeout_secs\":16"),
        "the boot line carries the bound it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// `AUDIT_PORT` is parsed as every other upstream port is.
#[test]
fn an_unparsable_audit_port_names_the_variable() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "AUDIT_PORT");
    vars.push(("AUDIT_PORT", "abc"));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("AUDIT_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );
}

/// The four variables of a configured adr (adr S7): every one valid, port 1
/// where nothing listens.
fn with_adr() -> Vec<(&'static str, &'static str)> {
    let mut vars = cleartext_env();
    vars.extend([
        ("ADR_HOST", "127.0.0.1"),
        ("ADR_PORT", "1"),
        ("ADR_REQUEST_TIMEOUT_SECONDS", "16"),
        ("ADR_TLS_ENABLED", "0"),
    ]);
    vars
}

/// Adr S7, ADR-1851 step 1: with no `ADR_*` variable at all the gateway
/// boots, says it has no adr, and dials none. No estate sets `ADR_HOST` yet,
/// so this is the live gateway's next boot. The five adr tools are then not
/// offered (`src/http/tests/adr_tools.rs`).
#[test]
fn a_gateway_with_no_adr_variable_boots_without_one() {
    let vars = cleartext_env();
    assert!(vars.iter().all(|(k, _)| !k.starts_with("ADR_")));
    let mut gateway = Booted::start(&vars);
    gateway.wait_for_line("the no-adr line", BOOT_DEADLINE, |l| {
        l.contains("no adr configured")
    });
    gateway.wait_until_listening();
    assert!(
        !gateway
            .seen()
            .iter()
            .any(|l| l.contains("adr channel ready")),
        "no adr is dialled"
    );
    gateway.terminate();
}

/// Adr S7: once `ADR_HOST` or `ADR_PORT` is set, each of the four is required,
/// and the boot fails naming the one missing (§ S7's "unset ... boot fails
/// naming that variable", under ADR-1851 step 1). Each case drops ONE variable
/// from a full set.
#[test]
fn a_half_configured_adr_refuses_boot_naming_the_missing_variable() {
    for var in [
        "ADR_HOST",
        "ADR_PORT",
        "ADR_REQUEST_TIMEOUT_SECONDS",
        "ADR_TLS_ENABLED",
    ] {
        let mut vars = with_adr();
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(line.contains(var), "the refusal must name {var}: {line}");
    }
}

/// Adr S7: `ADR_HOST` and `ADR_PORT` name an address where nothing listens,
/// and the boot still reaches the listener (lazy dial, ADR-0532). The
/// `TRANSPORT_FAILED` tool error that follows is pinned in
/// `src/http/tests/adr_tools.rs`; the task tools are untouched by the hop.
#[test]
fn an_adr_that_nothing_answers_does_not_stop_the_boot() {
    let mut gateway = Booted::start(&with_adr());
    let line = gateway.wait_for_line("the adr channel line", BOOT_DEADLINE, |l| {
        l.contains("adr channel ready")
    });
    assert!(
        line.contains("\"request_timeout_secs\":16"),
        "the boot line carries the bound it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// The six variables of a configured recall (recall R5): every one valid,
/// port 1 where nothing listens.
fn with_recall() -> Vec<(&'static str, &'static str)> {
    let mut vars = cleartext_env();
    vars.extend([
        ("RECALL_HOST", "127.0.0.1"),
        ("RECALL_PORT", "1"),
        ("RECALL_REQUEST_TIMEOUT_SECONDS", "16"),
        ("RECALL_HANDLE_TTL_SECONDS", "3600"),
        ("RECALL_HANDLE_MAX_BYTES", "131072"),
        ("RECALL_TLS_ENABLED", "0"),
    ]);
    vars
}

/// Recall R5, ADR-1851 step 1: with no `RECALL_*` variable at all the gateway
/// boots, says it has no recall, and dials none. No estate sets `RECALL_HOST`
/// yet, so this is the live gateway's next boot. The `recall` tool is then not
/// offered (`src/http/tests/recall_tool.rs`).
#[test]
fn a_gateway_with_no_recall_variable_boots_without_one() {
    let vars = cleartext_env();
    assert!(vars.iter().all(|(k, _)| !k.starts_with("RECALL_")));
    let mut gateway = Booted::start(&vars);
    gateway.wait_for_line("the no-recall line", BOOT_DEADLINE, |l| {
        l.contains("no recall configured")
    });
    gateway.wait_until_listening();
    assert!(
        !gateway
            .seen()
            .iter()
            .any(|l| l.contains("recall channel ready")),
        "no recall is dialled"
    );
    gateway.terminate();
}

/// Recall R5: once `RECALL_HOST` or `RECALL_PORT` is set, each of the six is
/// required, and the boot fails naming the one missing (§ R5's "unset ...
/// boot fails naming the variable", under ADR-1851 step 1). Each case drops
/// ONE variable from a full set.
#[test]
fn a_half_configured_recall_refuses_boot_naming_the_missing_variable() {
    for var in [
        "RECALL_HOST",
        "RECALL_PORT",
        "RECALL_REQUEST_TIMEOUT_SECONDS",
        "RECALL_HANDLE_TTL_SECONDS",
        "RECALL_HANDLE_MAX_BYTES",
        "RECALL_TLS_ENABLED",
    ] {
        let mut vars = with_recall();
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(line.contains(var), "the refusal must name {var}: {line}");
    }
}

/// Recall R5: a handle knob outside its range refuses the boot naming the
/// variable and its chart key (D77: one hour, configurable down; ADR-1667:
/// 131,072 bytes at most).
#[test]
fn a_recall_handle_knob_out_of_range_refuses_boot_naming_it() {
    for (var, value, key) in [
        ("RECALL_HANDLE_TTL_SECONDS", "59", "recall.handleTtlSeconds"),
        (
            "RECALL_HANDLE_TTL_SECONDS",
            "3601",
            "recall.handleTtlSeconds",
        ),
        ("RECALL_HANDLE_MAX_BYTES", "0", "recall.handleMaxBytes"),
        ("RECALL_HANDLE_MAX_BYTES", "131073", "recall.handleMaxBytes"),
    ] {
        let mut vars = with_recall();
        vars.retain(|(k, _)| *k != var);
        vars.push((var, value));
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(var) && line.contains(key),
            "the refusal must name {var} and {key}: {line}"
        );
    }
}

/// Recall R5: `RECALL_HOST` and `RECALL_PORT` name an address where nothing
/// listens, and the boot still reaches the listener (lazy dial, ADR-0532).
/// The `TRANSPORT_FAILED` tool error that follows is pinned in
/// `src/tools/tests/recall.rs`; the task tools are untouched by the hop
/// (`module_for` routes them to `task`).
#[test]
fn a_recall_that_nothing_answers_does_not_stop_the_boot() {
    let mut gateway = Booted::start(&with_recall());
    let line = gateway.wait_for_line("the recall channel line", BOOT_DEADLINE, |l| {
        l.contains("recall channel ready")
    });
    assert!(
        line.contains("\"request_timeout_secs\":16"),
        "the boot line carries the bound it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// The six variables of a configured queue (queue QU8): every one valid,
/// port 1 where nothing listens.
fn with_queue() -> Vec<(&'static str, &'static str)> {
    let mut vars = cleartext_env();
    vars.extend([
        ("QUEUE_HOST", "127.0.0.1"),
        ("QUEUE_PORT", "1"),
        ("QUEUE_NOTICE_TIMEOUT_MILLISECONDS", "250"),
        ("QUEUE_NOTICE_BREAKER_FAILURES", "5"),
        ("QUEUE_NOTICE_BREAKER_SECONDS", "30"),
        ("QUEUE_TLS_ENABLED", "0"),
    ]);
    vars
}

/// Queue QU8, ADR-1851 step 1: with no `QUEUE_*` variable at all the gateway
/// boots, says it has no queue, and dials none.
#[test]
fn a_gateway_with_no_queue_variable_boots_without_a_queue() {
    let vars = cleartext_env();
    assert!(vars.iter().all(|(k, _)| !k.starts_with("QUEUE_")));
    let mut gateway = Booted::start(&vars);
    gateway.wait_for_line("the no-queue line", BOOT_DEADLINE, |l| {
        l.contains("no queue configured")
    });
    gateway.wait_until_listening();
    assert!(
        !gateway
            .seen()
            .iter()
            .any(|l| l.contains("queue channel ready")),
        "no queue is dialled"
    );
    gateway.terminate();
}

/// Queue QU8: once `QUEUE_HOST` or `QUEUE_PORT` is set, each of the six is
/// required, and the boot fails naming the one missing.
#[test]
fn a_half_configured_queue_refuses_boot_naming_the_missing_variable() {
    for var in [
        "QUEUE_HOST",
        "QUEUE_PORT",
        "QUEUE_NOTICE_TIMEOUT_MILLISECONDS",
        "QUEUE_NOTICE_BREAKER_FAILURES",
        "QUEUE_NOTICE_BREAKER_SECONDS",
        "QUEUE_TLS_ENABLED",
    ] {
        let mut vars = with_queue();
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(line.contains(var), "the refusal must name {var}: {line}");
    }
}

/// Queue QU8: a knob outside its schema bounds refuses the boot naming it.
#[test]
fn a_queue_knob_out_of_range_refuses_boot_naming_it() {
    for (var, bad) in [
        ("QUEUE_NOTICE_TIMEOUT_MILLISECONDS", "2000"),
        ("QUEUE_NOTICE_BREAKER_FAILURES", "0"),
        ("QUEUE_NOTICE_BREAKER_SECONDS", "601"),
    ] {
        let mut vars = with_queue();
        vars.retain(|(k, _)| *k != var);
        vars.push((var, bad));
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(line.contains(var), "the refusal must name {var}: {line}");
    }
}

/// Queue QU8: `QUEUE_HOST` names an address where nothing listens, and the
/// boot still reaches the listener (lazy dial, ADR-0532; the fetch fails
/// open). The boot line names the hop and its knobs.
#[test]
fn a_queue_that_nothing_answers_does_not_stop_the_boot() {
    let mut gateway = Booted::start(&with_queue());
    let line = gateway.wait_for_line("the queue channel line", BOOT_DEADLINE, |l| {
        l.contains("queue channel ready")
    });
    assert!(
        line.contains("\"notice_timeout_ms\":250") && line.contains("\"breaker_failures\":5"),
        "the boot line carries the knobs it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// Block B6: `BLOCK_HOST` and `BLOCK_PORT` are `env_required` as `MEMORY_HOST`
/// and `MEMORY_PORT` are, and `BLOCK_TLS_ENABLED` is required as every hop's
/// switch is. `BLOCK_REQUEST_TIMEOUT_SECONDS` is in the timeout case above.
/// Each case drops ONE variable and leaves every other valid, so the refusal is
/// known to name THAT variable.
#[test]
fn an_absent_block_variable_refuses_boot_naming_it() {
    for var in ["BLOCK_HOST", "BLOCK_PORT", "BLOCK_TLS_ENABLED"] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != var);
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(var) && line.to_ascii_uppercase().contains("NOT SET"),
            "the refusal must name {var}: {line}"
        );
    }
}

/// `BLOCK_PORT` is parsed as every other upstream port is.
#[test]
fn an_unparsable_block_port_names_the_variable() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "BLOCK_PORT");
    vars.push(("BLOCK_PORT", "abc"));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("BLOCK_PORT is not a port number"),
        "the refusal must name the variable: {line}"
    );
}

/// Block B6: `BLOCK_HOST` and `BLOCK_PORT` name an address where nothing
/// listens, and the boot still reaches the listener. The dial is lazy
/// (ADR-0532), so an absent `block` costs the five block tools a tool error
/// and never the boot; `http::tests::task_tools` holds the other half, that
/// `read_task` still answers and `read_blocks` answers `TRANSPORT_FAILED`.
#[test]
fn a_block_that_nothing_answers_does_not_stop_the_boot() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "BLOCK_PORT");
    // Port 1: nothing listens there, and a refusal is immediate.
    vars.push(("BLOCK_PORT", "1"));
    let mut gateway = Booted::start(&vars);
    let line = gateway.wait_for_line("the block channel line", BOOT_DEADLINE, |l| {
        l.contains("block channel ready")
    });
    assert!(
        line.contains("\"request_timeout_secs\":16"),
        "the boot line carries the bound it dialled with: {line}"
    );
    gateway.wait_until_listening();
    gateway.terminate();
}

/// `LISTEN` is parsed last, inside `boot::serve`, after the dials and the
/// project registry's own knobs resolve — so this also needs the mount
/// namespace.
#[test]
fn an_unparsable_listen_names_the_variable() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "LISTEN");
    vars.push(("LISTEN", "notanaddr"));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("LISTEN is not a host:port address"),
        "the refusal must name the variable: {line}"
    );
    assert!(
        !line.contains("AddrParseError"),
        "the operator got the Debug of the parse error: {line}"
    );
}

/// The edge's header-read bound (ADR-1006, yaadgaar #218) is read in
/// `boot::serve` beside `LISTEN`, so this needs the mount namespace too. It has
/// no compiled-in default (ADR-0569): absent, non-numeric and out-of-range
/// values each refuse the boot, naming the variable and its chart key.
#[test]
fn an_absent_or_invalid_edge_header_read_timeout_refuses_boot_naming_the_chart_key() {
    const VAR: &str = "LISTEN_HEADER_READ_TIMEOUT_SECS";
    for value in [None, Some("ten"), Some("0"), Some("61")] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != VAR);
        if let Some(value) = value {
            vars.push((VAR, value));
        }
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(VAR) && line.contains("server.limits.headerReadTimeoutSeconds"),
            "the refusal for {value:?} must name both the variable and its chart key: {line}"
        );
    }
}

/// The fail-closed switch on the pre-minted `create-user` arm (Max's ruling
/// (b), 2026-10-24) has no compiled-in default (ADR-0569): absent, and every
/// value other than "1" or "0", refuses the boot naming the variable and its
/// chart key.
#[test]
fn an_absent_or_invalid_pre_minted_switch_refuses_boot_naming_the_chart_key() {
    const VAR: &str = "YADGAR_ADMIN_REFUSE_PRE_MINTED_USER_ID";
    for value in [None, Some("true"), Some("")] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != VAR);
        if let Some(value) = value {
            vars.push((VAR, value));
        }
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(VAR) && line.contains("adminBootstrap.refusePreMintedUserId"),
            "the refusal for {value:?} must name both the variable and its chart key: {line}"
        );
    }
}

/// The Origin allowlist is CHECKED at boot, not only split (yaadgaar #294).
/// `src/origin/tests.rs` holds the parser's table; this proves the binary calls
/// it, so a wiring that went back to a bare split turns this red.
#[test]
fn a_wildcard_or_cleartext_origin_refuses_boot_naming_the_chart_key() {
    const LIST: &str = "YADGAR_ALLOWED_ORIGINS";
    const SWITCH: &str = "YADGAR_ALLOWED_ORIGINS_ALLOW_HTTP";
    for (list, switch, says) in [
        ("*", "1", "wildcard"),
        ("http://localhost:3000", "0", SWITCH),
        ("https://gateway.example.com/", "0", "not a browser origin"),
    ] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != LIST && *k != SWITCH);
        vars.push((LIST, list));
        vars.push((SWITCH, switch));
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(says) && line.contains("cors.allowedOrigins"),
            "the refusal for {list:?} must say {says:?} and name the chart key: {line}"
        );
    }
}

/// The development switch has no compiled-in default (ADR-0569).
#[test]
fn an_absent_or_invalid_http_origin_switch_refuses_boot_naming_the_chart_key() {
    const VAR: &str = "YADGAR_ALLOWED_ORIGINS_ALLOW_HTTP";
    for value in [None, Some("true"), Some("")] {
        let mut vars = cleartext_env();
        vars.retain(|(k, _)| *k != VAR);
        if let Some(value) = value {
            vars.push((VAR, value));
        }
        let (status, stderr) = run_to_exit(&vars);
        let line = refusal_line(status, &stderr);
        assert!(
            line.contains(VAR) && line.contains("cors.allowHttpOrigins"),
            "the refusal for {value:?} must name both the variable and its chart key: {line}"
        );
    }
}

/// `TcpListener::bind` is the one call in `boot::serve` that was still a bare
/// `?` after the Display cut-over: `io::Error`'s Display is informative about
/// WHY ("Address already in use (os error 98)") but, unlike every other
/// refusal in this binary, named neither the variable nor the address it
/// tried. Held open for the whole run, so the conflict cannot race a port
/// release.
#[test]
fn a_bind_conflict_names_the_listen_address() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port to hold open");
    let addr = held.local_addr().expect("a local address").to_string();

    let mut vars: Vec<(&str, &str)> = cleartext_env();
    vars.retain(|(k, _)| *k != "LISTEN");
    vars.push(("LISTEN", addr.as_str()));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains(&format!("LISTEN={addr} could not be bound")),
        "the refusal must name both the variable and the address it tried: {line}"
    );

    drop(held);
}

/// THE BOOT GATE, through the real binary: `orgGrants: enforcing` with
/// trusted headers refuses to start, naming both settings. The unit test
/// proves the function; this proves `main` calls it with the knob it read.
/// (The mode knob is removed, OQ2: name resolution is always enforced.)
#[test]
fn org_grants_enforcing_with_trusted_headers_refuses_boot_naming_both_settings() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "YADGAR_PROJECT_VALIDATION_ORG_GRANTS");
    vars.push(("YADGAR_PROJECT_VALIDATION_ORG_GRANTS", "enforcing"));
    vars.push(("YADGAR_TRUST_UNAUTHENTICATED_HEADERS", "1"));
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    for named in [
        "YADGAR_PROJECT_VALIDATION_ORG_GRANTS",
        "YADGAR_TRUST_UNAUTHENTICATED_HEADERS",
    ] {
        assert!(
            line.contains(named),
            "the refusal must name {named}: {line}"
        );
    }
}

/// The knob has no compiled-in default (ADR-0569): absent, the boot refuses
/// naming it.
#[test]
fn an_absent_org_grants_knob_refuses_boot_naming_it() {
    let mut vars = cleartext_env();
    vars.retain(|(k, _)| *k != "YADGAR_PROJECT_VALIDATION_ORG_GRANTS");
    let (status, stderr) = run_to_exit(&vars);
    let line = refusal_line(status, &stderr);
    assert!(
        line.contains("YADGAR_PROJECT_VALIDATION_ORG_GRANTS"),
        "the refusal must name the knob: {line}"
    );
}

/// yaadgaar #1486 (ADR-0591): the rotation schedule's refusal keeps its cause
/// out of `Display` (it is the `source`), so the binary must walk the chain. A
/// poll interval of `60s` is refused naming the knob AND the parse reason,
/// which prints exactly once.
#[test]
fn an_unparsable_rotation_interval_prints_its_parse_reason_once() {
    let (status, stderr) = run_to_exit_with_document(
        &cleartext_env(),
        "tlsRotation:\n  pollSeconds: 60s\n  splayMaxSeconds: 300\n",
    );
    assert!(
        !status.success(),
        "a refused boot must exit non-zero: {stderr}"
    );
    assert!(
        stderr.contains("pollSeconds"),
        "the knob is not named: {stderr}"
    );
    assert_eq!(
        stderr.matches("invalid digit found in string").count(),
        1,
        "the parse reason must print exactly once: {stderr}"
    );
}

/// THE EXIT OF A BOOT MUST NOT WAIT ON THE HOST'S DISK (yaadgaar 1556, found in
/// recall by 1549). The overlay the rig mounts over `/etc` is flushed to its
/// upper layer's filesystem when the namespace dies, unless it is `volatile`.
/// On a busy CI runner that flush outlasted `BOOT_DEADLINE` and refusing boots
/// failed after printing their `Error: ` line. The flush has no deterministic
/// trigger here, so this holds the mount option that removes it.
#[test]
fn the_rigs_overlay_is_volatile_so_its_teardown_does_not_flush_the_host_disk() {
    let table = mountinfo();
    // The host may itself be an overlay (a container runner): take the mount
    // on `/etc`, the fifth field, which is the rig's.
    let line = table
        .lines()
        .rfind(|l| l.split(' ').nth(4) == Some("/etc") && l.contains(" - overlay overlay "))
        .unwrap_or_else(|| panic!("no overlay mount on /etc in:\n{table}"));
    // Older kernels show the flag as `volatile`, newer ones as `fsync=volatile`.
    let super_options = line.rsplit(" - overlay overlay ").next().unwrap();
    assert!(
        super_options
            .split(',')
            .any(|o| o == "volatile" || o == "fsync=volatile"),
        "the overlay must be mounted `volatile`: {super_options}"
    );
}
