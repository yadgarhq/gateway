use std::path::Path;

use super::*;

/// The values below are SENTINELS: nothing in `upstream.rs` could produce
/// either of them, so a test that sees one saw it travel from the lookup.
const SENTINEL_CA: &str = "/etc/yadgar/aardvark-9f3c/bundle.pem";
const SENTINEL_CLIENT_CERT: &str = "/etc/yadgar/aardvark-9f3c/gateway-caller.pem";
const SENTINEL_CLIENT_KEY: &str = "/etc/yadgar/aardvark-9f3c/gateway-caller-key.pem";
const SENTINEL_DOMAIN: &str = "iam.verified-as-this.invalid";

fn lookup<'a>(pairs: &'a [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
    }
}

/// REQUIRED, WITH NO COMPILED-IN DEFAULT (ADR-0845): absent `TLS_ENABLED`
/// refuses the boot naming the variable and the chart key, for every
/// upstream, rather than falling back to the cleartext path. This case drives
/// `task`, `iam` and `project`, each through the same `from_lookup`.
#[test]
fn absent_tls_enabled_refuses_boot() {
    assert!(matches!(
        UpstreamTls::from_lookup(TASK, lookup(&[])),
        Err(TlsConfigError::MissingEnabled("TASK", chart_key)) if chart_key == "task.tls.enabled"
    ));
    assert!(matches!(
        UpstreamTls::from_lookup(IAM, lookup(&[])),
        Err(TlsConfigError::MissingEnabled("IAM", chart_key)) if chart_key == "iam.tls.enabled"
    ));
    assert!(matches!(
        UpstreamTls::from_lookup(PROJECT, lookup(&[])),
        Err(TlsConfigError::MissingEnabled("PROJECT", chart_key)) if chart_key == "project.tls.enabled"
    ));
}

/// THE DISPLAY TEXT ITSELF must name both the variable and the chart key, for
/// every one of the prefixes — a mutation that deletes `{1}` from
/// `MissingEnabled`'s format string, or `{2}` from `InvalidEnabled`'s, passes
/// every `matches!` check elsewhere in this file, because those destructure
/// the FIELDS rather than read what `Display` renders from them.
#[test]
fn the_refusal_text_names_both_the_variable_and_the_chart_key() {
    // NOTE: the failure messages below are STATIC strings rather than the
    // interpolated error text — CodeQL reads any value a `TlsConfigError`
    // variant carries (a certificate PATH, for `ClientCertificateWithoutKey`
    // and its siblings) as sensitive, so printing it, even in a test
    // assertion, is flagged as cleartext logging (the same fix task#73 and
    // project#29 made). None of these values are secrets; the rule does not
    // know that, and `.contains(..)` already proves what matters without
    // ever printing the string.
    let missing = UpstreamTls::from_lookup(TASK, lookup(&[]))
        .expect_err("absent TLS_ENABLED must refuse")
        .to_string();
    assert!(
        missing.contains("TASK_TLS_ENABLED"),
        "the refusal must name TASK_TLS_ENABLED"
    );
    assert!(
        missing.contains("task.tls.enabled"),
        "the refusal must name task.tls.enabled"
    );

    let invalid = UpstreamTls::from_lookup(TASK, lookup(&[("TASK_TLS_ENABLED", "bogus")]))
        .expect_err("an unrecognised value must refuse")
        .to_string();
    assert!(
        invalid.contains("TASK_TLS_ENABLED"),
        "the refusal must name TASK_TLS_ENABLED"
    );
    assert!(
        invalid.contains("task.tls.enabled"),
        "the refusal must name task.tls.enabled"
    );

    let missing = UpstreamTls::from_lookup(IAM, lookup(&[]))
        .expect_err("absent TLS_ENABLED must refuse")
        .to_string();
    assert!(
        missing.contains("IAM_TLS_ENABLED"),
        "the refusal must name IAM_TLS_ENABLED"
    );
    assert!(
        missing.contains("iam.tls.enabled"),
        "the refusal must name iam.tls.enabled"
    );

    let invalid = UpstreamTls::from_lookup(IAM, lookup(&[("IAM_TLS_ENABLED", "bogus")]))
        .expect_err("an unrecognised value must refuse")
        .to_string();
    assert!(
        invalid.contains("IAM_TLS_ENABLED"),
        "the refusal must name IAM_TLS_ENABLED"
    );
    assert!(
        invalid.contains("iam.tls.enabled"),
        "the refusal must name iam.tls.enabled"
    );

    let missing = UpstreamTls::from_lookup(PROJECT, lookup(&[]))
        .expect_err("absent TLS_ENABLED must refuse")
        .to_string();
    assert!(
        missing.contains("PROJECT_TLS_ENABLED"),
        "the refusal must name PROJECT_TLS_ENABLED"
    );
    assert!(
        missing.contains("project.tls.enabled"),
        "the refusal must name project.tls.enabled"
    );

    let invalid = UpstreamTls::from_lookup(PROJECT, lookup(&[("PROJECT_TLS_ENABLED", "bogus")]))
        .expect_err("an unrecognised value must refuse")
        .to_string();
    assert!(
        invalid.contains("PROJECT_TLS_ENABLED"),
        "the refusal must name PROJECT_TLS_ENABLED"
    );
    assert!(
        invalid.contains("project.tls.enabled"),
        "the refusal must name project.tls.enabled"
    );
}

/// A bundle without the flag is STILL refused: the flag has no default any
/// more, so a CA path configured alone does not make its absence mean
/// anything other than "not set".
#[test]
fn a_ca_bundle_alone_does_not_waive_the_flag() {
    let vars = [("IAM_TLS_CA_FILE", SENTINEL_CA)];
    assert!(matches!(
        UpstreamTls::from_lookup(IAM, lookup(&vars)),
        Err(TlsConfigError::MissingEnabled("IAM", _))
    ));
}

/// "0" IS THE EXPLICIT, SUPPORTED OFF — the revert lever for the cut-over —
/// and it is the only value besides "1" this flag accepts. Everything else,
/// the same rule `YADGAR_TRUST_UNAUTHENTICATED_HEADERS` gets, is refused
/// rather than treated as either value.
#[test]
fn only_exactly_one_enables_tls_and_only_exactly_zero_is_the_explicit_off() {
    let vars = [("IAM_TLS_ENABLED", "0"), ("IAM_TLS_CA_FILE", SENTINEL_CA)];
    assert_eq!(UpstreamTls::from_lookup(IAM, lookup(&vars)).unwrap(), None);

    for value in ["false", "no", "true", "yes"] {
        let vars = [("IAM_TLS_ENABLED", value), ("IAM_TLS_CA_FILE", SENTINEL_CA)];
        assert!(
            matches!(
                UpstreamTls::from_lookup(IAM, lookup(&vars)),
                Err(TlsConfigError::InvalidEnabled("IAM", v, _)) if v == value
            ),
            "{value:?} must be refused, not treated as \"0\" or \"1\""
        );
    }

    // An empty or blank value is the same as absent, the same rule the CA
    // bundle path gets.
    for value in ["", " "] {
        let vars = [("IAM_TLS_ENABLED", value), ("IAM_TLS_CA_FILE", SENTINEL_CA)];
        assert!(
            matches!(
                UpstreamTls::from_lookup(IAM, lookup(&vars)),
                Err(TlsConfigError::MissingEnabled("IAM", _))
            ),
            "{value:?} must be refused the same as absent"
        );
    }
}

/// A CA bundle or a client certificate left in place while the flag is
/// explicitly "0" is NOT an error — that is how the cut-over gets reverted.
#[test]
fn an_explicit_off_with_a_bundle_still_configured_is_not_an_error() {
    let vars = [("IAM_TLS_ENABLED", "0"), ("IAM_TLS_CA_FILE", SENTINEL_CA)];
    assert_eq!(UpstreamTls::from_lookup(IAM, lookup(&vars)).unwrap(), None);
}

/// THE FAILURE THAT MUST NOT DEGRADE. Asking for TLS and naming no bundle
/// is a deployment mistake, and the answer to it is an error rather than a
/// cleartext channel or the platform trust store.
#[test]
fn asking_for_tls_without_a_ca_bundle_is_an_error() {
    for vars in [
        vec![("IAM_TLS_ENABLED", "1")],
        vec![("IAM_TLS_ENABLED", "1"), ("IAM_TLS_CA_FILE", "")],
        vec![("IAM_TLS_ENABLED", "1"), ("IAM_TLS_CA_FILE", "   ")],
    ] {
        assert!(
            matches!(
                UpstreamTls::from_lookup(IAM, lookup(&vars)),
                Err(TlsConfigError::NoCaFile("IAM"))
            ),
            "{vars:?} must be refused, not silently downgraded"
        );
    }
}

/// Both values reach the settings, proved with names the module could not
/// have chosen for itself.
#[test]
fn the_bundle_and_the_domain_both_arrive() {
    let vars = [
        ("IAM_TLS_ENABLED", "1"),
        ("IAM_TLS_CA_FILE", SENTINEL_CA),
        ("IAM_TLS_DOMAIN", SENTINEL_DOMAIN),
    ];
    let tls = UpstreamTls::from_lookup(IAM, lookup(&vars))
        .unwrap()
        .expect("a flag and a bundle enable TLS");
    assert_eq!(tls.ca_file(), Path::new(SENTINEL_CA));
    assert_eq!(tls.domain(), Some(SENTINEL_DOMAIN));
}

/// TWELVE UPSTREAMS IN ONE PROCESS, cut over one at a time. `task` encrypted
/// while `iam` is not is a state this deployment will actually pass
/// through, so the prefixes have to keep them apart. This case drives two of
/// the twelve prefixes; `project`, `tag`, `memory`, `wiki`, `queue`, `block`,
/// `agent-prompt`, `audit`, `adr` and `recall` each have a prefix of their own
/// on the same rule.
#[test]
fn one_upstream_can_be_encrypted_while_the_other_is_not() {
    let vars = [
        ("TASK_TLS_ENABLED", "1"),
        ("TASK_TLS_CA_FILE", SENTINEL_CA),
        ("IAM_TLS_ENABLED", "0"),
    ];
    assert!(UpstreamTls::from_lookup(TASK, lookup(&vars))
        .unwrap()
        .is_some());
    assert_eq!(UpstreamTls::from_lookup(IAM, lookup(&vars)).unwrap(), None);
}

/// THE DEFAULT: no client certificate, so the dial presents no identity and
/// behaves exactly as it did before ADR-0516.
#[test]
fn no_client_certificate_is_the_default() {
    let vars = [("IAM_TLS_ENABLED", "1"), ("IAM_TLS_CA_FILE", SENTINEL_CA)];
    let tls = UpstreamTls::from_lookup(IAM, lookup(&vars))
        .unwrap()
        .expect("a flag and a bundle enable TLS");
    assert_eq!(tls.client_certificate_file(), None);
    assert_eq!(tls.client_key_file(), None);
}

/// BOTH PATHS ARRIVE, proved with names the module could not have chosen for
/// itself. This is what `UpstreamTls`'s `Material` implementation reads to
/// put them in the watch set, so a value that stopped travelling here would
/// silently empty half the set.
#[test]
fn the_client_certificate_and_its_key_both_arrive() {
    let vars = [
        ("IAM_TLS_ENABLED", "1"),
        ("IAM_TLS_CA_FILE", SENTINEL_CA),
        ("IAM_TLS_CLIENT_CERT_FILE", SENTINEL_CLIENT_CERT),
        ("IAM_TLS_CLIENT_KEY_FILE", SENTINEL_CLIENT_KEY),
    ];
    let tls = UpstreamTls::from_lookup(IAM, lookup(&vars))
        .unwrap()
        .expect("a flag and a bundle enable TLS");
    assert_eq!(
        tls.client_certificate_file(),
        Some(Path::new(SENTINEL_CLIENT_CERT))
    );
    assert_eq!(tls.client_key_file(), Some(Path::new(SENTINEL_CLIENT_KEY)));
}

/// HALF AN IDENTITY IS A DEPLOYMENT MISTAKE, refused at boot naming the
/// variable rather than at a handshake naming neither.
#[test]
fn half_a_client_identity_is_refused() {
    let cert_only = [
        ("IAM_TLS_ENABLED", "1"),
        ("IAM_TLS_CA_FILE", SENTINEL_CA),
        ("IAM_TLS_CLIENT_CERT_FILE", SENTINEL_CLIENT_CERT),
    ];
    assert!(matches!(
        UpstreamTls::from_lookup(IAM, lookup(&cert_only)),
        Err(TlsConfigError::ClientCertificateWithoutKey("IAM"))
    ));

    let key_only = [
        ("IAM_TLS_ENABLED", "1"),
        ("IAM_TLS_CA_FILE", SENTINEL_CA),
        ("IAM_TLS_CLIENT_KEY_FILE", SENTINEL_CLIENT_KEY),
    ];
    assert!(matches!(
        UpstreamTls::from_lookup(IAM, lookup(&key_only)),
        Err(TlsConfigError::ClientKeyWithoutCertificate("IAM"))
    ));
}

/// AN EMPTY VALUE IS AN UNSET ONE, the same rule the CA bundle already gets.
/// A values override that nulls the Secret name renders an empty string, and
/// treating that as a configured path would fail the boot over a deployment
/// that simply asked for no identity.
#[test]
fn an_empty_client_path_is_the_same_as_an_unset_one() {
    let vars = [
        ("IAM_TLS_ENABLED", "1"),
        ("IAM_TLS_CA_FILE", SENTINEL_CA),
        ("IAM_TLS_CLIENT_CERT_FILE", "  "),
        ("IAM_TLS_CLIENT_KEY_FILE", ""),
    ];
    let tls = UpstreamTls::from_lookup(IAM, lookup(&vars))
        .unwrap()
        .expect("a flag and a bundle enable TLS");
    assert_eq!(tls.client_certificate_file(), None);
}

/// A CLIENT CERTIFICATE WITH THE FLAG EXPLICITLY OFF IS THE REVERTED STATE,
/// not an error. Mutual TLS runs inside the encrypted transport, so the one
/// flag turns both off, and leaving the paths in place is how the cut-over
/// gets pulled back.
#[test]
fn a_client_certificate_alone_does_not_enable_tls() {
    let vars = [
        ("IAM_TLS_ENABLED", "0"),
        ("IAM_TLS_CLIENT_CERT_FILE", SENTINEL_CLIENT_CERT),
        ("IAM_TLS_CLIENT_KEY_FILE", SENTINEL_CLIENT_KEY),
    ];
    assert_eq!(UpstreamTls::from_lookup(IAM, lookup(&vars)).unwrap(), None);
}

/// AND THE FLAG ITSELF IS STILL REQUIRED even when a client certificate is
/// configured: a client identity does not waive ADR-0845's switch.
#[test]
fn a_client_certificate_alone_does_not_waive_the_flag() {
    let vars = [
        ("IAM_TLS_CLIENT_CERT_FILE", SENTINEL_CLIENT_CERT),
        ("IAM_TLS_CLIENT_KEY_FILE", SENTINEL_CLIENT_KEY),
    ];
    assert!(matches!(
        UpstreamTls::from_lookup(IAM, lookup(&vars)),
        Err(TlsConfigError::MissingEnabled("IAM", _))
    ));
}

/// ONE LEAF, EVERY PEER, and the prefixes still have to keep them apart.
/// The chart points all of them at the same mounted pair, but a deployment cutting
/// one hop over before the other must be able to.
#[test]
fn one_upstream_can_present_an_identity_while_the_other_does_not() {
    let vars = [
        ("TASK_TLS_ENABLED", "1"),
        ("TASK_TLS_CA_FILE", SENTINEL_CA),
        ("TASK_TLS_CLIENT_CERT_FILE", SENTINEL_CLIENT_CERT),
        ("TASK_TLS_CLIENT_KEY_FILE", SENTINEL_CLIENT_KEY),
        ("IAM_TLS_ENABLED", "1"),
        ("IAM_TLS_CA_FILE", SENTINEL_CA),
    ];
    let task = UpstreamTls::from_lookup(TASK, lookup(&vars))
        .unwrap()
        .expect("task is configured");
    let iam = UpstreamTls::from_lookup(IAM, lookup(&vars))
        .unwrap()
        .expect("iam is configured");
    assert_eq!(
        task.client_certificate_file(),
        Some(Path::new(SENTINEL_CLIENT_CERT))
    );
    assert_eq!(iam.client_certificate_file(), None);
}

/// The gauge `dial` publishes for an upstream that never resolved reaches
/// this binary's registry, under the name and the label an alert queries.
///
/// **A METRIC A LIBRARY EMITS IS NOT AUTOMATICALLY A SERIES THIS SERVICE
/// EXPORTS, and this case is what makes the difference visible.** On `dial`
/// v0.2.0 the key does not exist at all, so this went RED before the pin
/// moved. What it proves once green is the whole chain: the emission is on
/// the boot path this service actually calls, it goes through the `metrics`
/// facade this binary links rather than a second one, and
/// `yadgar_telemetry::metrics::install_prometheus` builds a
/// `PrometheusBuilder` with no allow-list, so a gauge in the registry is a
/// gauge on `/metrics`.
///
/// **THE NAME IS ASSERTED AS A STRING LITERAL, NOT AS
/// `yadgar_dial::UPSTREAM_NEVER_RESOLVED`.** Comparing that constant with
/// itself passes through a rename, and a rename is the one change to a
/// metric that fails nowhere: every consumer compiles, a dashboard blanks
/// and an alert stops. Spelling it out makes the next pin move that renames
/// it fail HERE instead.
///
/// **THERE IS NO `service` LABEL ON THIS SERIES.** `dial` is a library
/// dialling outward with no service identity of its own and documents that
/// it writes no second label, and `install_prometheus` adds no global one.
/// `upstream` is the only dimension; the pod and the job come from the
/// scrape. It differs from `yadgar_rotation_watched_files_unreadable` for
/// that reason, not by oversight.
///
/// **`task` IS NO LONGER THE ONLY UPSTREAM THIS BINARY COVERS, and this
/// paragraph used to say the opposite.** It recorded a real gap:
/// `connect_iam` built its own `Endpoint`, so no code path in this process
/// published the series for `iam` — the upstream carrying every login,
/// every enrolment and every attestation — and the alert over the gauge
/// could not fire for it. [`connect_iam`] goes through `yadgar_dial` now,
/// and the `iam` series is asserted end to end in
/// `tests/upstream_absence.rs`, which drives the `task` and `iam` hops under
/// one recorder so neither can pass on an empty snapshot. This case stays as
/// the unit of the pair, on the hop whose gauge has existed longest.
#[test]
fn an_absent_task_is_published_as_a_gauge() {
    let (emitted, _channel) = dial_under_a_recorder(UNRESOLVABLE);
    assert!(
        gauge_for(&emitted, UNRESOLVABLE, 1.0),
        "a task that never resolved must be published as a gauge an alert \
         can read: {emitted:?}"
    );
}

/// The other direction, and it is not symmetry for its own sake.
///
/// **A GAUGE WRITTEN ONLY ON THE UNHEALTHY PATH DOES NOT EXIST ON A HEALTHY
/// POD**, and a series that does not exist cannot be compared against zero:
/// `> 0` matches nothing, so "healthy" reads the same as "this crate was
/// never linked" and the same as "the process died before its first tick".
/// The boot dial publishing BOTH ways is what the alert `> 0` depends on,
/// and it is a property of the pin rather than of this repository — so it is
/// asserted here, where the pin is.
#[test]
fn a_task_that_resolves_publishes_the_same_gauge_at_zero() {
    let (emitted, _channel) = dial_under_a_recorder(RESOLVABLE);
    assert!(
        gauge_for(&emitted, RESOLVABLE, 0.0),
        "a resolvable task must still publish the series, at zero: \
         {emitted:?}"
    );
}

/// One row of a [`metrics_util::debugging::Snapshotter`] snapshot: the key
/// with its kind, the unit and description a `describe_*` would have set,
/// and the value.
type Emitted = (
    metrics_util::CompositeKey,
    Option<metrics::Unit>,
    Option<metrics::SharedString>,
    metrics_util::debugging::DebugValue,
);

/// A host that resolves to nothing, so the dial can only report absence.
const UNRESOLVABLE: &str = "task-no-such-host-4b7e02.invalid";

/// A name every host resolves without a network: `dial` only needs an
/// address to build an endpoint, and nothing here connects.
const RESOLVABLE: &str = "localhost";

/// Dial `host` through [`connect_task`] with a LOCAL recorder and return
/// everything it emitted.
///
/// Local rather than `metrics::set_global_recorder`: a global one is
/// process-wide and this binary runs its tests in parallel, so installing
/// here would race every other case that emits a metric.
///
/// The channel comes back with the snapshot and the caller HOLDS IT.
/// `dial`'s refresh loop writes this same gauge back to 0 on the way out,
/// and it leaves when the channel is dropped.
fn dial_under_a_recorder(host: &str) -> (Vec<Emitted>, Channel) {
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let channel = metrics::with_local_recorder(&recorder, || {
        rt.block_on(async { connect_task(host, 50051, None, Duration::from_secs(30)).await })
    })
    .expect("a cleartext dial is lazy and hands back a channel");

    // ONE SNAPSHOT. `Snapshotter::snapshot` DRAINS the registry, so a second
    // call sees nothing and its assertion fails while the gauge is being
    // emitted perfectly well.
    let emitted = snapshotter.snapshot().into_vec();
    // LENGTH FIRST, AND IT IS NOT A FORMALITY. A `metrics-util` resolving
    // against another `metrics` major links a SECOND facade; then this
    // snapshot is empty, and every assertion built on it passes vacuously.
    assert!(
        !emitted.is_empty(),
        "the recorder saw no metric at all, which is what a second metrics \
         facade in the tree looks like"
    );
    (emitted, channel)
}

/// Is the gauge present for `upstream`, holding `want`?
fn gauge_for(emitted: &[Emitted], upstream: &str, want: f64) -> bool {
    emitted.iter().any(|(key, _, _, value)| {
        key.key().name() == "yadgar_dial_upstream_never_resolved"
            && key
                .key()
                .labels()
                .any(|l| l.key() == "upstream" && l.value() == upstream)
            && matches!(value, metrics_util::debugging::DebugValue::Gauge(g) if g.0 == want)
    })
}

/// ADR-0925 Q-C1: the per-request bound has NO compiled-in default (ADR-0569).
/// An unset variable refuses the boot, and the refusal names BOTH the variable
/// and the chart key that renders it, for each of the required upstreams and
/// for `agent-prompt`, whose chart key is camel case.
#[test]
fn an_unset_request_timeout_refuses_naming_the_variable_and_chart_key() {
    for (prefix, var, key) in [
        (
            TASK,
            "TASK_REQUEST_TIMEOUT_SECONDS",
            "task.requestTimeoutSeconds",
        ),
        (
            IAM,
            "IAM_REQUEST_TIMEOUT_SECONDS",
            "iam.requestTimeoutSeconds",
        ),
        (
            PROJECT,
            "PROJECT_REQUEST_TIMEOUT_SECONDS",
            "project.requestTimeoutSeconds",
        ),
        (
            TAG,
            "TAG_REQUEST_TIMEOUT_SECONDS",
            "tag.requestTimeoutSeconds",
        ),
        (
            MEMORY,
            "MEMORY_REQUEST_TIMEOUT_SECONDS",
            "memory.requestTimeoutSeconds",
        ),
        (
            BLOCK,
            "BLOCK_REQUEST_TIMEOUT_SECONDS",
            "block.requestTimeoutSeconds",
        ),
        (
            AGENT_PROMPT,
            "AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS",
            "agentPrompt.requestTimeoutSeconds",
        ),
        (
            AUDIT,
            "AUDIT_REQUEST_TIMEOUT_SECONDS",
            "audit.requestTimeoutSeconds",
        ),
        (
            ADR,
            "ADR_REQUEST_TIMEOUT_SECONDS",
            "adr.requestTimeoutSeconds",
        ),
        (
            RECALL,
            "RECALL_REQUEST_TIMEOUT_SECONDS",
            "recall.requestTimeoutSeconds",
        ),
    ] {
        let refusal = request_timeout(prefix, lookup(&[])).expect_err("unset must refuse");
        assert!(
            refusal.contains(var) && refusal.contains(key),
            "the refusal must name {var} and {key}: {refusal}"
        );
    }
}

/// Zero, 13 (at keepalive detection) and 60 (the ingress idle timeout) are
/// each outside `yadgar_dial`'s accepted range. Each refusal names the
/// variable, so an operator reading a crash-looping pod knows what to fix.
#[test]
fn an_out_of_range_request_timeout_refuses_naming_the_variable() {
    for value in ["0", "13", "60"] {
        let pairs = [("TASK_REQUEST_TIMEOUT_SECONDS", value)];
        let refusal =
            request_timeout(TASK, lookup(&pairs)).expect_err("a value outside 14..=59 must refuse");
        assert!(
            refusal.contains("TASK_REQUEST_TIMEOUT_SECONDS")
                && refusal.contains("task.requestTimeoutSeconds"),
            "{value}: the refusal must name the variable and the chart key: {refusal}"
        );
    }
}

/// Tag S8 (#727 item 3): `TAG_REQUEST_TIMEOUT_SECONDS` takes the same range.
/// 13 and 60 refuse naming the variable and `tag.requestTimeoutSeconds`; 30,
/// the chart's value, is accepted as 30 s.
#[test]
fn the_tag_request_timeout_takes_the_same_range() {
    for value in ["13", "60"] {
        let pairs = [("TAG_REQUEST_TIMEOUT_SECONDS", value)];
        let refusal = request_timeout(TAG, lookup(&pairs)).expect_err("outside 14..=59");
        assert!(
            refusal.contains("TAG_REQUEST_TIMEOUT_SECONDS")
                && refusal.contains("tag.requestTimeoutSeconds"),
            "{value}: the refusal must name the variable and the chart key: {refusal}"
        );
    }
    let pairs = [("TAG_REQUEST_TIMEOUT_SECONDS", "30")];
    assert_eq!(
        request_timeout(TAG, lookup(&pairs)),
        Ok(std::time::Duration::from_secs(30))
    );
}

/// Memory M6: `MEMORY_REQUEST_TIMEOUT_SECONDS` refuses outside `yadgar_dial`'s
/// range naming the variable and `memory.requestTimeoutSeconds`; 16, the
/// chart's value, is accepted as 16 s. The chart narrows it to 14..=18, as
/// `task`'s (`tests/chart_request_timeout.rs`).
#[test]
fn the_memory_request_timeout_names_its_variable_and_chart_key() {
    for value in ["13", "60"] {
        let pairs = [("MEMORY_REQUEST_TIMEOUT_SECONDS", value)];
        let refusal = request_timeout(MEMORY, lookup(&pairs)).expect_err("outside 14..=59");
        assert!(
            refusal.contains("MEMORY_REQUEST_TIMEOUT_SECONDS")
                && refusal.contains("memory.requestTimeoutSeconds"),
            "{value}: the refusal must name the variable and the chart key: {refusal}"
        );
    }
    let pairs = [("MEMORY_REQUEST_TIMEOUT_SECONDS", "16")];
    assert_eq!(
        request_timeout(MEMORY, lookup(&pairs)),
        Ok(std::time::Duration::from_secs(16))
    );
}

/// Block B6: `BLOCK_REQUEST_TIMEOUT_SECONDS` refuses outside `yadgar_dial`'s
/// range naming the variable and `block.requestTimeoutSeconds`; 16 is accepted.
#[test]
fn the_block_request_timeout_names_its_variable_and_chart_key() {
    for value in ["13", "60"] {
        let pairs = [("BLOCK_REQUEST_TIMEOUT_SECONDS", value)];
        let refusal = request_timeout(BLOCK, lookup(&pairs)).expect_err("outside 14..=59");
        assert!(
            refusal.contains("BLOCK_REQUEST_TIMEOUT_SECONDS")
                && refusal.contains("block.requestTimeoutSeconds"),
            "{value}: the refusal must name the variable and the chart key: {refusal}"
        );
    }
    let pairs = [("BLOCK_REQUEST_TIMEOUT_SECONDS", "16")];
    assert_eq!(
        request_timeout(BLOCK, lookup(&pairs)),
        Ok(std::time::Duration::from_secs(16))
    );
}

/// Block B6: `BLOCK_TLS_ENABLED` is required with no default, as every hop's
/// switch is, and its refusal names the variable and `block.tls.enabled`.
#[test]
fn the_block_tls_switch_is_required_and_named() {
    let missing = UpstreamTls::from_lookup(BLOCK, lookup(&[]))
        .expect_err("absent BLOCK_TLS_ENABLED must refuse")
        .to_string();
    assert!(missing.contains("BLOCK_TLS_ENABLED"), "names the variable");
    assert!(missing.contains("block.tls.enabled"), "names the chart key");
    assert_eq!(
        UpstreamTls::from_lookup(BLOCK, lookup(&[("BLOCK_TLS_ENABLED", "0")])).unwrap(),
        None
    );
}

/// Agent-prompt AP6: the first two-word prefix. The variables keep the
/// prefix's spelling, `AGENT_PROMPT_*`, and the chart key is the chart's
/// camel-case block, `agentPrompt.*`, never `agent_prompt.*`, which no values
/// file has.
#[test]
fn the_agent_prompt_timeout_and_switch_name_the_camel_case_chart_key() {
    for value in ["13", "60"] {
        let pairs = [("AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS", value)];
        let refusal = request_timeout(AGENT_PROMPT, lookup(&pairs)).expect_err("outside 14..=59");
        assert!(
            refusal.contains("AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS")
                && refusal.contains("agentPrompt.requestTimeoutSeconds"),
            "{value}: the refusal must name the variable and the chart key: {refusal}"
        );
        assert!(!refusal.contains("agent_prompt."), "{refusal}");
    }
    let pairs = [("AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS", "16")];
    assert_eq!(
        request_timeout(AGENT_PROMPT, lookup(&pairs)),
        Ok(std::time::Duration::from_secs(16))
    );
    let missing = UpstreamTls::from_lookup(AGENT_PROMPT, lookup(&[]))
        .expect_err("absent AGENT_PROMPT_TLS_ENABLED must refuse")
        .to_string();
    assert!(
        missing.contains("AGENT_PROMPT_TLS_ENABLED"),
        "names the variable"
    );
    assert!(
        missing.contains("agentPrompt.tls.enabled"),
        "names the chart key"
    );
    assert_eq!(
        UpstreamTls::from_lookup(AGENT_PROMPT, lookup(&[("AGENT_PROMPT_TLS_ENABLED", "0")]))
            .unwrap(),
        None
    );
}

/// Adr S7: `ADR_TLS_ENABLED` is required once the hop is configured, with no
/// default, and its refusal names the variable and `adr.tls.enabled`; the
/// bound refuses 13 and 19 naming `adr.requestTimeoutSeconds`, and takes 16.
#[test]
fn the_adr_switch_and_timeout_name_the_adr_chart_keys() {
    let missing = UpstreamTls::from_lookup(ADR, lookup(&[]))
        .expect_err("absent ADR_TLS_ENABLED must refuse")
        .to_string();
    assert!(missing.contains("ADR_TLS_ENABLED"), "names the variable");
    assert!(missing.contains("adr.tls.enabled"), "names the chart key");
    assert_eq!(
        UpstreamTls::from_lookup(ADR, lookup(&[("ADR_TLS_ENABLED", "0")])).unwrap(),
        None
    );
    let refusal = request_timeout(ADR, lookup(&[("ADR_REQUEST_TIMEOUT_SECONDS", "13")]))
        .expect_err("13 is below 14");
    assert!(refusal.contains("adr.requestTimeoutSeconds"), "{refusal}");
    assert_eq!(
        request_timeout(ADR, lookup(&[("ADR_REQUEST_TIMEOUT_SECONDS", "16")])),
        Ok(std::time::Duration::from_secs(16))
    );
}

/// Recall R5: `RECALL_TLS_ENABLED` is required once the hop is configured,
/// with no default, and its refusal names the variable and
/// `recall.tls.enabled`; the bound refuses 13 and 60 (dial's 14..=59; the
/// chart schema narrows it to 14..=18) naming `recall.requestTimeoutSeconds`,
/// and takes 16.
#[test]
fn the_recall_switch_and_timeout_name_the_recall_chart_keys() {
    let missing = UpstreamTls::from_lookup(RECALL, lookup(&[]))
        .expect_err("absent RECALL_TLS_ENABLED must refuse")
        .to_string();
    assert!(missing.contains("RECALL_TLS_ENABLED"), "names the variable");
    assert!(
        missing.contains("recall.tls.enabled"),
        "names the chart key"
    );
    assert_eq!(
        UpstreamTls::from_lookup(RECALL, lookup(&[("RECALL_TLS_ENABLED", "0")])).unwrap(),
        None
    );
    for out_of_range in ["13", "60"] {
        let refusal = request_timeout(
            RECALL,
            lookup(&[("RECALL_REQUEST_TIMEOUT_SECONDS", out_of_range)]),
        )
        .expect_err("outside 14..=59");
        assert!(
            refusal.contains("recall.requestTimeoutSeconds"),
            "{refusal}"
        );
    }
    assert_eq!(
        request_timeout(RECALL, lookup(&[("RECALL_REQUEST_TIMEOUT_SECONDS", "16")])),
        Ok(std::time::Duration::from_secs(16))
    );
}

/// Audit AU10: `AUDIT_TLS_ENABLED` is required once the hop is configured,
/// with no default, and its refusal names the variable and
/// `audit.tls.enabled`; the bound refuses 13 naming `audit.requestTimeoutSeconds`.
#[test]
fn the_audit_switch_and_timeout_name_the_audit_chart_keys() {
    let missing = UpstreamTls::from_lookup(AUDIT, lookup(&[]))
        .expect_err("absent AUDIT_TLS_ENABLED must refuse")
        .to_string();
    assert!(missing.contains("AUDIT_TLS_ENABLED"), "names the variable");
    assert!(missing.contains("audit.tls.enabled"), "names the chart key");
    assert_eq!(
        UpstreamTls::from_lookup(AUDIT, lookup(&[("AUDIT_TLS_ENABLED", "0")])).unwrap(),
        None
    );
    let refusal = request_timeout(AUDIT, lookup(&[("AUDIT_REQUEST_TIMEOUT_SECONDS", "13")]))
        .expect_err("13 is below 14");
    assert!(refusal.contains("audit.requestTimeoutSeconds"), "{refusal}");
}

/// Memory M6: `MEMORY_TLS_ENABLED` is required with no default, as every hop's
/// switch is, and its refusal names the variable and `memory.tls.enabled`.
#[test]
fn the_memory_tls_switch_is_required_and_named() {
    let missing = UpstreamTls::from_lookup(MEMORY, lookup(&[]))
        .expect_err("absent MEMORY_TLS_ENABLED must refuse")
        .to_string();
    assert!(missing.contains("MEMORY_TLS_ENABLED"), "names the variable");
    assert!(
        missing.contains("memory.tls.enabled"),
        "names the chart key"
    );
    assert_eq!(
        UpstreamTls::from_lookup(MEMORY, lookup(&[("MEMORY_TLS_ENABLED", "0")])).unwrap(),
        None
    );
}

/// A value that is not a whole number keeps its parse reason, which sits one
/// layer below the head as `source()`. `refusal` walks to it; `to_string` would
/// drop it.
#[test]
fn a_non_numeric_request_timeout_keeps_the_parse_reason() {
    let pairs = [("IAM_REQUEST_TIMEOUT_SECONDS", "15s")];
    let refusal = request_timeout(IAM, lookup(&pairs)).expect_err("15s must refuse");
    assert!(
        refusal.contains("IAM_REQUEST_TIMEOUT_SECONDS") && refusal.contains("invalid digit"),
        "the refusal must name the variable and carry the parse reason: {refusal}"
    );
}

/// The two edges of the accepted range come back as the duration set, and the
/// lookup is asked for this upstream's variable and no other.
#[test]
fn an_in_range_request_timeout_is_the_value_set() {
    for (value, secs) in [("14", 14), ("59", 59)] {
        let pairs = [("PROJECT_REQUEST_TIMEOUT_SECONDS", value)];
        assert_eq!(
            request_timeout(PROJECT, lookup(&pairs)),
            Ok(std::time::Duration::from_secs(secs))
        );
        assert!(request_timeout(TASK, lookup(&pairs)).is_err());
    }
}

/// yaadgaar #361: the bound on one RPC is the value `dial` was given. A 60 s
/// sentinel cannot come from any default, so this fails if the wrapper takes
/// another number.
#[tokio::test]
async fn the_task_rpc_bound_is_the_timeout_dial_was_given() {
    let bound = Duration::from_secs(60);
    let task = connect_task_bounded("localhost", 50051, None, bound)
        .await
        .unwrap();
    assert_eq!(task.timeout(), bound);
}

/// ADR-1019: the CEILING is the channel's dialled timeout, and the gateway's
/// own cut at it is [`CallError::Expired`].
///
/// Every other deadline test has the deadline bind first: task's deadline IS
/// its ceiling, and iam's and project's are far below the 30 s ceiling. This one
/// is the case where the ceiling binds, so a call site that passed the budget,
/// or `Duration::MAX`, as the ceiling turns it red — and so does classifying
/// the cut by the deadline's remaining time alone, which still has ~9 s left.
#[tokio::test]
async fn the_dialled_timeout_caps_the_stated_deadline_and_its_cut_is_expired() {
    use std::sync::{Arc, Mutex};

    use super::{CallError, Upstream};

    const CEILING: Duration = Duration::from_millis(750);
    let upstream = Upstream::new(
        tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
        CEILING,
    );
    let stated = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&stated);
    let outcome: Result<(), CallError> = upstream
        .within(Duration::from_secs(10), (), |r: tonic::Request<()>| {
            *seen.lock().unwrap() = Some(
                yadgar_dial::Deadline::from_metadata(r.metadata())
                    .remaining()
                    .expect("the request carries grpc-timeout"),
            );
            std::future::pending()
        })
        .await;
    let stated = stated.lock().unwrap().expect("the call ran");
    assert!(
        stated <= CEILING,
        "stated {stated:?}; the dialled {CEILING:?} must cap it"
    );
    assert!(
        stated >= CEILING - Duration::from_millis(100),
        "stated {stated:?}"
    );
    assert!(
        matches!(outcome, Err(CallError::Expired)),
        "the gateway's own cut at its ceiling is Expired, got {outcome:?}"
    );
}

/// A `DEADLINE_EXCEEDED` the UPSTREAM answers, well inside the deadline, is
/// its own answer and keeps its words: `task` timing out on `task-db` is not
/// this gateway timing out on `task`.
#[tokio::test]
async fn an_upstreams_own_deadline_exceeded_is_answered_not_expired() {
    use super::{CallError, Upstream};

    let upstream = Upstream::new(
        tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
        Duration::from_secs(30),
    );
    let outcome: Result<(), CallError> = upstream
        .within(
            Duration::from_secs(10),
            (),
            |_r: tonic::Request<()>| async { Err(tonic::Status::deadline_exceeded("inner")) },
        )
        .await;
    match outcome {
        Err(CallError::Answered(s)) => {
            assert_eq!(
                (s.code(), s.message()),
                (tonic::Code::DeadlineExceeded, "inner")
            )
        }
        other => panic!("expected the upstream's own answer, got {other:?}"),
    }
}
