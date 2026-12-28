"""AUDIT AU10: THE OPTIONAL TENTH HOP (ADR-1851 step 1, ADR-0845, ADR-0705).

Shaped as `test_agent_prompt_optional.py`. No estate sets `audit.host` yet, so
this release must render and boot exactly as before without it. Every `audit.*` key is optional, and
`audit.host` and `audit.port` have no chart default. So a values
file with no `audit.host` renders nothing about `audit`: no
AUDIT_* variable, no `audit-ca` mount or volume. The parent
chart's dial gate refuses any dial-shaped variable it cannot match to a
Service, so one stray `AUDIT_PORT` would turn the parent red.

Once `audit.host` is set, the hop renders as `wiki`'s does, and the
template requires `audit.tls.enabled` (a bool), `audit.port` and,
with TLS on, `audit.tls.caSecret`. Each refusal names its key.

These renders read no `chart/ci/values.yaml`: that file states `audit`,
and the absent case is the point here.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import pytest
import yaml

from test_adr_0845_tls_required import (
    SCHEMA_WRAPPER,
    all_enabled,
    deployment_env,
    write_overlay,
)
from test_render_checks import CHART, CHART_NAME, helm, objects

HOST_WITHOUT_SWITCH = (
    "audit.tls.enabled must be set to true or false whenever audit.host is set; "
    "it renders AUDIT_TLS_ENABLED (ADR-0845, ADR-0797)"
)


def render(audit, tmp_path):
    body = all_enabled()
    if audit is not None:
        body["audit"] = audit
    return helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))


def rendered(audit, tmp_path) -> tuple[dict[str, str], dict]:
    result = render(audit, tmp_path)
    assert result.returncode == 0, result.stderr
    (deployment,) = [o for o in objects(result.stdout) if o["kind"] == "Deployment"]
    return deployment_env(result.stdout), deployment["spec"]["template"]["spec"]


def refused(audit, tmp_path) -> str:
    result = render(audit, tmp_path)
    assert result.returncode != 0, result.stdout
    return result.stdout + result.stderr


def audit_names(spec: dict) -> list[str]:
    (container,) = spec["containers"]
    mounts = [m["name"] for m in container.get("volumeMounts", [])]
    volumes = [v["name"] for v in spec.get("volumes", [])]
    return [n for n in mounts + volumes if n.startswith("audit")]


def test_values_yaml_ships_no_audit_host_port_or_switch() -> None:
    audit = yaml.safe_load((CHART / "values.yaml").read_text())["audit"]
    assert "host" not in audit and "port" not in audit, audit
    assert "enabled" not in audit["tls"] and "caSecret" not in audit["tls"], audit
    assert audit["requestTimeoutSeconds"] == 16


@pytest.mark.parametrize(
    "audit",
    [None, {}, {"tls": {"enabled": True}}, {"port": 50052}],
    ids=["absent", "empty", "switch-only", "port-only"],
)
def test_no_host_renders_no_audit_variable_and_no_mount(audit, tmp_path) -> None:
    env, spec = rendered(audit, tmp_path)
    assert [k for k in env if k.startswith("AUDIT_")] == [], env
    assert audit_names(spec) == [], spec


def test_a_cleartext_audit_renders_its_four_variables(tmp_path) -> None:
    env, spec = rendered({"host": "audit", "port": 50052, "tls": {"enabled": False}}, tmp_path)
    assert {k: v for k, v in env.items() if k.startswith("AUDIT_")} == {
        "AUDIT_HOST": "audit",
        "AUDIT_PORT": "50052",
        "AUDIT_REQUEST_TIMEOUT_SECONDS": "16",
        "AUDIT_TLS_ENABLED": "0",
    }
    assert audit_names(spec) == [], spec


def test_a_tls_audit_mounts_its_own_ca(tmp_path) -> None:
    env, spec = rendered(
        {"host": "audit", "port": 50052, "tls": {"enabled": True, "caSecret": "audit-tls"}},
        tmp_path,
    )
    assert env["AUDIT_TLS_ENABLED"] == "1"
    assert env["AUDIT_TLS_CA_FILE"] == "/var/run/config/audit-ca/ca.pem"
    assert audit_names(spec) == ["audit-ca", "audit-ca"], spec
    (volume,) = [v for v in spec["volumes"] if v["name"] == "audit-ca"]
    assert volume["secret"]["secretName"] == "audit-tls"


def test_a_host_without_the_switch_is_the_template_sentence(tmp_path) -> None:
    combined = refused({"host": "audit", "port": 50052}, tmp_path)
    assert HOST_WITHOUT_SWITCH in combined, combined


def test_a_host_without_a_port_names_the_port(tmp_path) -> None:
    combined = refused({"host": "audit", "tls": {"enabled": False}}, tmp_path)
    assert "audit.port names the port of the audit service and has no default" in combined, combined


def test_tls_without_a_ca_secret_names_it(tmp_path) -> None:
    combined = refused({"host": "audit", "port": 50052, "tls": {"enabled": True}}, tmp_path)
    assert "audit.tls.caSecret holds the CA bundle audit is verified against" in combined, combined


@pytest.mark.parametrize("value", ["true", 1, None])
def test_a_switch_that_is_not_a_bool_is_refused(value, tmp_path) -> None:
    combined = refused({"host": "audit", "port": 50052, "tls": {"enabled": value}}, tmp_path)
    assert SCHEMA_WRAPPER in combined or HOST_WITHOUT_SWITCH in combined, combined


@pytest.mark.parametrize("port", [0, 65536])
def test_a_port_out_of_range_is_refused_by_name(port, tmp_path) -> None:
    combined = refused({"host": "audit", "port": port, "tls": {"enabled": False}}, tmp_path)
    assert "`audit.port`" in combined, combined


def test_an_unknown_audit_key_is_a_schema_refusal(tmp_path) -> None:
    combined = refused({"host": "audit", "port": 50052, "tls": {"enabled": False}, "hots": "x"}, tmp_path)
    assert SCHEMA_WRAPPER in combined, combined


def test_the_network_policy_renders_no_egress_for_audit(tmp_path) -> None:
    """Module egress policies are declined (`networkpolicy.yaml`), so a
    configured audit adds no egress rule: the `audit` chart's ingress admits
    the gateway instead (audit AU6, P7). `networkpolicy.yaml` is unchanged."""
    body = all_enabled()
    body["audit"] = {"host": "audit", "port": 50052, "tls": {"enabled": False}}
    body["networkPolicy"] = {"enabled": True, "clients": [{"podSelector": {"matchLabels": {"app": "edge"}}}]}
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr
    policies = [o for o in objects(result.stdout) if o["kind"] == "NetworkPolicy"]
    assert policies, "the chart renders its NetworkPolicy"
    for policy in policies:
        assert "egress" not in policy["spec"], policy
        assert "audit" not in yaml.safe_dump(policy) and "audit" not in yaml.safe_dump(policy), policy
