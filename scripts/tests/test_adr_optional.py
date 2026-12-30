"""ADR S7: THE OPTIONAL ELEVENTH HOP (ADR-1851 step 1, ADR-0845, ADR-0705).

Shaped as `test_wiki_optional.py`. No estate sets `adr.host` yet, so
this release must render and boot exactly as before without it. Every `adr.*` key is optional, and
`adr.host` and `adr.port` have no chart default. So a values
file with no `adr.host` renders nothing about `adr`: no
ADR_* variable, no `adr-ca` mount or volume. The parent
chart's dial gate refuses any dial-shaped variable it cannot match to a
Service, so one stray `ADR_PORT` would turn the parent red.

Once `adr.host` is set, the hop renders as `wiki`'s does, and the
template requires `adr.tls.enabled` (a bool), `adr.port` and,
with TLS on, `adr.tls.caSecret`. Each refusal names its key.

These renders read no `chart/ci/values.yaml`: that file states `adr`,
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
    "adr.tls.enabled must be set to true or false whenever adr.host is set; "
    "it renders ADR_TLS_ENABLED (ADR-0845, ADR-0797)"
)


def render(adr, tmp_path):
    body = all_enabled()
    if adr is not None:
        body["adr"] = adr
    return helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))


def rendered(adr, tmp_path) -> tuple[dict[str, str], dict]:
    result = render(adr, tmp_path)
    assert result.returncode == 0, result.stderr
    (deployment,) = [o for o in objects(result.stdout) if o["kind"] == "Deployment"]
    return deployment_env(result.stdout), deployment["spec"]["template"]["spec"]


def refused(adr, tmp_path) -> str:
    result = render(adr, tmp_path)
    assert result.returncode != 0, result.stdout
    return result.stdout + result.stderr


def adr_names(spec: dict) -> list[str]:
    (container,) = spec["containers"]
    mounts = [m["name"] for m in container.get("volumeMounts", [])]
    volumes = [v["name"] for v in spec.get("volumes", [])]
    return [n for n in mounts + volumes if n.startswith("adr")]


def test_values_yaml_ships_no_adr_host_port_or_switch() -> None:
    adr = yaml.safe_load((CHART / "values.yaml").read_text())["adr"]
    assert "host" not in adr and "port" not in adr, adr
    assert "enabled" not in adr["tls"] and "caSecret" not in adr["tls"], adr
    assert adr["requestTimeoutSeconds"] == 16


@pytest.mark.parametrize(
    "adr",
    [None, {}, {"tls": {"enabled": True}}, {"port": 50052}],
    ids=["absent", "empty", "switch-only", "port-only"],
)
def test_no_host_renders_no_adr_variable_and_no_mount(adr, tmp_path) -> None:
    env, spec = rendered(adr, tmp_path)
    assert [k for k in env if k.startswith("ADR_")] == [], env
    assert adr_names(spec) == [], spec


def test_a_cleartext_adr_renders_its_four_variables(tmp_path) -> None:
    env, spec = rendered({"host": "adr", "port": 50052, "tls": {"enabled": False}}, tmp_path)
    assert {k: v for k, v in env.items() if k.startswith("ADR_")} == {
        "ADR_HOST": "adr",
        "ADR_PORT": "50052",
        "ADR_REQUEST_TIMEOUT_SECONDS": "16",
        "ADR_TLS_ENABLED": "0",
    }
    assert adr_names(spec) == [], spec


def test_a_tls_adr_mounts_its_own_ca(tmp_path) -> None:
    env, spec = rendered(
        {"host": "adr", "port": 50052, "tls": {"enabled": True, "caSecret": "adr-tls"}},
        tmp_path,
    )
    assert env["ADR_TLS_ENABLED"] == "1"
    assert env["ADR_TLS_CA_FILE"] == "/var/run/config/adr-ca/ca.pem"
    assert adr_names(spec) == ["adr-ca", "adr-ca"], spec
    (volume,) = [v for v in spec["volumes"] if v["name"] == "adr-ca"]
    assert volume["secret"]["secretName"] == "adr-tls"


def test_a_host_without_the_switch_is_the_template_sentence(tmp_path) -> None:
    combined = refused({"host": "adr", "port": 50052}, tmp_path)
    assert HOST_WITHOUT_SWITCH in combined, combined


def test_a_host_without_a_port_names_the_port(tmp_path) -> None:
    combined = refused({"host": "adr", "tls": {"enabled": False}}, tmp_path)
    assert "adr.port names the port of the adr service and has no default" in combined, combined


def test_tls_without_a_ca_secret_names_it(tmp_path) -> None:
    combined = refused({"host": "adr", "port": 50052, "tls": {"enabled": True}}, tmp_path)
    assert "adr.tls.caSecret holds the CA bundle adr is verified against" in combined, combined


@pytest.mark.parametrize("value", ["true", 1, None])
def test_a_switch_that_is_not_a_bool_is_refused(value, tmp_path) -> None:
    combined = refused({"host": "adr", "port": 50052, "tls": {"enabled": value}}, tmp_path)
    assert SCHEMA_WRAPPER in combined or HOST_WITHOUT_SWITCH in combined, combined


@pytest.mark.parametrize("port", [0, 65536])
def test_a_port_out_of_range_is_refused_by_name(port, tmp_path) -> None:
    combined = refused({"host": "adr", "port": port, "tls": {"enabled": False}}, tmp_path)
    assert "`adr.port`" in combined, combined


def test_an_unknown_adr_key_is_a_schema_refusal(tmp_path) -> None:
    combined = refused({"host": "adr", "port": 50052, "tls": {"enabled": False}, "hots": "x"}, tmp_path)
    assert SCHEMA_WRAPPER in combined, combined


def test_the_network_policy_renders_no_egress_for_adr(tmp_path) -> None:
    """Module egress policies are declined (`networkpolicy.yaml`), so a
    configured adr adds no egress rule: the `adr` chart's ingress admits
    the gateway instead (the adr chart's `networkPolicy.clients`). `networkpolicy.yaml` is unchanged."""
    body = all_enabled()
    body["adr"] = {"host": "adr", "port": 50052, "tls": {"enabled": False}}
    body["networkPolicy"] = {"enabled": True, "clients": [{"podSelector": {"matchLabels": {"app": "edge"}}}]}
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr
    policies = [o for o in objects(result.stdout) if o["kind"] == "NetworkPolicy"]
    assert policies, "the chart renders its NetworkPolicy"
    for policy in policies:
        assert "egress" not in policy["spec"], policy
        assert "adr" not in yaml.safe_dump(policy), policy
