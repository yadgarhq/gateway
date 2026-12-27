"""WIKI W6: THE OPTIONAL SIXTH HOP (ADR-1851 step 1, ADR-0845, ADR-0705).

Every `wiki.*` key is optional, and `wiki.host` and `wiki.port` have no chart
default. So a values file with no `wiki.host` renders nothing about `wiki`: no
WIKI_* variable, no `wiki-ca` mount or volume. The parent chart's dial gate
(yadgarhq/chart `test_dial_agreement.py`) refuses any dial-shaped variable it
cannot match to a Service, so one stray `WIKI_PORT` would turn the parent red.

Once `wiki.host` is set, the hop renders as `memory`'s does, and the template
requires `wiki.tls.enabled` (a bool), `wiki.port` and, with TLS on,
`wiki.tls.caSecret`. Each refusal names its key.

These renders read no `chart/ci/values.yaml`: that file states `wiki`, and the
absent case is the point here.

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
    "wiki.tls.enabled must be set to true or false whenever wiki.host is set; "
    "it renders WIKI_TLS_ENABLED (ADR-0845, ADR-0797)"
)


def render(wiki, tmp_path):
    body = all_enabled()
    if wiki is not None:
        body["wiki"] = wiki
    return helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))


def rendered(wiki, tmp_path) -> tuple[dict[str, str], dict]:
    result = render(wiki, tmp_path)
    assert result.returncode == 0, result.stderr
    (deployment,) = [o for o in objects(result.stdout) if o["kind"] == "Deployment"]
    return deployment_env(result.stdout), deployment["spec"]["template"]["spec"]


def refused(wiki, tmp_path) -> str:
    result = render(wiki, tmp_path)
    assert result.returncode != 0, result.stdout
    return result.stdout + result.stderr


def wiki_names(spec: dict) -> list[str]:
    (container,) = spec["containers"]
    mounts = [m["name"] for m in container.get("volumeMounts", [])]
    volumes = [v["name"] for v in spec.get("volumes", [])]
    return [n for n in mounts + volumes if n.startswith("wiki")]


def test_values_yaml_ships_no_wiki_host_port_or_switch() -> None:
    wiki = yaml.safe_load((CHART / "values.yaml").read_text())["wiki"]
    assert "host" not in wiki and "port" not in wiki, wiki
    assert "enabled" not in wiki["tls"] and "caSecret" not in wiki["tls"], wiki
    assert wiki["requestTimeoutSeconds"] == 16


@pytest.mark.parametrize(
    "wiki",
    [None, {}, {"tls": {"enabled": True}}, {"port": 50052}],
    ids=["absent", "empty", "switch-only", "port-only"],
)
def test_no_host_renders_no_wiki_variable_and_no_mount(wiki, tmp_path) -> None:
    env, spec = rendered(wiki, tmp_path)
    assert [k for k in env if k.startswith("WIKI_")] == [], env
    assert wiki_names(spec) == [], spec


def test_a_cleartext_wiki_renders_its_four_variables(tmp_path) -> None:
    env, spec = rendered({"host": "wiki", "port": 50052, "tls": {"enabled": False}}, tmp_path)
    assert {k: v for k, v in env.items() if k.startswith("WIKI_")} == {
        "WIKI_HOST": "wiki",
        "WIKI_PORT": "50052",
        "WIKI_REQUEST_TIMEOUT_SECONDS": "16",
        "WIKI_TLS_ENABLED": "0",
    }
    assert wiki_names(spec) == [], spec


def test_a_tls_wiki_mounts_its_own_ca(tmp_path) -> None:
    env, spec = rendered(
        {"host": "wiki", "port": 50052, "tls": {"enabled": True, "caSecret": "wiki-tls"}},
        tmp_path,
    )
    assert env["WIKI_TLS_ENABLED"] == "1"
    assert env["WIKI_TLS_CA_FILE"] == "/var/run/config/wiki-ca/ca.pem"
    assert wiki_names(spec) == ["wiki-ca", "wiki-ca"], spec
    (volume,) = [v for v in spec["volumes"] if v["name"] == "wiki-ca"]
    assert volume["secret"]["secretName"] == "wiki-tls"


def test_a_host_without_the_switch_is_the_template_sentence(tmp_path) -> None:
    combined = refused({"host": "wiki", "port": 50052}, tmp_path)
    assert HOST_WITHOUT_SWITCH in combined, combined


def test_a_host_without_a_port_names_the_port(tmp_path) -> None:
    combined = refused({"host": "wiki", "tls": {"enabled": False}}, tmp_path)
    assert "wiki.port names the port of the wiki service and has no default" in combined, combined


def test_tls_without_a_ca_secret_names_it(tmp_path) -> None:
    combined = refused({"host": "wiki", "port": 50052, "tls": {"enabled": True}}, tmp_path)
    assert "wiki.tls.caSecret holds the CA bundle wiki is verified against" in combined, combined


@pytest.mark.parametrize("value", ["true", 1, None])
def test_a_switch_that_is_not_a_bool_is_refused(value, tmp_path) -> None:
    combined = refused({"host": "wiki", "port": 50052, "tls": {"enabled": value}}, tmp_path)
    assert SCHEMA_WRAPPER in combined or HOST_WITHOUT_SWITCH in combined, combined


@pytest.mark.parametrize("port", [0, 65536])
def test_a_port_out_of_range_is_refused_by_name(port, tmp_path) -> None:
    combined = refused({"host": "wiki", "port": port, "tls": {"enabled": False}}, tmp_path)
    assert "`wiki.port`" in combined, combined


def test_an_unknown_wiki_key_is_a_schema_refusal(tmp_path) -> None:
    combined = refused({"host": "wiki", "port": 50052, "tls": {"enabled": False}, "hots": "x"}, tmp_path)
    assert SCHEMA_WRAPPER in combined, combined


def test_the_network_policy_renders_no_egress_for_wiki(tmp_path) -> None:
    """Module egress policies are declined (`networkpolicy.yaml`), so a
    configured wiki adds no egress rule: the `wiki` chart's
    `networkPolicy.clients` admits the gateway instead (wiki W5, P8)."""
    body = all_enabled()
    body["wiki"] = {"host": "wiki", "port": 50052, "tls": {"enabled": False}}
    body["networkPolicy"] = {"enabled": True, "clients": [{"podSelector": {"matchLabels": {"app": "edge"}}}]}
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr
    policies = [o for o in objects(result.stdout) if o["kind"] == "NetworkPolicy"]
    assert policies, "the chart renders its NetworkPolicy"
    for policy in policies:
        assert "egress" not in policy["spec"], policy
        assert "wiki" not in yaml.safe_dump(policy), policy
