"""RECALL R5: THE OPTIONAL TWELFTH HOP (ADR-1851 step 1, ADR-0845, ADR-0705).

Shaped as `test_adr_optional.py`. No estate sets `recall.host` yet, so
this release must render and boot exactly as before without it. Every `recall.*` key is optional, and
`recall.host` and `recall.port` have no chart default. So a values
file with no `recall.host` renders nothing about `recall`: no
RECALL_* variable, no `recall-ca` mount or volume. The parent
chart's dial gate refuses any dial-shaped variable it cannot match to a
Service, so one stray `RECALL_PORT` would turn the parent red.

Once `recall.host` is set, the hop renders as `wiki`'s does, and the
template requires `recall.tls.enabled` (a bool), `recall.port` and,
with TLS on, `recall.tls.caSecret`. Each refusal names its key.

These renders read no `chart/ci/values.yaml`: that file states `recall`,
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
    "recall.tls.enabled must be set to true or false whenever recall.host is set; "
    "it renders RECALL_TLS_ENABLED (ADR-0845, ADR-0797)"
)


def render(recall, tmp_path):
    body = all_enabled()
    if recall is not None:
        body["recall"] = recall
    return helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))


def rendered(recall, tmp_path) -> tuple[dict[str, str], dict]:
    result = render(recall, tmp_path)
    assert result.returncode == 0, result.stderr
    (deployment,) = [o for o in objects(result.stdout) if o["kind"] == "Deployment"]
    return deployment_env(result.stdout), deployment["spec"]["template"]["spec"]


def refused(recall, tmp_path) -> str:
    result = render(recall, tmp_path)
    assert result.returncode != 0, result.stdout
    return result.stdout + result.stderr


def recall_names(spec: dict) -> list[str]:
    (container,) = spec["containers"]
    mounts = [m["name"] for m in container.get("volumeMounts", [])]
    volumes = [v["name"] for v in spec.get("volumes", [])]
    return [n for n in mounts + volumes if n.startswith("recall")]


def test_values_yaml_ships_no_recall_host_port_or_switch() -> None:
    recall = yaml.safe_load((CHART / "values.yaml").read_text())["recall"]
    assert "host" not in recall and "port" not in recall, recall
    assert "enabled" not in recall["tls"] and "caSecret" not in recall["tls"], recall
    assert recall["requestTimeoutSeconds"] == 16
    # D77: one hour by default, configurable down; ADR-1667: 131,072 bytes.
    assert recall["handleTtlSeconds"] == 3600
    assert recall["handleMaxBytes"] == 131072


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("handleTtlSeconds", 59),
        ("handleTtlSeconds", 3601),
        ("handleMaxBytes", 0),
        ("handleMaxBytes", 131073),
        ("requestTimeoutSeconds", 13),
        ("requestTimeoutSeconds", 19),
    ],
)
def test_a_knob_outside_its_range_is_a_schema_refusal(key, value, tmp_path) -> None:
    combined = refused(
        {"host": "recall", "port": 50052, "tls": {"enabled": False}, key: value}, tmp_path
    )
    assert SCHEMA_WRAPPER in combined, combined


def test_a_lowered_ttl_and_cap_render_as_stated(tmp_path) -> None:
    env, _ = rendered(
        {
            "host": "recall",
            "port": 50052,
            "tls": {"enabled": False},
            "handleTtlSeconds": 60,
            "handleMaxBytes": 4096,
        },
        tmp_path,
    )
    assert env["RECALL_HANDLE_TTL_SECONDS"] == "60"
    assert env["RECALL_HANDLE_MAX_BYTES"] == "4096"


@pytest.mark.parametrize(
    "recall",
    [None, {}, {"tls": {"enabled": True}}, {"port": 50052}],
    ids=["absent", "empty", "switch-only", "port-only"],
)
def test_no_host_renders_no_recall_variable_and_no_mount(recall, tmp_path) -> None:
    env, spec = rendered(recall, tmp_path)
    assert [k for k in env if k.startswith("RECALL_")] == [], env
    assert recall_names(spec) == [], spec


def test_a_cleartext_recall_renders_its_six_variables(tmp_path) -> None:
    env, spec = rendered({"host": "recall", "port": 50052, "tls": {"enabled": False}}, tmp_path)
    assert {k: v for k, v in env.items() if k.startswith("RECALL_")} == {
        "RECALL_HOST": "recall",
        "RECALL_PORT": "50052",
        "RECALL_REQUEST_TIMEOUT_SECONDS": "16",
        "RECALL_HANDLE_TTL_SECONDS": "3600",
        "RECALL_HANDLE_MAX_BYTES": "131072",
        "RECALL_TLS_ENABLED": "0",
    }
    assert recall_names(spec) == [], spec


def test_a_tls_recall_mounts_its_own_ca(tmp_path) -> None:
    env, spec = rendered(
        {"host": "recall", "port": 50052, "tls": {"enabled": True, "caSecret": "recall-tls"}},
        tmp_path,
    )
    assert env["RECALL_TLS_ENABLED"] == "1"
    assert env["RECALL_TLS_CA_FILE"] == "/var/run/config/recall-ca/ca.pem"
    assert recall_names(spec) == ["recall-ca", "recall-ca"], spec
    (volume,) = [v for v in spec["volumes"] if v["name"] == "recall-ca"]
    assert volume["secret"]["secretName"] == "recall-tls"


def test_a_host_without_the_switch_is_the_template_sentence(tmp_path) -> None:
    combined = refused({"host": "recall", "port": 50052}, tmp_path)
    assert HOST_WITHOUT_SWITCH in combined, combined


def test_a_host_without_a_port_names_the_port(tmp_path) -> None:
    combined = refused({"host": "recall", "tls": {"enabled": False}}, tmp_path)
    assert "recall.port names the port of the recall service and has no default" in combined, combined


def test_tls_without_a_ca_secret_names_it(tmp_path) -> None:
    combined = refused({"host": "recall", "port": 50052, "tls": {"enabled": True}}, tmp_path)
    assert "recall.tls.caSecret holds the CA bundle recall is verified against" in combined, combined


@pytest.mark.parametrize("value", ["true", 1, None])
def test_a_switch_that_is_not_a_bool_is_refused(value, tmp_path) -> None:
    combined = refused({"host": "recall", "port": 50052, "tls": {"enabled": value}}, tmp_path)
    assert SCHEMA_WRAPPER in combined or HOST_WITHOUT_SWITCH in combined, combined


@pytest.mark.parametrize("port", [0, 65536])
def test_a_port_out_of_range_is_refused_by_name(port, tmp_path) -> None:
    combined = refused({"host": "recall", "port": port, "tls": {"enabled": False}}, tmp_path)
    assert "`recall.port`" in combined, combined


def test_an_unknown_recall_key_is_a_schema_refusal(tmp_path) -> None:
    combined = refused({"host": "recall", "port": 50052, "tls": {"enabled": False}, "hots": "x"}, tmp_path)
    assert SCHEMA_WRAPPER in combined, combined


def test_the_network_policy_renders_no_egress_for_recall(tmp_path) -> None:
    """Module egress policies are declined (`networkpolicy.yaml`), so a
    configured recall adds no egress rule: the `recall` chart's ingress admits
    the gateway instead (the recall chart's `networkPolicy.clients`). `networkpolicy.yaml` is unchanged."""
    body = all_enabled()
    body["recall"] = {"host": "recall", "port": 50052, "tls": {"enabled": False}}
    body["networkPolicy"] = {"enabled": True, "clients": [{"podSelector": {"matchLabels": {"app": "edge"}}}]}
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr
    policies = [o for o in objects(result.stdout) if o["kind"] == "NetworkPolicy"]
    assert policies, "the chart renders its NetworkPolicy"
    for policy in policies:
        assert "egress" not in policy["spec"], policy
        assert "recall" not in yaml.safe_dump(policy), policy
