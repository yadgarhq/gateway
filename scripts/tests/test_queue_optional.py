"""QUEUE QU8: THE OPTIONAL SEVENTH HOP (ADR-1851 step 1, ADR-0845, ADR-0705).

Shaped as `wiki` is (`test_wiki_optional.py`). Every `queue.*` key is
optional, and `queue.host` and `queue.port` have no chart default. So a values
file with no `queue.host` renders nothing about `queue`: no QUEUE_* variable,
no `queue-ca` mount or volume. The parent chart's dial gate refuses any
dial-shaped variable it cannot match to a Service.

Once `queue.host` is set, the hop renders its host, port, the three notice
knobs and the TLS switch, and the template requires `queue.tls.enabled` (a
bool), `queue.port` and, with TLS on, `queue.tls.caSecret`.

These renders read no `chart/ci/values.yaml`: that file states `queue`.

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
    "queue.tls.enabled must be set to true or false whenever queue.host is set; "
    "it renders QUEUE_TLS_ENABLED (ADR-0845, ADR-0797)"
)


def render(queue, tmp_path):
    body = all_enabled()
    if queue is not None:
        body["queue"] = queue
    return helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))


def rendered(queue, tmp_path) -> tuple[dict[str, str], dict]:
    result = render(queue, tmp_path)
    assert result.returncode == 0, result.stderr
    (deployment,) = [o for o in objects(result.stdout) if o["kind"] == "Deployment"]
    return deployment_env(result.stdout), deployment["spec"]["template"]["spec"]


def refused(queue, tmp_path) -> str:
    result = render(queue, tmp_path)
    assert result.returncode != 0, result.stdout
    return result.stdout + result.stderr


def queue_names(spec: dict) -> list[str]:
    (container,) = spec["containers"]
    mounts = [m["name"] for m in container.get("volumeMounts", [])]
    volumes = [v["name"] for v in spec.get("volumes", [])]
    return [n for n in mounts + volumes if n.startswith("queue")]


def test_values_yaml_ships_no_queue_host_port_or_switch() -> None:
    queue = yaml.safe_load((CHART / "values.yaml").read_text())["queue"]
    assert "host" not in queue and "port" not in queue, queue
    assert "enabled" not in queue["tls"] and "caSecret" not in queue["tls"], queue
    assert queue["noticeTimeoutMilliseconds"] == 250
    assert queue["noticeBreakerFailures"] == 5
    assert queue["noticeBreakerSeconds"] == 30


@pytest.mark.parametrize(
    "queue",
    [None, {}, {"tls": {"enabled": True}}, {"port": 50052}],
    ids=["absent", "empty", "switch-only", "port-only"],
)
def test_no_host_renders_no_queue_variable_and_no_mount(queue, tmp_path) -> None:
    env, spec = rendered(queue, tmp_path)
    assert [k for k in env if k.startswith("QUEUE_")] == [], env
    assert queue_names(spec) == [], spec


def test_a_cleartext_queue_renders_its_six_variables(tmp_path) -> None:
    env, spec = rendered({"host": "queue", "port": 50052, "tls": {"enabled": False}}, tmp_path)
    assert {k: v for k, v in env.items() if k.startswith("QUEUE_")} == {
        "QUEUE_HOST": "queue",
        "QUEUE_PORT": "50052",
        "QUEUE_NOTICE_TIMEOUT_MILLISECONDS": "250",
        "QUEUE_NOTICE_BREAKER_FAILURES": "5",
        "QUEUE_NOTICE_BREAKER_SECONDS": "30",
        "QUEUE_TLS_ENABLED": "0",
    }
    assert queue_names(spec) == [], spec


def test_a_tls_queue_mounts_its_own_ca(tmp_path) -> None:
    env, spec = rendered(
        {"host": "queue", "port": 50052, "tls": {"enabled": True, "caSecret": "queue-tls"}},
        tmp_path,
    )
    assert env["QUEUE_TLS_ENABLED"] == "1"
    assert env["QUEUE_TLS_CA_FILE"] == "/var/run/config/queue-ca/ca.pem"
    assert queue_names(spec) == ["queue-ca", "queue-ca"], spec
    (volume,) = [v for v in spec["volumes"] if v["name"] == "queue-ca"]
    assert volume["secret"]["secretName"] == "queue-tls"


def test_a_host_without_the_switch_is_the_template_sentence(tmp_path) -> None:
    combined = refused({"host": "queue", "port": 50052}, tmp_path)
    assert HOST_WITHOUT_SWITCH in combined, combined


def test_a_host_without_a_port_names_the_port(tmp_path) -> None:
    combined = refused({"host": "queue", "tls": {"enabled": False}}, tmp_path)
    assert "queue.port names the port of the queue service and has no default" in combined, combined


def test_tls_without_a_ca_secret_names_it(tmp_path) -> None:
    combined = refused({"host": "queue", "port": 50052, "tls": {"enabled": True}}, tmp_path)
    assert "queue.tls.caSecret holds the CA bundle queue is verified against" in combined, combined


@pytest.mark.parametrize("value", ["true", 1, None])
def test_a_switch_that_is_not_a_bool_is_refused(value, tmp_path) -> None:
    combined = refused({"host": "queue", "port": 50052, "tls": {"enabled": value}}, tmp_path)
    assert SCHEMA_WRAPPER in combined or HOST_WITHOUT_SWITCH in combined, combined


@pytest.mark.parametrize("port", [0, 65536])
def test_a_port_out_of_range_is_refused_by_name(port, tmp_path) -> None:
    combined = refused({"host": "queue", "port": port, "tls": {"enabled": False}}, tmp_path)
    assert "`queue.port`" in combined, combined


@pytest.mark.parametrize(
    "key,value",
    [
        ("noticeTimeoutMilliseconds", 49),
        ("noticeTimeoutMilliseconds", 1001),
        ("noticeBreakerFailures", 0),
        ("noticeBreakerFailures", 101),
        ("noticeBreakerSeconds", 0),
        ("noticeBreakerSeconds", 601),
    ],
)
def test_a_knob_outside_its_bounds_is_a_schema_refusal(key, value, tmp_path) -> None:
    combined = refused({"host": "queue", "port": 50052, "tls": {"enabled": False}, key: value}, tmp_path)
    assert SCHEMA_WRAPPER in combined, combined


def test_an_unknown_queue_key_is_a_schema_refusal(tmp_path) -> None:
    combined = refused({"host": "queue", "port": 50052, "tls": {"enabled": False}, "hots": "x"}, tmp_path)
    assert SCHEMA_WRAPPER in combined, combined


def test_the_network_policy_renders_no_egress_for_queue(tmp_path) -> None:
    """Module egress policies are declined, so a configured queue adds no
    egress rule: `queue`'s chart lists the gateway in `networkPolicy.clients`
    (QU5)."""
    body = all_enabled()
    body["queue"] = {"host": "queue", "port": 50052, "tls": {"enabled": False}}
    body["networkPolicy"] = {"enabled": True, "clients": [{"podSelector": {"matchLabels": {"app": "edge"}}}]}
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr
    policies = [o for o in objects(result.stdout) if o["kind"] == "NetworkPolicy"]
    assert policies, "the chart renders its NetworkPolicy"
    for policy in policies:
        assert "egress" not in policy["spec"], policy
        assert "queue" not in yaml.safe_dump(policy), policy
