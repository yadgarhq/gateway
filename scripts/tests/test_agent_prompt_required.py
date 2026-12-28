"""AGENT-PROMPT: THE REQUIRED NINTH HOP (ADR-1851 step 3, ADR-0845, ADR-0705).

Step 1 (agent-prompt AP6) landed every `agentPrompt.*` key optional. The parent
chart (chart#155) and argocd (argocd#356) now state `agentPrompt.host`,
`agentPrompt.port` and `agentPrompt.tls`, so this release makes them required,
as `block`'s are (block B6). A values file with no `agentPrompt.host` is
refused at render, naming the key. `agentPrompt.port` has no chart default, so
it is required with the host. `agentPrompt.tls.enabled` is schema-required with
no default (ADR-0845) and `agentPrompt.tls.caSecret` is template-required when
TLS is on.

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
    "agentPrompt.tls.enabled must be set to true or false; "
    "it renders AGENT_PROMPT_TLS_ENABLED (ADR-0845, ADR-0797)"
)
NO_HOST = "agentPrompt.host names the agent-prompt service the seven agent-prompt tools are sent to and has no default"
STATED = {"host": "agent-prompt", "port": 50052, "tls": {"enabled": True, "caSecret": "agent-prompt-tls"}}


def render(agent_prompt, tmp_path):
    """`agent_prompt` None leaves the key out of the overlay entirely."""
    body = all_enabled()
    body.pop("agentPrompt", None)
    if agent_prompt is not None:
        body["agentPrompt"] = agent_prompt
    return helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))


def rendered(agent_prompt, tmp_path) -> tuple[dict[str, str], dict]:
    result = render(agent_prompt, tmp_path)
    assert result.returncode == 0, result.stderr
    (deployment,) = [o for o in objects(result.stdout) if o["kind"] == "Deployment"]
    return deployment_env(result.stdout), deployment["spec"]["template"]["spec"]


def refused(agent_prompt, tmp_path) -> str:
    result = render(agent_prompt, tmp_path)
    assert result.returncode != 0, result.stdout
    return result.stdout + result.stderr


def agent_prompt_names(spec: dict) -> list[str]:
    (container,) = spec["containers"]
    mounts = [m["name"] for m in container.get("volumeMounts", [])]
    volumes = [v["name"] for v in spec.get("volumes", [])]
    return [n for n in mounts + volumes if n.startswith("agent-prompt")]


def test_values_yaml_ships_no_agent_prompt_host_port_or_switch() -> None:
    agent_prompt = yaml.safe_load((CHART / "values.yaml").read_text())["agentPrompt"]
    assert "host" not in agent_prompt and "port" not in agent_prompt, agent_prompt
    assert "enabled" not in agent_prompt["tls"] and "caSecret" not in agent_prompt["tls"], agent_prompt
    assert agent_prompt["requestTimeoutSeconds"] == 16


@pytest.mark.parametrize(
    "agent_prompt",
    [None, {}, {"tls": {"enabled": True}}, {"port": 50052}, {"tls": {"enabled": False}, "port": 50052}],
    ids=["absent", "empty", "switch-only", "port-only", "switch-and-port"],
)
def test_no_host_is_refused_naming_the_host(agent_prompt, tmp_path) -> None:
    combined = refused(agent_prompt, tmp_path)
    assert NO_HOST in combined or HOST_WITHOUT_SWITCH in combined or SCHEMA_WRAPPER in combined, combined
    assert "agentPrompt" in combined, combined


def test_an_absent_host_with_the_rest_stated_is_the_host_sentence(tmp_path) -> None:
    combined = refused({"port": 50052, "tls": {"enabled": False}}, tmp_path)
    assert NO_HOST in combined, combined


def test_a_cleartext_agent_prompt_renders_its_four_variables(tmp_path) -> None:
    env, spec = rendered({"host": "agent-prompt", "port": 50052, "tls": {"enabled": False}}, tmp_path)
    assert {k: v for k, v in env.items() if k.startswith("AGENT_PROMPT_")} == {
        "AGENT_PROMPT_HOST": "agent-prompt",
        "AGENT_PROMPT_PORT": "50052",
        "AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS": "16",
        "AGENT_PROMPT_TLS_ENABLED": "0",
    }
    assert agent_prompt_names(spec) == [], spec


def test_a_tls_agent_prompt_mounts_its_own_ca(tmp_path) -> None:
    env, spec = rendered(STATED, tmp_path)
    assert env["AGENT_PROMPT_TLS_ENABLED"] == "1"
    assert env["AGENT_PROMPT_TLS_CA_FILE"] == "/var/run/config/agent-prompt-ca/ca.pem"
    assert agent_prompt_names(spec) == ["agent-prompt-ca", "agent-prompt-ca"], spec
    (volume,) = [v for v in spec["volumes"] if v["name"] == "agent-prompt-ca"]
    assert volume["secret"]["secretName"] == "agent-prompt-tls"


def test_a_host_without_the_switch_is_refused(tmp_path) -> None:
    combined = refused({"host": "agent-prompt", "port": 50052}, tmp_path)
    assert HOST_WITHOUT_SWITCH in combined or SCHEMA_WRAPPER in combined, combined
    assert "agentPrompt" in combined, combined


def test_a_host_without_a_port_names_the_port(tmp_path) -> None:
    combined = refused({"host": "agent-prompt", "tls": {"enabled": False}}, tmp_path)
    assert "agentPrompt.port names the port of the agent-prompt service and has no default" in combined, combined


def test_tls_without_a_ca_secret_names_it(tmp_path) -> None:
    combined = refused({"host": "agent-prompt", "port": 50052, "tls": {"enabled": True}}, tmp_path)
    assert "agentPrompt.tls.caSecret holds the CA bundle agent-prompt is verified against" in combined, combined


@pytest.mark.parametrize("value", ["true", 1, None])
def test_a_switch_that_is_not_a_bool_is_refused(value, tmp_path) -> None:
    combined = refused({"host": "agent-prompt", "port": 50052, "tls": {"enabled": value}}, tmp_path)
    assert SCHEMA_WRAPPER in combined or HOST_WITHOUT_SWITCH in combined, combined


@pytest.mark.parametrize("port", [0, 65536])
def test_a_port_out_of_range_is_refused_by_name(port, tmp_path) -> None:
    combined = refused({"host": "agent-prompt", "port": port, "tls": {"enabled": False}}, tmp_path)
    assert "`agentPrompt.port`" in combined, combined


def test_an_unknown_agent_prompt_key_is_a_schema_refusal(tmp_path) -> None:
    combined = refused({"host": "agent-prompt", "port": 50052, "tls": {"enabled": False}, "hots": "x"}, tmp_path)
    assert SCHEMA_WRAPPER in combined, combined


def test_the_network_policy_renders_no_egress_for_agent_prompt(tmp_path) -> None:
    """Module egress policies are declined (`networkpolicy.yaml`), so a
    configured agent-prompt adds no egress rule: the `agent-prompt` chart's
    `networkPolicy.clients` admits the gateway instead (agent-prompt AP5)."""
    body = all_enabled()
    body["agentPrompt"] = {"host": "agent-prompt", "port": 50052, "tls": {"enabled": False}}
    body["networkPolicy"] = {"enabled": True, "clients": [{"podSelector": {"matchLabels": {"app": "edge"}}}]}
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr
    policies = [o for o in objects(result.stdout) if o["kind"] == "NetworkPolicy"]
    assert policies, "the chart renders its NetworkPolicy"
    for policy in policies:
        assert "egress" not in policy["spec"], policy
        assert "agent-prompt" not in yaml.safe_dump(policy) and "agentPrompt" not in yaml.safe_dump(policy), policy
