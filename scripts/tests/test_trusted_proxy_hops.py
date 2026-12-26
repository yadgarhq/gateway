"""`sourceAddress.trustedProxyHops` renders `YADGAR_TRUSTED_PROXY_HOPS`, and a
null value must reach the binary as the EMPTY instruction, never as the string
"null" (yaadgaar 280).

An empty value is the documented closed posture (ADR-0491, D80): the gateway
records no source address and bounds the credential endpoints per observed hop.
A YAML `null` in an overlay makes helm DELETE the key during coalescing, so the
template's `quote` sees nil and renders a bare `value:`. Kubernetes stores that
as an EnvVar with no value, which the container receives as the empty string —
`TrustBoundary::Undeclared`. The string "null" would instead be refused at boot
as not a number (`src/source/tests.rs` pins that half).

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import pytest
import yaml

from test_adr_0845_tls_required import all_enabled, write_overlay
from test_render_checks import CHART, CHART_NAME, helm, objects

VAR = "YADGAR_TRUSTED_PROXY_HOPS"


def rendered_entry(body, tmp_path) -> dict:
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr
    (deployment,) = [o for o in objects(result.stdout) if o["kind"] == "Deployment"]
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    (entry,) = [e for e in container.get("env", []) if e["name"] == VAR]
    return entry


def test_the_default_renders_the_empty_instruction(tmp_path):
    assert rendered_entry(all_enabled(), tmp_path).get("value") == ""


def test_a_null_value_renders_empty_never_the_string_null(tmp_path):
    body = all_enabled()
    body["sourceAddress"] = {"trustedProxyHops": None}
    entry = rendered_entry(body, tmp_path)
    # ALWAYS RENDERED, per the template's own comment, so the entry exists.
    # Its value is absent or empty — both reach the container as "".
    assert entry.get("value") in (None, ""), entry


def test_a_declared_count_renders_as_a_string(tmp_path):
    body = all_enabled()
    body["sourceAddress"] = {"trustedProxyHops": 1, "trustedProxyCidrs": ["10.0.0.0/24"]}
    assert rendered_entry(body, tmp_path).get("value") == "1"


def test_the_hop_count_comments_cite_the_trust_boundary_adr() -> None:
    """ADR-0520 is the source-address trust boundary, and `values.schema.json` cites it for
    this knob. The two comments beside the knob must agree (yaadgaar #562). ADR-0491 stays only
    where `values.yaml` quotes its requirement, by name."""
    deployment = (CHART / "templates" / "deployment.yaml").read_text().splitlines()
    (header,) = [line for line in deployment if "HOW MANY PROXIES STAND IN FRONT" in line]
    assert "ADR-0520" in header, header
    assert "ADR-0491" not in header, header
    values = (CHART / "values.yaml").read_text()
    block = values.split("# WHERE A REQUEST CAME FROM", 1)[1].split("\nsourceAddress:\n", 1)[0]
    opening = block.splitlines()[:2]
    assert any("ADR-0520" in line for line in opening), opening
    assert not any("ADR-0491" in line for line in opening), opening
    quoting = [line for line in block.splitlines() if "ADR-0491" in line]
    assert len(quoting) == 1 and "requires a source address" in quoting[0], quoting


# ── The peer check (ADR-0520, audit AU1, yaadgaar #842, closes #608) ─────────

CIDRS_VAR = "YADGAR_TRUSTED_PROXY_CIDRS"


def cidrs_entry(body, tmp_path) -> dict:
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr
    (deployment,) = [o for o in objects(result.stdout) if o["kind"] == "Deployment"]
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    (entry,) = [e for e in container.get("env", []) if e["name"] == CIDRS_VAR]
    return entry


def refused_naming_both(source_address: dict, tmp_path) -> str:
    body = all_enabled()
    body["sourceAddress"] = source_address
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode != 0, result.stdout
    combined = result.stdout + result.stderr
    assert "sourceAddress.trustedProxyHops" in combined, combined
    assert "sourceAddress.trustedProxyCidrs" in combined, combined
    return combined


def test_the_default_list_is_empty_and_still_renders(tmp_path):
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    assert values["sourceAddress"]["trustedProxyCidrs"] == []
    # ALWAYS RENDERED, empty included, as the hop count is.
    assert cidrs_entry(all_enabled(), tmp_path).get("value") == ""


def test_a_declared_pair_renders_the_list_comma_separated(tmp_path):
    body = all_enabled()
    body["sourceAddress"] = {
        "trustedProxyHops": "1",
        "trustedProxyCidrs": ["10.0.0.0/24", "2001:db8::/32"],
    }
    assert cidrs_entry(body, tmp_path).get("value") == "10.0.0.0/24,2001:db8::/32"


def test_a_null_list_renders_empty(tmp_path):
    body = all_enabled()
    body["sourceAddress"] = {"trustedProxyCidrs": None}
    assert cidrs_entry(body, tmp_path).get("value") in (None, "")


@pytest.mark.parametrize("hops", ["1", 1, "16", 2])
def test_a_depth_alone_is_refused_at_render_naming_both_keys(hops, tmp_path):
    refused_naming_both({"trustedProxyHops": hops, "trustedProxyCidrs": []}, tmp_path)


@pytest.mark.parametrize("hops", ["", None])
def test_a_list_alone_is_refused_at_render_naming_both_keys(hops, tmp_path):
    refused_naming_both({"trustedProxyHops": hops, "trustedProxyCidrs": ["10.0.0.0/24"]}, tmp_path)


@pytest.mark.parametrize("hops", ["0", 0])
def test_a_list_beside_zero_hops_is_refused_at_render_naming_both_keys(hops, tmp_path):
    refused_naming_both({"trustedProxyHops": hops, "trustedProxyCidrs": ["10.0.0.0/24"]}, tmp_path)


def test_zero_hops_and_no_list_renders(tmp_path):
    body = all_enabled()
    body["sourceAddress"] = {"trustedProxyHops": "0", "trustedProxyCidrs": []}
    assert cidrs_entry(body, tmp_path).get("value") == ""


@pytest.mark.parametrize("value", ["10.0.0.0/24", [1], [None], {"a": "10.0.0.0/24"}])
def test_a_list_that_is_not_strings_is_refused_naming_the_key(value, tmp_path):
    body = all_enabled()
    body["sourceAddress"] = {"trustedProxyHops": "1", "trustedProxyCidrs": value}
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode != 0, result.stdout
    assert "trustedProxyCidrs" in result.stdout + result.stderr


def test_the_values_comment_requires_the_peer_check_and_names_the_snat_trap() -> None:
    """yaadgaar #608: the old paragraph said trusted ranges were not an option, which
    contradicts ADR-0520. The new comment cites ADR-0520 and the SNAT trap of the
    design doc §5, so an operator does not read a passing check as a strong one."""
    values = (CHART / "values.yaml").read_text()
    assert "TRUSTED RANGES ARE NOT AN OPTION HERE" not in values
    block = values.split("\nsourceAddress:\n", 1)[1].split("\n# ", 1)[0]
    cidrs = block.split("trustedProxyHops:", 1)[1]
    assert "ADR-0520" in cidrs, cidrs
    assert "SNAT" in cidrs and "externalTrafficPolicy" in cidrs, cidrs
    # Pins the line #608 asks for: a delete-only mutant must redden.
    assert "ADR-0520 is the source-address trust boundary this block declares." in values


@pytest.mark.parametrize(
    "entry, words",
    [
        ("", "empty or blank"),
        ("   ", "empty or blank"),
        ("0.0.0.0/0", "prefix length of 0"),
        ("::/0", "prefix length of 0"),
        ("10.0.0.0/00", "prefix length of 0"),
        ("10.0.0.0/0008", "leading zero"),
        ("2001:db8::/032", "leading zero"),
        ("::ffff:10.0.0.0/120", "IPv4-mapped"),
        ("::FFFF:a00:0/120", "IPv4-mapped"),
    ],
)
def test_an_entry_the_binary_refuses_is_refused_at_render_naming_the_key(entry, words, tmp_path):
    """yaadgaar 1207: the render refuses what it can of what the binary refuses at boot,
    and a blank entry, which the binary alone would drop."""
    body = all_enabled()
    body["sourceAddress"] = {"trustedProxyHops": "1", "trustedProxyCidrs": ["10.0.0.0/24", entry]}
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode != 0, result.stdout
    combined = result.stdout + result.stderr
    assert "sourceAddress.trustedProxyCidrs" in combined, combined
    assert words in combined, combined


@pytest.mark.parametrize("entry", ["0.0.0.0/1", "10.0.0.0/8", "::/1", "2001:db8::/32", "::fffe:0:0/96"])
def test_the_nearest_legal_entries_still_render(entry, tmp_path):
    body = all_enabled()
    body["sourceAddress"] = {"trustedProxyHops": "1", "trustedProxyCidrs": [entry]}
    assert cidrs_entry(body, tmp_path).get("value") == entry
