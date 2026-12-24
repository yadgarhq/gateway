"""MEMORY M6'S K-8 EXPAND: the `memory` block is declared, optional, and renders nothing.

The memory M6 contract (gateway#267) makes `memory.tls.enabled`
schema-required, and `memory.host` and `memory.tls.caSecret` template-required,
all with no chart default (ADR-0845, ADR-0705 R-c and R-a). The parent chart
(`yadgarhq/chart`) cannot state a key the gateway chart it pins does not
declare, because this chart's schema root is closed, so the keys move in three
steps (K-8): this expand, the parent fixture, the contract. This suite pins the
expand:

  * absent and stated (`true` or `false`, with a host and a CA Secret) render
    byte-identically, and no `MEMORY_` variable is rendered: the binary does
    not dial `memory` until the contract;
  * a non-boolean `enabled` is refused by the schema, and by the template's
    own guard when the schema is skipped;
  * `memory` and `memory.tls` are closed: an unknown key under either is
    refused.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from test_render_checks import CHART, CHART_NAME, helm

CI_VALUES = CHART / "ci" / "values.yaml"

# What the parent fixture will state (gateway#267's MIGRATION_NOTES).
STATED = ("--set", "memory.host=memory", "--set", "memory.tls.caSecret=memory-tls")


def ci_values_without_memory(tmp_path: Path) -> Path:
    """`chart/ci/values.yaml` with its `memory` block removed: the ABSENT case."""
    values = yaml.safe_load(CI_VALUES.read_text())
    values.pop("memory", None)
    path = tmp_path / "no-memory.yaml"
    path.write_text(yaml.safe_dump(values))
    return path


def template(values: Path, *arguments: str):
    return helm("template", CHART_NAME, str(CHART), "-f", str(values), *arguments)


def test_the_ci_values_state_the_keys() -> None:
    assert yaml.safe_load(CI_VALUES.read_text())["memory"] == {
        "host": "memory",
        "tls": {"enabled": True, "caSecret": "memory-tls"},
    }


@pytest.mark.parametrize("stated", ["true", "false"])
def test_a_stated_block_renders_exactly_what_absent_renders(stated: str, tmp_path: Path) -> None:
    absent = template(ci_values_without_memory(tmp_path))
    assert absent.returncode == 0, absent.stderr
    present = template(
        ci_values_without_memory(tmp_path), *STATED, "--set", f"memory.tls.enabled={stated}"
    )
    assert present.returncode == 0, present.stderr
    assert present.stdout == absent.stdout
    assert "MEMORY_" not in present.stdout


def test_the_ci_values_render_no_memory_variable_or_mount() -> None:
    result = template(CI_VALUES)
    assert result.returncode == 0, result.stderr
    assert "MEMORY_" not in result.stdout
    assert "memory-ca" not in result.stdout


# Helm 3 names the path `memory.tls.enabled`, helm 4 `/memory/tls/enabled`:
# the patterns accept both, so the suite holds on CI's pin and on a newer helm.
@pytest.mark.parametrize(
    "arguments,where,word",
    [
        (("--set-string", "memory.tls.enabled=true"), r"memory[./]tls[./]enabled", "boolean"),
        (("--set", "memory.tls.domain=x"), r"memory[./]tls", "domain"),
        (("--set", "memory.port=50052"), r"\bmemory\b", "port"),
    ],
)
def test_the_schema_refuses_a_wrong_type_or_an_unknown_key(
    arguments: tuple[str, ...], where: str, word: str, tmp_path: Path
) -> None:
    result = template(ci_values_without_memory(tmp_path), *arguments)
    assert result.returncode != 0, result.stdout
    assert re.search(where, result.stderr), result.stderr
    assert word in result.stderr, result.stderr


def test_the_template_guard_refuses_a_string_when_the_schema_is_skipped(tmp_path: Path) -> None:
    result = template(
        ci_values_without_memory(tmp_path),
        "--skip-schema-validation",
        "--set-string",
        "memory.tls.enabled=true",
    )
    assert result.returncode != 0, result.stdout
    assert "memory.tls.enabled must be true or false when it is set" in result.stderr, result.stderr
