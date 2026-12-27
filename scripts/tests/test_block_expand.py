"""BLOCK B6'S K-8 EXPAND: the `block` block is declared, optional, and renders nothing.

The block B6 contract (yaadgaar #812) makes `block.tls.enabled`
schema-required, and `block.host` and `block.tls.caSecret` template-required,
all with no chart default (ADR-0845, ADR-0705 R-c and R-a). The parent chart
(`yadgarhq/chart`) cannot state a key the gateway chart it pins does not
declare, because this chart's schema root is closed, so the keys move in three
steps (K-8, ADR-1851): this expand, the parent fixture, the contract. This suite pins the
expand:

  * absent and stated (`true` or `false`, with a host and a CA Secret) render
    byte-identically, and no `BLOCK_` variable is rendered: the binary does
    not dial `block` until the contract;
  * a non-boolean `enabled` is refused by the schema, and by the template's
    own guard when the schema is skipped;
  * `block` and `block.tls` are closed: an unknown key under either is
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

# What the parent fixture will state (the block B6 contract's MIGRATION_NOTES).
STATED = ("--set", "block.host=block", "--set", "block.tls.caSecret=block-tls")


def ci_values_without_block(tmp_path: Path) -> Path:
    """`chart/ci/values.yaml` with its `block` block removed: the ABSENT case."""
    values = yaml.safe_load(CI_VALUES.read_text())
    values.pop("block", None)
    path = tmp_path / "no-block.yaml"
    path.write_text(yaml.safe_dump(values))
    return path


def template(values: Path, *arguments: str):
    return helm("template", CHART_NAME, str(CHART), "-f", str(values), *arguments)


def test_the_ci_values_state_the_keys() -> None:
    assert yaml.safe_load(CI_VALUES.read_text())["block"] == {
        "host": "block",
        "tls": {"enabled": True, "caSecret": "block-tls"},
    }


@pytest.mark.parametrize("stated", ["true", "false"])
def test_a_stated_block_renders_exactly_what_absent_renders(stated: str, tmp_path: Path) -> None:
    absent = template(ci_values_without_block(tmp_path))
    assert absent.returncode == 0, absent.stderr
    present = template(
        ci_values_without_block(tmp_path), *STATED, "--set", f"block.tls.enabled={stated}"
    )
    assert present.returncode == 0, present.stderr
    assert present.stdout == absent.stdout
    assert "BLOCK_" not in present.stdout


def test_the_ci_values_render_no_block_variable_or_mount() -> None:
    result = template(CI_VALUES)
    assert result.returncode == 0, result.stderr
    assert "BLOCK_" not in result.stdout
    assert "block-ca" not in result.stdout


# Helm 3 names the path `block.tls.enabled`, helm 4 `/block/tls/enabled`:
# the patterns accept both, so the suite holds on CI's pin and on a newer helm.
@pytest.mark.parametrize(
    "arguments,where,word",
    [
        (("--set-string", "block.tls.enabled=true"), r"block[./]tls[./]enabled", "boolean"),
        (("--set", "block.tls.domain=x"), r"block[./]tls", "domain"),
        (("--set", "block.port=50052"), r"\bblock\b", "port"),
    ],
)
def test_the_schema_refuses_a_wrong_type_or_an_unknown_key(
    arguments: tuple[str, ...], where: str, word: str, tmp_path: Path
) -> None:
    result = template(ci_values_without_block(tmp_path), *arguments)
    assert result.returncode != 0, result.stdout
    assert re.search(where, result.stderr), result.stderr
    assert word in result.stderr, result.stderr


def test_the_template_guard_refuses_a_string_when_the_schema_is_skipped(tmp_path: Path) -> None:
    result = template(
        ci_values_without_block(tmp_path),
        "--skip-schema-validation",
        "--set-string",
        "block.tls.enabled=true",
    )
    assert result.returncode != 0, result.stdout
    assert "block.tls.enabled must be true or false when it is set" in result.stderr, result.stderr
