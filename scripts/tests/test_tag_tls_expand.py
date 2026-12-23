"""TAG S8'S K-8 EXPAND: `tag.tls.enabled` is declared, optional, and renders nothing.

The tag S8 contract makes `tag.tls.enabled` schema-required with no default
(ADR-0845). The parent chart (`yadgarhq/chart`) cannot state a key the gateway
chart it pins does not declare, because this chart's schema root is closed, so
the key moves in three steps (K-8): this expand, the parent fixture, the
contract. This suite pins the expand:

  * absent, `true` and `false` render byte-identically, and no `TAG_` variable
    is rendered: the binary does not dial `tag` until the contract;
  * a non-boolean is refused by the schema, and by the template's own guard
    when the schema is skipped;
  * `tag` and `tag.tls` are closed: an unknown key under either is refused.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from test_render_checks import CHART, CHART_NAME, helm

CI_VALUES = CHART / "ci" / "values.yaml"


def ci_values_without_tag(tmp_path: Path) -> Path:
    """`chart/ci/values.yaml` with its `tag` block removed: the ABSENT case."""
    values = yaml.safe_load(CI_VALUES.read_text())
    values.pop("tag", None)
    path = tmp_path / "no-tag.yaml"
    path.write_text(yaml.safe_dump(values))
    return path


def template(values: Path, *arguments: str):
    return helm("template", CHART_NAME, str(CHART), "-f", str(values), *arguments)


def test_the_ci_values_state_the_key() -> None:
    assert yaml.safe_load(CI_VALUES.read_text())["tag"] == {"tls": {"enabled": True}}


@pytest.mark.parametrize("stated", ["true", "false"])
def test_a_stated_value_renders_exactly_what_absent_renders(stated: str, tmp_path: Path) -> None:
    absent = template(ci_values_without_tag(tmp_path))
    assert absent.returncode == 0, absent.stderr
    present = template(ci_values_without_tag(tmp_path), "--set", f"tag.tls.enabled={stated}")
    assert present.returncode == 0, present.stderr
    assert present.stdout == absent.stdout
    assert "TAG_" not in present.stdout


def test_the_ci_values_render_no_tag_variable() -> None:
    result = template(CI_VALUES)
    assert result.returncode == 0, result.stderr
    assert "TAG_" not in result.stdout


# Helm 3 names the path `tag.tls.enabled`, helm 4 `/tag/tls/enabled`: the
# patterns accept both, so the suite holds on CI's pin and on a newer helm.
@pytest.mark.parametrize(
    "arguments,where,word",
    [
        (("--set-string", "tag.tls.enabled=true"), r"tag[./]tls[./]enabled", "boolean"),
        (("--set", "tag.tls.caSecret=x"), r"tag[./]tls", "caSecret"),
        (("--set", "tag.host=x"), r"\btag\b", "host"),
    ],
)
def test_the_schema_refuses_a_wrong_type_or_an_unknown_key(
    arguments: tuple[str, ...], where: str, word: str, tmp_path: Path
) -> None:
    result = template(ci_values_without_tag(tmp_path), *arguments)
    assert result.returncode != 0, result.stdout
    assert re.search(where, result.stderr), result.stderr
    assert word in result.stderr, result.stderr


def test_the_template_guard_refuses_a_string_when_the_schema_is_skipped(tmp_path: Path) -> None:
    result = template(
        ci_values_without_tag(tmp_path),
        "--skip-schema-validation",
        "--set-string",
        "tag.tls.enabled=true",
    )
    assert result.returncode != 0, result.stdout
    assert "tag.tls.enabled must be true or false when it is set" in result.stderr, result.stderr
