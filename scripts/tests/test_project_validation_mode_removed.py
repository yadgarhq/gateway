"""`projectValidation.mode` IS REMOVED (OQ2, plans/projects-refactor-2026-12-22.md).

The chart ships the key with no value, so the closed schema still names it, and
`templates/render-checks.yaml` fails a render that sets it, naming the plan.
`tests/chart_project_validation.rs` pins the template TEXT; this file runs a real
`helm template`, so the refusal is proved by a render and not by reading the
guard (yaadgaar 1090, item 4).

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import pytest

from test_adr_0845_tls_required import all_enabled, write_overlay
from test_render_checks import CHART, CHART_NAME, helm

PLAN = "plans/projects-refactor-2026-12-22.md"


def render(mode, tmp_path):
    body = all_enabled()
    body["projectValidation"] = {"mode": mode}
    return helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))


def test_a_render_with_the_mode_unset_succeeds(tmp_path):
    """The green half: without it the red cases could refuse for another reason."""
    body = all_enabled()
    result = helm("template", CHART_NAME, str(CHART), "-f", str(write_overlay(body, tmp_path)))
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("mode", ["enforcing", "counting", "off", ""])
def test_a_set_mode_fails_the_render_naming_the_key_and_the_plan(mode, tmp_path):
    result = render(mode, tmp_path)
    assert result.returncode != 0, result.stdout
    combined = result.stdout + result.stderr
    assert "`projectValidation.mode` is set" in combined, combined
    assert PLAN in combined, combined
    assert "Delete the key from your values" in combined, combined
