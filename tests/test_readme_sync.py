"""The README's numbers must be the tool's numbers.

Every measured figure in README.md is rendered from corpus/baseline.json by
tools/render_readme.py. This test re-renders and compares, so a recalibration
that is not reflected in the README fails the build.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RENDERER = ROOT / "tools" / "render_readme.py"
README = ROOT / "README.md"

from baserate.baseline import DEFAULT_BASELINE, Baseline  # noqa: E402

if not DEFAULT_BASELINE.exists():
    pytest.skip("no committed baseline", allow_module_level=True)


def _load_renderer() -> object:
    spec = importlib.util.spec_from_file_location("render_readme", RENDERER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["render_readme"] = module
    spec.loader.exec_module(module)
    return module


def test_readme_is_up_to_date() -> None:
    render = _load_renderer()
    current = README.read_text(encoding="utf-8")
    updated = render.render(current, Baseline.load(DEFAULT_BASELINE))  # type: ignore[attr-defined]
    assert current == updated, "README.md is stale; run python tools/render_readme.py"


def test_readme_states_the_wild_verified_gap() -> None:
    """The honesty claim is load-bearing; do not let it be edited away silently."""
    text = README.read_text(encoding="utf-8")
    assert "never seen a piece of malware" in text
    assert "wild-verified" in text
