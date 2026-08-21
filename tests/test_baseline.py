from __future__ import annotations

import math
from pathlib import Path

from baserate.baseline import Baseline
from baserate.signals import SIGNALS


def make(fires: dict[str, int], total: int = 1000) -> Baseline:
    return Baseline(generated="2026-01-01T00:00:00+00:00", files_parsed=total, fires=fires)


def test_rate_is_the_plain_unsmoothed_fraction() -> None:
    b = make({"wx_section": 3})
    assert b.rate("wx_section") == 0.003
    assert b.rate("never_seen") == 0.0


def test_bits_reward_rarity() -> None:
    b = make({"common": 500, "rare": 1, "unseen": 0})
    assert math.isclose(b.bits("common"), 1.0, abs_tol=0.01)
    assert b.bits("rare") > b.bits("common")
    assert b.bits("unseen") > b.bits("rare")


def test_smoothing_keeps_an_unseen_signal_finite() -> None:
    b = make({"unseen": 0}, total=10_000)
    assert math.isfinite(b.bits("unseen"))
    assert b.bits("unseen") < 20  # a single observation must not dominate everything


def test_score_is_additive_over_fired_signals() -> None:
    b = make({"a": 500, "c": 10})
    assert math.isclose(b.score(["a", "c"]), b.bits("a") + b.bits("c"))
    assert b.score([]) == 0.0


def test_empty_baseline_does_not_divide_by_zero() -> None:
    b = Baseline()
    assert b.rate("anything") == 0.0
    assert math.isfinite(b.bits("anything"))


def test_percentile_of() -> None:
    b = make({})
    b.score_percentiles = {"50": 8.0, "90": 20.0, "99": 30.0, "100": 40.0}
    assert b.percentile_of(1.0) == 50
    assert b.percentile_of(15.0) == 90
    assert b.percentile_of(35.0) == 100
    assert b.percentile_of(999.0) == 100.0


def test_save_load_roundtrip(tmp_path: Path) -> None:
    b = make({s.id: i for i, s in enumerate(SIGNALS)})
    b.roots = ["C:\\Windows\\System32"]
    b.score_percentiles = {"50": 8.0, "100": 40.0}
    path = tmp_path / "baseline.json"
    b.save(path)
    back = Baseline.load(path)
    assert back.total == b.total
    assert back.fires == b.fires
    assert back.roots == b.roots
    assert back.score_percentiles == b.score_percentiles
    for s in SIGNALS:
        assert math.isclose(back.bits(s.id), b.bits(s.id))
