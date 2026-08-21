"""Gates on the committed baseline.

A signal added to the catalogue without recalibrating would be scored against a
rate nobody measured. That must fail the build, not print a warning.
"""

from __future__ import annotations

import itertools
import json

import pytest

from baserate.baseline import DEFAULT_BASELINE, Baseline
from baserate.signals import SIGNALS

MIN_CORPUS = 1000

if not DEFAULT_BASELINE.exists():
    pytest.skip("no committed baseline", allow_module_level=True)

RAW = json.loads(DEFAULT_BASELINE.read_text(encoding="utf-8"))
BASELINE = Baseline.load(DEFAULT_BASELINE)


def test_every_signal_is_calibrated() -> None:
    measured = set(RAW["signals"])
    catalogue = {s.id for s in SIGNALS}
    assert catalogue - measured == set(), "signals in the catalogue with no measured rate"
    assert measured - catalogue == set(), "measured signals no longer in the catalogue"


def test_corpus_is_large_enough_to_mean_something() -> None:
    assert BASELINE.total >= MIN_CORPUS


def test_rates_are_internally_consistent() -> None:
    for sid, row in RAW["signals"].items():
        assert 0 <= row["fires"] <= row["total"], sid
        assert row["total"] == BASELINE.total, sid
        assert abs(row["rate"] - row["fires"] / row["total"]) < 1e-6, sid


def test_percentiles_are_monotonic() -> None:
    pairs = sorted((float(k), v) for k, v in BASELINE.score_percentiles.items())
    assert pairs, "no score distribution recorded"
    assert all(a[1] <= b[1] for a, b in itertools.pairwise(pairs))


def test_no_signal_fires_on_every_single_clean_file() -> None:
    """A signal that fires on 100% of clean software carries no information.

    It is not banned - it is required to be argued for. Add the id here with a
    reason, the way a low-precision hunting rule earns its threshold.
    """
    allowed: dict[str, str] = {}
    always = [s.id for s in SIGNALS if BASELINE.rate(s.id) >= 0.999]
    unexplained = [s for s in always if s not in allowed]
    assert not unexplained, f"signals with no discriminating power: {unexplained}"
