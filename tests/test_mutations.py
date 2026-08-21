"""Mutation tests: does each signal actually notice the bytes it claims to?

Take a real, clean, signed System32 binary. Apply one adversary-shaped edit.
Assert the corresponding signal flips from quiet to firing, and that the file
still parses afterwards. This is the strongest claim the project can make
without a wild-malware corpus, and it is deliberately the weaker claim: the
predicate is wired to the right bytes, not "the tool detects malware".
"""

from __future__ import annotations

import os
import sys

import pytest

from baserate import features as feat
from baserate import mutate, pe
from baserate.baseline import Baseline
from baserate.signals import evaluate

SYSTEM32 = os.path.join(os.environ.get("SYSTEMROOT", "C:\\Windows"), "System32")

pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or not os.path.isdir(SYSTEM32),
    reason="needs a Windows System32 corpus",
)


CANDIDATE_LIMIT = 120


def _candidates() -> list[bytes]:
    """A handful of well-formed signed System32 DLLs to mutate."""
    out: list[bytes] = []
    if not os.path.isdir(SYSTEM32):  # collection must not explode off Windows
        return out
    for name in sorted(os.listdir(SYSTEM32))[:CANDIDATE_LIMIT]:
        if not name.lower().endswith(".dll"):
            continue
        path = os.path.join(SYSTEM32, name)
        try:
            if not os.path.isfile(path) or os.path.getsize(path) > 8 << 20:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            feat.extract(pe.parse(data))
        except (OSError, pe.PEFormatError):
            continue
        out.append(data)
    return out


CANDIDATES = _candidates()


def _fires(data: bytes) -> set[str]:
    return set(evaluate(feat.extract(pe.parse(data))))


def _base_for(signal_id: str) -> bytes:
    """A binary on which this signal is quiet, so the mutation has work to do."""
    for data in CANDIDATES:
        if signal_id not in _fires(data):
            return data
    pytest.skip(f"no local binary is quiet on {signal_id}")


def test_candidates_exist() -> None:
    assert len(CANDIDATES) >= 5, "not enough parseable System32 DLLs to mutate"


@pytest.mark.parametrize("name", sorted(mutate.MUTATIONS))
def test_mutation_turns_on_exactly_its_signal(name: str) -> None:
    expected = mutate.EXPECTED_SIGNAL[name]
    base = _base_for(expected)
    assert expected not in _fires(base)
    assert expected in _fires(mutate.MUTATIONS[name](base)), f"{name} did not trigger {expected}"


@pytest.mark.parametrize("name", sorted(mutate.MUTATIONS))
def test_mutated_file_still_parses(name: str) -> None:
    base = _base_for(mutate.EXPECTED_SIGNAL[name])
    p = pe.parse(mutate.MUTATIONS[name](base))
    assert p.sections
    assert all("truncated" not in w for w in p.parse_warnings)


def test_signed_binaries_do_not_look_like_droppers() -> None:
    """The Authenticode blob must not be counted as an appended payload."""
    signed = [d for d in CANDIDATES if pe.parse(d).is_signed]
    assert signed, "no signed binary in the candidate pool"
    for data in signed[:20]:
        f = feat.extract(pe.parse(data))
        assert not (f.overlay_size >= 1024 and f.overlay_entropy >= 7.0), (
            "signature counted as overlay payload"
        )


def test_overlay_mutation_raises_the_score() -> None:
    base = _base_for("high_entropy_overlay")
    b = Baseline(files_parsed=1000, fires={"high_entropy_overlay": 5, "large_overlay": 80})
    before = b.score(sorted(_fires(base)))
    after = b.score(sorted(_fires(mutate.append_encrypted_overlay(base))))
    assert after > before
