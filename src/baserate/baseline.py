"""Calibration: measure how often each signal fires on software known to be clean.

This is the whole point of the tool. A signal without a base rate is an opinion;
a signal with one is evidence. Calibration walks a corpus of benign binaries,
records the fire rate of every signal, and records the distribution of total
scores so a later scan can say where a file sits against that population.
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from . import features as feat
from . import pe
from .signals import SIGNALS

PERCENTILES = [50, 75, 90, 95, 99, 99.9, 100]

# Jeffreys prior. Without smoothing, a signal that fires on 0 of 4,000 files
# would score as infinitely surprising on the first file that trips it.
_PRIOR = 0.5


@dataclass
class Baseline:
    generated: str = ""
    roots: list[str] = field(default_factory=list)
    files_seen: int = 0
    files_parsed: int = 0
    files_failed: int = 0
    fires: dict[str, int] = field(default_factory=dict)
    score_percentiles: dict[str, float] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return self.files_parsed

    def rate(self, signal_id: str) -> float:
        """Measured fire rate, unsmoothed - the number to quote to a human."""
        if not self.total:
            return 0.0
        return self.fires.get(signal_id, 0) / self.total

    def bits(self, signal_id: str) -> float:
        """Surprisal in bits: -log2 of the smoothed fire rate.

        A signal firing on half the clean corpus contributes 1 bit. One firing on
        1 in 1,000 contributes about 10. Common signals cannot inflate a score.
        """
        p = (self.fires.get(signal_id, 0) + _PRIOR) / (self.total + 2 * _PRIOR)
        return -math.log2(p)

    def score(self, fired: list[str]) -> float:
        return sum(self.bits(s) for s in fired)

    def percentile_of(self, score: float) -> float:
        """Where this score sits in the calibrated benign distribution."""
        pairs = sorted((float(k), v) for k, v in self.score_percentiles.items())
        if not pairs:
            return float("nan")
        for p, cut in pairs:
            if score <= cut:
                return p
        return 100.0

    def save(self, path: Path) -> None:
        payload = {
            "generated": self.generated,
            "corpus": {
                "roots": self.roots,
                "files_seen": self.files_seen,
                "files_parsed": self.files_parsed,
                "files_failed": self.files_failed,
            },
            "signals": {
                s.id: {
                    "fires": self.fires.get(s.id, 0),
                    "total": self.total,
                    "rate": round(self.rate(s.id), 6),
                    "bits": round(self.bits(s.id), 3),
                }
                for s in SIGNALS
            },
            "score_percentiles": self.score_percentiles,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Baseline:
        raw = json.loads(path.read_text(encoding="utf-8"))
        corpus = raw.get("corpus", {})
        return cls(
            generated=raw.get("generated", ""),
            roots=corpus.get("roots", []),
            files_seen=corpus.get("files_seen", 0),
            files_parsed=corpus.get("files_parsed", 0),
            files_failed=corpus.get("files_failed", 0),
            fires={k: v["fires"] for k, v in raw.get("signals", {}).items()},
            score_percentiles=raw.get("score_percentiles", {}),
        )


def iter_pe_files(
    roots: list[str], exts: tuple[str, ...] = (".exe", ".dll", ".sys"), max_size: int = 64 << 20
) -> Iterator[str]:
    for root in roots:
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in filenames:
                if not name.lower().endswith(exts):
                    continue
                path = os.path.join(dirpath, name)
                try:
                    if os.path.getsize(path) > max_size:
                        continue
                except OSError:
                    continue
                yield path


def analyse(path: str) -> feat.Features | None:
    """Parse and featurise one file, or None if it is not a usable PE."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        return feat.extract(pe.parse(data), path=path)
    except (pe.PEFormatError, OSError, MemoryError):
        return None


def calibrate(
    roots: list[str], limit: int | None = None, progress: bool = False
) -> tuple[Baseline, list[tuple[str, list[str]]]]:
    """Walk the corpus once; return the baseline and per-file fired signals."""
    fires: dict[str, int] = {s.id: 0 for s in SIGNALS}
    per_file: list[tuple[str, list[str]]] = []
    seen = failed = 0

    for path in iter_pe_files(roots):
        if limit is not None and len(per_file) >= limit:
            break
        seen += 1
        f = analyse(path)
        if f is None:
            failed += 1
            continue
        fired = [s.id for s in SIGNALS if s.predicate(f)]
        for sid in fired:
            fires[sid] += 1
        per_file.append((path, fired))
        if progress and len(per_file) % 250 == 0:
            print(f"  ... {len(per_file)} parsed", flush=True)

    b = Baseline(
        generated=datetime.now(UTC).isoformat(timespec="seconds"),
        roots=roots,
        files_seen=seen,
        files_parsed=len(per_file),
        files_failed=failed,
        fires=fires,
    )

    scores = sorted(b.score(fired) for _path, fired in per_file)
    if scores:
        b.score_percentiles = {
            str(p): round(scores[min(len(scores) - 1, int(len(scores) * p / 100))], 3)
            for p in PERCENTILES
        }
    return b, per_file


DEFAULT_BASELINE = Path(__file__).resolve().parents[2] / "corpus" / "baseline.json"


def load_default() -> Baseline | None:
    return Baseline.load(DEFAULT_BASELINE) if DEFAULT_BASELINE.exists() else None
