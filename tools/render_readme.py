"""Fill the generated blocks in README.md from corpus/baseline.json.

Numbers in the README are the same numbers the tool reports, or they are
marketing. This renders every measured figure from the committed baseline;
tests/test_readme_sync.py fails the build when the file drifts.

    python tools/render_readme.py           # rewrite README.md in place
    python tools/render_readme.py --check    # exit 1 if it would change
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from baserate.baseline import DEFAULT_BASELINE, Baseline
from baserate.signals import SIGNALS

README = Path(__file__).resolve().parents[1] / "README.md"
BLOCK = "<!-- baserate:{name} -->"
END = "<!-- /baserate:{name} -->"


def _pct(x: float) -> str:
    if x == 0:
        return "0%"
    if x < 0.001:
        return f"{x * 100:.3f}%"
    return f"{x * 100:.2f}%"


def render_corpus(b: Baseline) -> str:
    roots = ", ".join(f"`{r}`" for r in b.roots)
    lines = [
        f"Calibrated over **{b.total:,} clean Windows binaries** from {roots} "
        f"({b.files_failed:,} files rejected as unparseable). "
        f"Generated {b.generated}.",
        "",
        "Score distribution across that clean corpus:",
        "",
        "| percentile | score |",
        "|---|---|",
    ]
    for p, v in sorted(b.score_percentiles.items(), key=lambda kv: float(kv[0])):
        lines.append(f"| p{p} | {v:.1f} bits |")
    return "\n".join(lines)


def render_signals(b: Baseline) -> str:
    lines = [
        "| signal | category | fires on clean | bits |",
        "|---|---|---|---|",
    ]
    for s in sorted(SIGNALS, key=lambda s: b.rate(s.id)):
        lines.append(
            f"| `{s.id}` | {s.category} | {_pct(b.rate(s.id))} "
            f"({b.fires.get(s.id, 0):,} / {b.total:,}) | {b.bits(s.id):.1f} |"
        )
    return "\n".join(lines)


def render_findings(b: Baseline) -> str:
    ranked = sorted(SIGNALS, key=lambda s: b.rate(s.id))
    rarest = [s for s in ranked if b.rate(s.id) < 0.01][:4]
    commonest = sorted(SIGNALS, key=lambda s: b.rate(s.id), reverse=True)[:3]
    never = [s for s in SIGNALS if b.fires.get(s.id, 0) == 0]

    out = ["What the measurement actually showed:", ""]
    if never:
        names = ", ".join(f"`{s.id}`" for s in never)
        out.append(
            f"- {names} fired on **zero** of {b.total:,} clean binaries. That is the "
            "shape of a signal worth acting on - and also a warning that the corpus "
            "may simply not contain the legitimate software that would trip it."
        )
    if rarest:
        names = ", ".join(f"`{s.id}` ({_pct(b.rate(s.id))})" for s in rarest)
        out.append(f"- Rarest signals that do fire: {names}.")
    names = ", ".join(f"`{s.id}` ({_pct(b.rate(s.id))})" for s in commonest)
    out.append(
        f"- Signals that carry almost no information on their own: {names}. "
        "They stay in the catalogue precisely because the measured rate is the "
        "argument against over-weighting them."
    )
    return "\n".join(out)


BLOCKS = {
    "corpus": render_corpus,
    "signals": render_signals,
    "findings": render_findings,
}


def render(text: str, b: Baseline) -> str:
    for name, fn in BLOCKS.items():
        start, end = BLOCK.format(name=name), END.format(name=name)
        pattern = re.compile(re.escape(start) + r".*?" + re.escape(end), re.DOTALL)
        if not pattern.search(text):
            raise SystemExit(f"README.md is missing the {name} block markers")
        # A lambda, not a template string: corpus roots contain backslashes and
        # re would read "C:\Windows" as an escape sequence.
        text = pattern.sub(lambda _m: f"{start}\n{fn(b)}\n{end}", text)
    return text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if not DEFAULT_BASELINE.exists():
        raise SystemExit("no corpus/baseline.json; run `baserate calibrate` first")
    b = Baseline.load(DEFAULT_BASELINE)
    current = README.read_text(encoding="utf-8")
    updated = render(current, b)

    if args.check:
        if current != updated:
            print("README.md is out of date; run python tools/render_readme.py")
            return 1
        return 0
    README.write_text(updated, encoding="utf-8", newline="\n")
    print(f"README.md updated from {DEFAULT_BASELINE.name} ({b.total:,} binaries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
