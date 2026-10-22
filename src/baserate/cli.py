"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import features as feat
from . import pe, report
from .baseline import DEFAULT_BASELINE, Baseline, calibrate
from .signals import BY_ID, SIGNALS

DEFAULT_ROOTS = ["C:\\Windows\\System32"]
MAX_SCAN_SIZE = 64 << 20


def _load_baseline(path: Path) -> Baseline | None:
    return Baseline.load(path) if path.exists() else None


def cmd_scan(args: argparse.Namespace) -> int:
    b = _load_baseline(Path(args.baseline))
    if b is None:
        print(
            f"No baseline at {args.baseline}. Run `baserate calibrate` first: "
            "signals mean nothing without a measured rate.",
            file=sys.stderr,
        )
        return 2

    rc = 0
    results = []
    for target in args.files:
        try:
            if Path(target).stat().st_size > MAX_SCAN_SIZE:
                print(f"{target}: over {MAX_SCAN_SIZE >> 20} MB, skipped", file=sys.stderr)
                rc = 1
                continue
            data = Path(target).read_bytes()
            p = pe.parse(data)
        except (OSError, pe.PEFormatError) as exc:
            print(f"{target}: {exc}", file=sys.stderr)
            rc = 1
            continue
        f = feat.extract(p, path=target)
        fired = [s.id for s in SIGNALS if s.predicate(f)]
        if args.json:
            results.append(report.scan_json(p, f, fired, b, target))
        else:
            print(report.render_scan(p, f, fired, b, target))
            print()
    if args.json:
        print(json.dumps(results if len(results) != 1 else results[0], indent=2))
    return rc


def cmd_calibrate(args: argparse.Namespace) -> int:
    roots = args.root or DEFAULT_ROOTS
    print(f"Calibrating over {', '.join(roots)} ...", flush=True)
    b, _per_file = calibrate(roots, limit=args.limit, progress=True)
    if not b.files_parsed:
        print("No PE files parsed; nothing to calibrate.", file=sys.stderr)
        return 1
    out = Path(args.out)
    b.save(out)
    print(f"\n{b.files_parsed:,} parsed, {b.files_failed:,} rejected -> {out}")
    print()
    for s in sorted(SIGNALS, key=lambda s: b.rate(s.id), reverse=True):
        print(f"  {s.id:<32} {b.rate(s.id) * 100:6.2f}%  {b.fires.get(s.id, 0):>6,}")
    print()
    print("score percentiles (clean corpus):")
    for p_, v in sorted(b.score_percentiles.items(), key=lambda kv: float(kv[0])):
        print(f"  p{p_:<6} {v:8.1f} bits")
    return 0


def cmd_signals(args: argparse.Namespace) -> int:
    b = _load_baseline(Path(args.baseline))
    if args.id:
        s = BY_ID.get(args.id)
        if s is None:
            print(f"unknown signal: {args.id}", file=sys.stderr)
            return 1
        print(f"{s.id}  [{s.category}]")
        print(f"  {s.title}")
        print(f"\n  why:    {s.rationale}")
        print(f"\n  evades: {s.evades}")
        if b is not None:
            print(
                f"\n  measured: fires on {b.fires.get(s.id, 0):,} of {b.total:,} clean "
                f"binaries ({b.rate(s.id) * 100:.2f}%), worth {b.bits(s.id):.1f} bits"
            )
        return 0
    print(report.render_catalogue(b))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="baserate",
        description="Static PE triage where every signal carries its measured "
        "false-positive rate on clean software.",
    )
    ap.add_argument("--baseline", default=str(DEFAULT_BASELINE), help="path to baseline.json")
    sub = ap.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="triage one or more PE files")
    s.add_argument("files", nargs="+")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("calibrate", help="measure signal fire rates over a clean corpus")
    c.add_argument("--root", action="append", help="corpus root (repeatable)")
    c.add_argument("--limit", type=int, help="stop after N parsed files")
    c.add_argument("--out", default=str(DEFAULT_BASELINE))
    c.set_defaults(func=cmd_calibrate)

    g = sub.add_parser("signals", help="list the signal catalogue with measured rates")
    g.add_argument("id", nargs="?", help="show one signal in full")
    g.set_defaults(func=cmd_signals)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
