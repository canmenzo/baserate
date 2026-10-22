"""Rendering. Every number printed here is traceable to a count in the baseline."""

from __future__ import annotations

import hashlib
from typing import Any

from .baseline import Baseline
from .features import Features
from .pe import MACHINE_AMD64, MACHINE_ARM64, MACHINE_I386, PEFile
from .signals import BY_ID, SIGNALS

MACHINES = {MACHINE_I386: "x86", MACHINE_AMD64: "x64", MACHINE_ARM64: "arm64"}
SUBSYSTEMS = {1: "native", 2: "gui", 3: "console"}


def _pct(x: float) -> str:
    if x == 0:
        return "0%"
    if x < 0.001:
        return f"{x * 100:.4f}%"
    if x < 0.01:
        return f"{x * 100:.2f}%"
    return f"{x * 100:.1f}%"


def _printable(line: str) -> str:
    # Section names and paths come from the sample; keep its control bytes off the terminal.
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in line)


def summary_line(p: PEFile, f: Features, path: str) -> list[str]:
    kind = "DLL" if f.is_dll else "EXE"
    bits = "PE32+" if f.is_64bit else "PE32"
    return [
        f"file      {path}",
        f"sha256    {hashlib.sha256(p.data).hexdigest()}",
        f"imphash   {p.imphash()}",
        f"format    {bits} {kind} {MACHINES.get(p.machine, hex(p.machine))} "
        f"{SUBSYSTEMS.get(f.subsystem, f.subsystem)}"
        f"{' .NET' if f.is_dotnet else ''}",
        f"size      {f.size:,} bytes  ({f.overlay_size:,} overlay)",
        f"entry     {f.entry_section_name or '<unmapped>'}  entropy {f.entry_section_entropy:.2f}",
        f"imports   {f.import_count} symbols from {f.dll_count} DLLs",
        f"signed    {'yes (embedded)' if f.is_signed else 'no embedded signature'}",
    ]


def render_scan(p: PEFile, f: Features, fired: list[str], b: Baseline, path: str) -> str:
    out: list[str] = []
    out.extend(summary_line(p, f, path))
    if p.parse_warnings:
        out.append("warnings  " + "; ".join(p.parse_warnings))
    out.append("")

    score = b.score(fired)
    pct = b.percentile_of(score)
    out.append(
        f"SCORE {score:.1f} bits   "
        f"{'above' if pct >= 100 else 'at or below'} the {pct:g}th percentile of "
        f"{b.total:,} calibrated clean binaries"
    )
    out.append("")

    if fired:
        ranked = sorted(fired, key=b.bits, reverse=True)
        width = max(len(s) for s in ranked)
        out.append(f"{'SIGNAL'.ljust(width)}   BITS   RATE ON CLEAN CORPUS")
        for sid in ranked:
            n = b.fires.get(sid, 0)
            out.append(
                f"{sid.ljust(width)}  {b.bits(sid):5.1f}   "
                f"{_pct(b.rate(sid)).rjust(8)}  ({n:,} / {b.total:,})"
            )
    else:
        out.append("No signals fired.")

    quiet = len(SIGNALS) - len(fired)
    out.append("")
    out.append(f"{quiet} further signals checked and did not fire.")
    out.append(f"Baseline calibrated {b.generated} over {', '.join(b.roots)}.")
    return "\n".join(out)


def scan_json(p: PEFile, f: Features, fired: list[str], b: Baseline, path: str) -> dict[str, Any]:
    return {
        "file": path,
        "sha256": hashlib.sha256(p.data).hexdigest(),
        "imphash": p.imphash(),
        "size": f.size,
        "format": {
            "bits": 64 if f.is_64bit else 32,
            "kind": "dll" if f.is_dll else "exe",
            "machine": MACHINES.get(p.machine, hex(p.machine)),
            "dotnet": f.is_dotnet,
            "signed": f.is_signed,
        },
        "score_bits": round(b.score(fired), 3),
        "benign_percentile": b.percentile_of(b.score(fired)),
        "signals": [
            {
                "id": sid,
                "title": BY_ID[sid].title,
                "category": BY_ID[sid].category,
                "bits": round(b.bits(sid), 3),
                "clean_fires": b.fires.get(sid, 0),
                "clean_total": b.total,
                "clean_rate": round(b.rate(sid), 6),
            }
            for sid in sorted(fired, key=b.bits, reverse=True)
        ],
        "parse_warnings": p.parse_warnings,
        "baseline_generated": b.generated,
    }


def render_catalogue(b: Baseline | None) -> str:
    out: list[str] = []
    for category in dict.fromkeys(s.category for s in SIGNALS):
        out.append(f"[{category}]")
        for s in SIGNALS:
            if s.category != category:
                continue
            if b is not None:
                out.append(
                    f"  {s.id:<32} {_pct(b.rate(s.id)):>8} of clean  ({b.bits(s.id):.1f} bits)"
                )
            else:
                out.append(f"  {s.id:<32} (uncalibrated)")
            out.append(f"    {s.title}")
        out.append("")
    if b is None:
        out.append("No baseline found. Run: baserate calibrate")
    return "\n".join(out)
