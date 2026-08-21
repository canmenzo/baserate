# baserate — working notes for Claude

Static PE triage where **every signal carries its measured false-positive rate on
clean software**. Read this before changing anything; it carries the current
technical state and the rules the project is built on.

## The thesis, in one paragraph

A triage tool that says "high entropy — suspicious!" is useless unless it can
also say how often clean software does the same thing. `baserate` measures that
rate over a corpus of known-good binaries, stores it, and quotes it next to every
finding. Score is the sum of `-log2(rate)` over the signals that fired, so a
signal firing on half the clean corpus is worth 1 bit and one firing on 1 in
1,000 is worth ~10. Rarity is the only source of weight.

## Layout

| path | what it is |
|---|---|
| `src/baserate/pe.py` | hand-written PE/COFF parser, stdlib only. **Do not replace with pefile** — being hand-written is the point, and `tests/test_pe_differential.py` is the proof it is correct. |
| `src/baserate/features.py` | parsed PE → flat `Features` (entropy, API groups, strings, header facts) |
| `src/baserate/signals.py` | the catalogue: id, category, title, rationale, **evades**, predicate |
| `src/baserate/baseline.py` | calibration: walk a clean corpus, count fires, record the score distribution |
| `src/baserate/mutate.py` | byte-level PE edits used to prove signals notice what they claim |
| `src/baserate/report.py` | text + JSON rendering; every printed number traces to a count |
| `src/baserate/cli.py` | `scan` / `calibrate` / `signals` |
| `corpus/baseline.json` | the committed measurement. Regenerate with `baserate calibrate`. |

## Rules this project holds itself to

1. **No signal without a measured rate.** Adding a `Signal` and not recalibrating
   fails `tests/test_committed_baseline.py`. That gate is deliberate.
2. **No signal without a declared trigger.** `tests/test_signals.py` is generated
   from the catalogue: every signal needs an entry in `TRIGGERS` showing the
   feature change that makes it fire, plus proof it stays quiet on the clean
   fixture.
3. **Every signal documents its own evasion.** The `evades` field. A signal whose
   bypass is undocumented invites false confidence.
4. **Evidence tiers are explicit.** See README. Right now nothing here has been
   measured against wild malware. Never let the README or the output imply
   otherwise — mutation tests prove wiring, not detection.
5. **Honest limits stay in the README** even when they are unflattering.

## Durable gotchas (cost real time; don't rediscover)

- **The Authenticode blob lives in the overlay.** Counting it as appended payload
  made every signed binary look like a dropper. `PEFile.overlay()` excludes the
  certificate range; `overlay_offset` stays raw (pefile-compatible). There is a
  regression test: `test_signed_binaries_do_not_look_like_droppers`.
- **pefile resolves ordinals to names** for `ws2_32`/`wsock32`/`oleaut32` via its
  `ordlookup` tables. This parser reports the ordinal it actually read. The
  differential test compares ordinals in that case and skips the imphash check.
- **`imphash()` returns `""` when there are no imports**, matching pefile. Do not
  "fix" it to return the MD5 of an empty string — that clusters unrelated files.
- **Microsoft's `TimeDateStamp` is often a build hash, not a date**, so
  `timestamp_implausible` fires on plenty of genuine System32 files. That is what
  the base rate is for; do not "fix" the signal by special-casing Microsoft.
- Entropy is sampled to the first 256 KiB of a region (`ENTROPY_SAMPLE`). Full-file
  entropy made calibration take hours. Documented in the README limits.
- `.venv` here is pip-managed (`pip install -e ".[dev]"`), not uv.

## Local commands

```
./.venv/Scripts/python.exe -m pytest -q          # 186 tests
./.venv/Scripts/python.exe -m ruff check src tests
./.venv/Scripts/python.exe -m ruff format --check src tests
./.venv/Scripts/python.exe -m mypy
baserate calibrate --root "C:\Windows\System32" --root "C:\Program Files"
baserate scan C:\Windows\System32\notepad.exe
```

## Next up — pick up here

1. **A wild-malware tier.** Everything above the line is measurable without ever
   touching a sample; this is the step that needs an isolated VM. Plan: MalwareBazaar
   pulls into a segregated analysis VM, a second `malicious.json` measurement, and
   then per-signal *precision* rather than only base rate. Until that exists, the
   README's evidence tier must stay at `benign-calibrated + mutation-verified`.
2. **YARA candidate emission** — from the rarest stable constructs in a sample,
   auto-tested against the benign corpus for FP count before it is ever printed.
3. **Signal interaction.** Score currently assumes independence, which is false
   (`aslr_disabled` and `dep_disabled` co-occur constantly). Measure pairwise
   co-occurrence in the corpus and either decorrelate or say so loudly.
4. **A corpus that is not one machine.** Everything is calibrated against Can's
   Windows 11 install. A second corpus (CI runner's System32, a Server image) would
   show how much the rates move.
