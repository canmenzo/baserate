# 📊 baserate

[![ci](https://github.com/canmenzo/baserate/actions/workflows/ci.yml/badge.svg)](https://github.com/canmenzo/baserate/actions/workflows/ci.yml) ![python](https://img.shields.io/badge/python-3.11+-blue?logo=python&logoColor=white) ![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) [![license](https://img.shields.io/github/license/canmenzo/baserate)](LICENSE)

**Static PE triage where every signal carries its measured false-positive rate on clean software.**

Most triage tools tell you a file has high entropy, an unusual section name, or
process-injection APIs in its import table. Almost none of them tell you how
often clean software does exactly the same thing. Without that number, "suspicious"
is a feeling.

`baserate` measures it. It walks a corpus of known-good binaries, records how
often every signal in its catalogue fires, and then quotes that rate next to
every finding it reports.

## 🚀 Install and run

```bash
git clone https://github.com/canmenzo/baserate
cd baserate
python -m venv .venv
.venv\Scripts\activate          # Windows; source .venv/bin/activate elsewhere
pip install -e ".[dev]"

baserate scan C:\Windows\System32\notepad.exe
baserate scan suspect.exe --json
baserate signals                 # the catalogue with measured rates
baserate signals wx_section      # one signal in full
baserate calibrate --root "C:\Windows\System32" --root "C:\Program Files"   # optional: re-measure
```

Calibration takes a few minutes and writes `corpus/baseline.json`. A baseline
measured on this machine is committed, so `scan` works immediately, but rates
are a property of the corpus, so recalibrating on your own fleet is the honest
move.

## 🔬 Example

Here is the same file twice. First `notepad.exe` as Windows ships it:

```
$ baserate scan C:\Windows\System32\notepad.exe

file      C:\Windows\System32\notepad.exe
sha256    3f543719a819a9769d8f138a02544f93af8b53ef1779a96bc2403715d9a55380
imphash   aa9e7e1bd35e47c6de05df960241a986
format    PE32+ EXE x64 gui
size      360,448 bytes  (0 overlay)
entry     .text  entropy 6.24
imports   315 symbols from 50 DLLs
signed    no embedded signature

SCORE 13.2 bits   at or below the 75th percentile of 11,267 calibrated clean binaries

SIGNAL                   BITS   RATE ON CLEAN CORPUS
api_capture               4.0       6.4%  (719 / 11,267)
api_privilege             2.4      18.3%  (2,066 / 11,267)
api_persistence           1.9      27.5%  (3,096 / 11,267)
ip_literal_string         1.6      32.0%  (3,603 / 11,267)
unsigned                  1.2      43.2%  (4,865 / 11,267)
api_dynamic_resolution    0.8      56.5%  (6,366 / 11,267)
url_string                0.6      64.4%  (7,260 / 11,267)
api_anti_analysis         0.6      65.1%  (7,335 / 11,267)

29 further signals checked and did not fire.
```

Eight signals fire on a Microsoft-shipped text editor, and the report says so
plainly rather than hiding them: every one of them is common in clean software,
and the score reflects that. Note `unsigned`: Windows catalog-signs `notepad.exe`
rather than embedding a certificate, which is exactly the kind of thing a base
rate teaches you before a live incident does.

Now the same binary with seven adversary-shaped edits applied by
`src/baserate/mutate.py`: signature stripped, `.text` renamed to `UPX0` and made
writable+executable, virtual size inflated, timestamp and checksum zeroed, and
256 KB of random bytes appended:

```
$ baserate scan packed_demo.exe

size      622,592 bytes  (262,144 overlay)
entry     UPX0  entropy 6.24

SCORE 60.0 bits   above the 100th percentile of 11,267 calibrated clean binaries

SIGNAL                            BITS   RATE ON CLEAN CORPUS
high_entropy_overlay               9.4      0.14%  (16 / 11,267)
entry_point_in_writable_section    8.4      0.29%  (33 / 11,267)
large_overlay                      8.0      0.39%  (44 / 11,267)
checksum_zero                      7.3      0.64%  (72 / 11,267)
wx_section                         7.1      0.70%  (79 / 11,267)
api_capture                        4.0       6.4%  (719 / 11,267)
virtual_size_inflation             3.6       8.3%  (931 / 11,267)
...
```

13.2 bits to 60.0. Nothing about the file's behaviour changed, only its
structure, and the five signals doing the work are the five that clean software
almost never trips.

## 🧮 How the score works

Every signal is weighted by its own rarity and nothing else:

```
bits(signal) = -log2( P(signal fires | file is clean) )
score(file)  = sum of bits over the signals that fired
```

A signal that fires on half the clean corpus is worth 1 bit. One that fires on 1
in 1,000 is worth about 10. There is no hand-tuned severity anywhere in the
codebase, because hand-tuned severity is where analyst folklore hides. Rates are
smoothed with a Jeffreys prior so a signal that has never fired on clean software
is still finite, not infinite.

The calibration also records the distribution of total scores across the clean
corpus, so a scan can place a file against that population rather than against an
arbitrary threshold.

## 📏 What has actually been measured

<!-- baserate:corpus -->
Calibrated over **11,267 clean Windows binaries** from `C:\Windows\System32`, `C:\Program Files` (17 files rejected as unparseable). Generated 2026-08-21T01:25:43+00:00.

Score distribution across that clean corpus:

| percentile | score |
|---|---|
| p50 | 10.4 bits |
| p75 | 13.7 bits |
| p90 | 18.5 bits |
| p95 | 22.1 bits |
| p99 | 30.5 bits |
| p99.9 | 49.3 bits |
| p100 | 58.5 bits |
<!-- /baserate:corpus -->

<!-- baserate:findings -->
What the measurement actually showed:

- `entry_point_in_last_section` fired on **zero** of 11,267 clean binaries. That is the shape of a signal worth acting on - and also a warning that the corpus may simply not contain the legitimate software that would trip it.
- Rarest signals that do fire: `entry_point_in_last_section` (0%), `high_entropy_overlay` (0.14%), `entry_point_in_writable_section` (0.29%), `high_entropy_entry_section` (0.30%).
- Signals that carry almost no information on their own: `api_anti_analysis` (65.10%), `url_string` (64.44%), `api_dynamic_resolution` (56.50%). They stay in the catalogue precisely because the measured rate is the argument against over-weighting them.
<!-- /baserate:findings -->

### 🐛 What measuring changed

The first calibration reported `high_entropy_overlay` firing on **56.8%** of
clean binaries. That was not a fact about Windows; it was a bug. The Authenticode
signature is stored in the overlay region and is high-entropy by construction, so
every signed binary looked like it was carrying an encrypted second stage.
`PEFile.overlay()` now excludes the certificate range and the same signal
measures **0.14%**. `large_overlay` moved from 15.8% to 0.39% for the same
reason.

Both signals had looked perfectly reasonable in code review. Only the base rate
gave them away, and there is now a regression test
(`test_signed_binaries_do_not_look_like_droppers`) that fails if the certificate
is ever counted as payload again.

<details>
<summary>📋 Every signal, with its measured rate</summary>

<!-- baserate:signals -->
| signal | category | fires on clean | bits |
|---|---|---|---|
| `entry_point_in_last_section` | packing | 0% (0 / 11,267) | 14.5 |
| `high_entropy_overlay` | structure | 0.14% (16 / 11,267) | 9.4 |
| `entry_point_in_writable_section` | packing | 0.29% (33 / 11,267) | 8.4 |
| `high_entropy_entry_section` | packing | 0.30% (34 / 11,267) | 8.4 |
| `large_overlay` | structure | 0.39% (44 / 11,267) | 8.0 |
| `high_ordinal_imports` | structure | 0.47% (53 / 11,267) | 7.7 |
| `checksum_zero` | structure | 0.64% (72 / 11,267) | 7.3 |
| `wx_section` | packing | 0.70% (79 / 11,267) | 7.1 |
| `run_key_string` | content | 0.83% (94 / 11,267) | 6.9 |
| `powershell_string` | content | 1.97% (222 / 11,267) | 5.7 |
| `high_entropy_any_section` | packing | 2.25% (253 / 11,267) | 5.5 |
| `no_debug_directory` | provenance | 2.95% (332 / 11,267) | 5.1 |
| `api_network` | capability | 4.14% (466 / 11,267) | 4.6 |
| `aslr_disabled` | structure | 5.18% (584 / 11,267) | 4.3 |
| `dep_disabled` | structure | 6.16% (694 / 11,267) | 4.0 |
| `api_capture` | capability | 6.38% (719 / 11,267) | 4.0 |
| `virtual_size_inflation` | packing | 8.26% (931 / 11,267) | 3.6 |
| `api_crypto` | capability | 8.41% (947 / 11,267) | 3.6 |
| `entry_point_outside_code` | packing | 11.26% (1,269 / 11,267) | 3.1 |
| `no_imports` | packing | 11.38% (1,282 / 11,267) | 3.1 |
| `long_base64_blob` | content | 16.82% (1,895 / 11,267) | 2.6 |
| `api_injection` | capability | 16.96% (1,911 / 11,267) | 2.6 |
| `no_rich_header` | provenance | 18.16% (2,046 / 11,267) | 2.5 |
| `api_privilege` | capability | 18.34% (2,066 / 11,267) | 2.4 |
| `tiny_import_table` | packing | 18.90% (2,130 / 11,267) | 2.4 |
| `api_discovery` | capability | 21.58% (2,431 / 11,267) | 2.2 |
| `pdb_path_present` | provenance | 22.14% (2,495 / 11,267) | 2.2 |
| `nonstandard_section_name` | packing | 27.18% (3,062 / 11,267) | 1.9 |
| `api_persistence` | capability | 27.48% (3,096 / 11,267) | 1.9 |
| `ip_literal_string` | content | 31.98% (3,603 / 11,267) | 1.6 |
| `tls_callbacks` | structure | 34.28% (3,862 / 11,267) | 1.5 |
| `no_control_flow_guard` | structure | 36.85% (4,152 / 11,267) | 1.4 |
| `unsigned` | provenance | 43.18% (4,865 / 11,267) | 1.2 |
| `timestamp_implausible` | provenance | 48.18% (5,428 / 11,267) | 1.1 |
| `api_dynamic_resolution` | capability | 56.50% (6,366 / 11,267) | 0.8 |
| `url_string` | content | 64.44% (7,260 / 11,267) | 0.6 |
| `api_anti_analysis` | capability | 65.10% (7,335 / 11,267) | 0.6 |
<!-- /baserate:signals -->

</details>

## 🧾 Evidence tiers

The project states what each claim rests on, and refuses to blur the line:

| tier | what it means | status |
|---|---|---|
| `benign-calibrated` | every signal's fire rate measured over a real corpus of clean software | **done**: see the corpus table above |
| `mutation-verified` | each signal proven to notice the exact bytes it claims to, by transforming a clean binary and watching the signal switch on | **done**: 10 mutations, all gated in CI |
| `parser-verified` | the hand-written PE parser proven field-by-field against `pefile` across real binaries | **done**: 60-file differential test, runs on Windows CI too |
| `wild-verified` | signals measured against real malware, giving precision rather than only base rate | **not done**: needs an isolated analysis lab; see Limits |

**This tool has never seen a piece of malware.** Everything above is a statement
about clean software and about the wiring of the predicates. That is a smaller
claim than "it detects malware", and it is deliberately the one being made.

## 🛠️ Why a hand-written PE parser

`src/baserate/pe.py` parses PE/COFF with the standard library and nothing else:
DOS header, COFF header, both optional-header layouts, sections, imports (by name
and by ordinal), exports, the Rich header, imphash, and overlay handling.
`pefile` would have been three lines.

The parser is the point. It is also checked: `tests/test_pe_differential.py`
parses a deterministic sample of the local `System32` with both implementations
and asserts field-by-field agreement: machine, timestamps, entry point, image
base, every section's name, address, size and characteristics, every imported
symbol in order, every export name, and imphash. The same suite runs on GitHub's
Windows runners, against a `System32` that is not the author's machine.

Two documented divergences from `pefile`, both deliberate, both tested:

- `pefile` resolves ordinals to names for `ws2_32`/`wsock32`/`oleaut32` via
  lookup tables. This parser reports the ordinal it actually read from the thunk.
- `imphash()` returns `""` for a file with no import table, rather than the MD5
  of the empty string, which would cluster unrelated files together.

## 🧬 Mutation testing for signals

A signal catalogue is easy to write and hard to trust. Every signal here is
tested by taking a real, clean, signed Windows binary, applying **one**
adversary-shaped edit to its bytes, and asserting that the corresponding signal
flips from quiet to firing while the file still parses:

| mutation | signal it must trigger |
|---|---|
| zero the certificate data directory | `unsigned` |
| zero `TimeDateStamp` | `timestamp_implausible` |
| rename section 0 to `UPX0` | `nonstandard_section_name` |
| set section 0 to writable + executable | `wx_section` |
| inflate a section's virtual size 8x | `virtual_size_inflation` |
| append 256 KB of random bytes | `high_entropy_overlay` |
| clear `DYNAMIC_BASE` / `NX_COMPAT` / `GUARD_CF` | `aslr_disabled` / `dep_disabled` / `no_control_flow_guard` |
| zero the header checksum | `checksum_zero` |

This proves the predicate is wired to the bytes it claims. It does not prove
anything about malware, and the tests say so in their own docstrings.

## 📚 The catalogue

37 signals across five categories: `provenance`, `packing`,
`structure`, `capability`, `content`. Each one records what it observes, why an
analyst would care, **and how an adversary evades it**:

```
$ baserate signals wx_section

wx_section  [packing]
  Writable and executable section

  why:    W+X is what self-modifying code needs and what modern toolchains never
          emit. It is one of the strongest structural signals in the catalogue.

  evades: Set the page protections at runtime with VirtualProtect instead.

  measured: fires on 79 of 11,267 clean binaries (0.70%), worth 7.1 bits
```

A signal with no documented evasion invites false confidence, so the field is
mandatory and the test suite checks it is populated.

## 🚧 Gates

CI fails, not warns, on any of:

- a signal in the catalogue with no measured rate in `corpus/baseline.json`
- a measured rate for a signal that no longer exists
- a signal with no declared trigger in the mutation/trigger table
- a signal that fires on ≥99.9% of the clean corpus without a written justification
- rates that do not match their own counts, or a non-monotonic score distribution
- `ruff`, `ruff format`, `mypy --strict`, and the full test suite on Linux **and** Windows

## ⚠️ Limits

- **No malware has been measured.** Base rate is not precision. A signal that
  fires on 0.3% of clean software might fire on 0.4% of malware, and this tool
  cannot currently tell you.
- **The corpus is one Windows 11 machine.** `System32` plus `Program Files`.
  Different fleets, different rates; enterprise software with old toolchains
  will move `no_control_flow_guard` and `aslr_disabled` a long way.
- **Signals are scored as if independent, and they are not.** `aslr_disabled` and
  `dep_disabled` co-occur constantly, so a file trips both and gets charged
  twice. Measuring pairwise co-occurrence is the next correctness fix.
- **Entropy is sampled** to the first 256 KiB of a region. Full-region entropy
  made calibration take hours; a packer could exploit the cap by keeping the
  first 256 KiB of a section boring.
- **Static only.** No unpacking, no emulation, no execution. A packed sample is
  measured as a packed sample, not as what it unpacks to.
- **`is_signed` means an Authenticode blob is present**, not that it validates,
  and not that the signer is trusted. Windows also catalog-signs many system
  binaries with no embedded blob, which is why `unsigned` fires on genuine OS files.

## 📄 License

MIT.
