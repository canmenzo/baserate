"""Differential test: the hand-written parser against pefile, on real binaries.

This is the evidence that the parser in src/baserate/pe.py is correct. It reads a
deterministic sample of the local System32 corpus and asserts field-by-field
agreement with pefile, which has been maintained against malformed PEs for over
a decade.

Skips cleanly off Windows or without pefile, so CI on Linux still runs the rest
of the suite. The Windows job is the one that proves this.
"""

from __future__ import annotations

import os
import sys

import pytest

from baserate import pe

pefile = pytest.importorskip("pefile")

SYSTEM32 = os.path.join(os.environ.get("SYSTEMROOT", "C:\\Windows"), "System32")
SAMPLE_SIZE = 60

# pefile resolves ordinals to names for these DLLs via lookup tables that this
# parser deliberately does not carry; imphash is skipped for files using them.
ORDLOOKUP_DLLS = {"ws2_32.dll", "wsock32.dll", "oleaut32.dll"}

pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or not os.path.isdir(SYSTEM32),
    reason="needs a Windows System32 corpus",
)


def _sample() -> list[str]:
    if not os.path.isdir(SYSTEM32):  # collection must not explode off Windows
        return []
    names = sorted(n for n in os.listdir(SYSTEM32) if n.lower().endswith((".dll", ".exe", ".sys")))
    paths = [os.path.join(SYSTEM32, n) for n in names]
    paths = [p for p in paths if os.path.isfile(p) and os.path.getsize(p) < 32 << 20]
    if not paths:
        return []
    step = max(1, len(paths) // SAMPLE_SIZE)
    return paths[::step][:SAMPLE_SIZE]


SAMPLES = _sample()


@pytest.mark.parametrize("path", SAMPLES, ids=os.path.basename)
def test_matches_pefile(path: str) -> None:
    with open(path, "rb") as fh:
        data = fh.read()
    try:
        ref = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError:
        pytest.skip("pefile rejects this file")

    got = pe.parse(data)

    assert got.machine == ref.FILE_HEADER.Machine
    assert got.timestamp == ref.FILE_HEADER.TimeDateStamp
    assert got.entry_point == ref.OPTIONAL_HEADER.AddressOfEntryPoint
    assert got.image_base == ref.OPTIONAL_HEADER.ImageBase
    assert got.size_of_image == ref.OPTIONAL_HEADER.SizeOfImage
    assert got.checksum == ref.OPTIONAL_HEADER.CheckSum
    assert got.subsystem == ref.OPTIONAL_HEADER.Subsystem
    assert got.dll_characteristics == ref.OPTIONAL_HEADER.DllCharacteristics
    assert got.is_64bit == (ref.OPTIONAL_HEADER.Magic == 0x20B)
    assert got.is_dll == ref.is_dll()

    assert len(got.sections) == len(ref.sections)
    for got_section, theirs in zip(got.sections, ref.sections, strict=True):
        assert got_section.name == theirs.Name.rstrip(b"\0").decode("latin-1", errors="replace")
        assert got_section.virtual_address == theirs.VirtualAddress
        assert got_section.virtual_size == theirs.Misc_VirtualSize
        assert got_section.raw_offset == theirs.PointerToRawData
        assert got_section.characteristics == theirs.Characteristics

    ref_imports = [
        (entry.dll.decode("latin-1"), imp)
        for entry in getattr(ref, "DIRECTORY_ENTRY_IMPORT", [])
        for imp in entry.imports
    ]
    assert len(got.imports) == len(ref_imports)
    for mine, (dll, theirs) in zip(got.imports, ref_imports, strict=True):
        assert mine.dll == dll
        if theirs.import_by_ordinal:
            # pefile fills in a name for ordinals in its lookup tables; this
            # parser reports the ordinal it actually read from the thunk.
            assert mine.name is None
            assert mine.ordinal == theirs.ordinal
        else:
            assert mine.name == (theirs.name.decode("latin-1") if theirs.name else None)

    uses_ordlookup = any(
        imp.name is None and imp.dll.lower() in ORDLOOKUP_DLLS for imp in got.imports
    )
    if not uses_ordlookup:
        assert got.imphash() == ref.get_imphash()

    ref_exports = [
        s.name.decode("latin-1")
        for s in getattr(getattr(ref, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])
        if s.name
    ]
    assert got.export_names == ref_exports

    ref.close()


def test_sample_is_not_empty() -> None:
    assert len(SAMPLES) >= 10, "corpus too small for the differential test to mean anything"
