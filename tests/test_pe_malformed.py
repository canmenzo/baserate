"""Damaged input must produce a diagnosis, never a traceback.

Triage tools meet broken files constantly: truncated downloads, carved memory,
and headers a packer wrote by hand. The contract is that pe.parse either returns
a PEFile (possibly with warnings) or raises PEFormatError. Nothing else.
"""

from __future__ import annotations

import struct

import pytest

from baserate import pe


def _minimal_pe(sections: int = 1, plus: bool = True) -> bytearray:
    """Assemble the smallest structurally valid PE this parser should accept."""
    e_lfanew = 0x80
    opt_size = 0xF0 if plus else 0xE0
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\0\0"
    coff = e_lfanew + 4
    struct.pack_into("<HHIIIHH", buf, coff, 0x8664, sections, 0x60000000, 0, 0, opt_size, 0x22)
    opt = coff + 20
    struct.pack_into("<H", buf, opt, 0x20B if plus else 0x10B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # entry point
    rest = opt + 32
    struct.pack_into("<I", buf, rest, 0x1000)  # section alignment
    struct.pack_into("<I", buf, rest + 4, 0x200)  # file alignment
    struct.pack_into("<I", buf, rest + 28, 0x400)  # size of headers
    after_stack = rest + 40 + (32 if plus else 16)
    struct.pack_into("<I", buf, after_stack + 4, 16)  # NumberOfRvaAndSizes
    sect = opt + opt_size
    for i in range(sections):
        off = sect + i * 40
        buf[off : off + 8] = b".text\0\0\0"
        struct.pack_into("<IIII", buf, off + 8, 0x200, 0x1000, 0x200, 0x400)
        struct.pack_into("<I", buf, off + 36, 0x60000020)
    return buf + bytearray(0x200)


def test_minimal_pe_parses() -> None:
    p = pe.parse(bytes(_minimal_pe()))
    assert p.is_64bit
    assert [s.name for s in p.sections] == [".text"]
    assert p.parse_warnings == []


def test_pe32_layout_parses() -> None:
    p = pe.parse(bytes(_minimal_pe(plus=False)))
    assert not p.is_64bit
    assert p.section_alignment == 0x1000


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"MZ",
        b"not a pe at all, just some bytes here",
        b"MZ" + b"\0" * 0x3E + struct.pack("<I", 0xFFFFFF),
        b"MZ" + b"\0" * 0x3E + struct.pack("<I", 0x40) + b"XXXX" + b"\0" * 64,
    ],
)
def test_garbage_raises_peformaterror(data: bytes) -> None:
    with pytest.raises(pe.PEFormatError):
        pe.parse(data)


def test_truncated_section_table_warns_not_raises() -> None:
    buf = _minimal_pe(sections=8)
    p = pe.parse(bytes(buf[:0x180]))
    assert any("truncated" in w for w in p.parse_warnings)


def test_section_pointing_past_eof_is_neutralised() -> None:
    buf = _minimal_pe()
    sect = 0x84 + 20 + 0xF0
    struct.pack_into("<I", buf, sect + 20, 0xDEADBE)  # PointerToRawData past EOF
    p = pe.parse(bytes(buf))
    assert p.sections[0].raw_size == 0
    assert any("past EOF" in w for w in p.parse_warnings)
    assert p.section_data(p.sections[0]) == b""


def test_absurd_section_count_is_clamped() -> None:
    buf = _minimal_pe()
    struct.pack_into("<H", buf, 0x84 + 2, 0xFFFF)
    p = pe.parse(bytes(buf))
    assert len(p.sections) <= pe.MAX_SECTIONS
    assert any("clamped" in w or "truncated" in w for w in p.parse_warnings)


def test_unmapped_import_directory_warns() -> None:
    buf = _minimal_pe()
    after_stack = 0x84 + 20 + 32 + 40 + 32
    dir_start = after_stack + 8
    struct.pack_into("<II", buf, dir_start + pe.DIR_IMPORT * 8, 0xBADC0DE, 0x100)
    p = pe.parse(bytes(buf))
    assert p.imports == []
    assert any("unmapped" in w for w in p.parse_warnings)


def test_rva_to_offset_outside_any_section() -> None:
    p = pe.parse(bytes(_minimal_pe()))
    assert p.rva_to_offset(0x1000) == 0x400
    assert p.rva_to_offset(0xFFFFFF) is None
