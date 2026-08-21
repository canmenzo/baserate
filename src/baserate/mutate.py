"""Byte-level PE mutations, used to prove the signals detect what they claim.

The catalogue has no wild malware behind it yet (see the evidence tiers in
README.md). What it does have is this: take a real, clean, signed binary, apply
one adversary-shaped transformation to it, and assert that exactly the signal
which claims to notice that transformation starts firing.

That is not the same as detecting malware. It is the weaker, checkable claim
underneath: the predicate is wired to the bytes it says it is wired to. Each
mutation edits the header in place, so the file stays a parseable PE.
"""

from __future__ import annotations

import os
import struct
from collections.abc import Callable

from .pe import PEFormatError

DLLCHAR_DYNAMIC_BASE = 0x0040
DLLCHAR_NX_COMPAT = 0x0100
DLLCHAR_GUARD_CF = 0x4000

SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_WRITE = 0x80000000


class _Offsets:
    """Where the fields a mutation needs to touch actually live in the file."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise PEFormatError("no MZ header")
        self.e_lfanew = int(struct.unpack_from("<I", data, 0x3C)[0])
        if data[self.e_lfanew : self.e_lfanew + 4] != b"PE\0\0":
            raise PEFormatError("no PE signature")
        coff = self.e_lfanew + 4
        self.timestamp = coff + 4
        self.section_count = int(struct.unpack_from("<H", data, coff + 2)[0])
        size_of_optional = int(struct.unpack_from("<H", data, coff + 16)[0])
        opt = coff + 20
        plus = struct.unpack_from("<H", data, opt)[0] == 0x20B
        rest = opt + 32
        self.checksum = rest + 32
        self.dll_characteristics = rest + 38
        after_stack = rest + 40 + (32 if plus else 16)
        self.directories = after_stack + 8
        self.sections = opt + size_of_optional

    def directory(self, index: int) -> int:
        return self.directories + index * 8

    def section(self, index: int) -> int:
        return self.sections + index * 40


def strip_signature(data: bytes) -> bytes:
    """Zero the certificate data directory: the file is now unsigned."""
    out = bytearray(data)
    struct.pack_into("<II", out, _Offsets(data).directory(4), 0, 0)
    return bytes(out)


def zero_timestamp(data: bytes) -> bytes:
    out = bytearray(data)
    struct.pack_into("<I", out, _Offsets(data).timestamp, 0)
    return bytes(out)


def zero_checksum(data: bytes) -> bytes:
    out = bytearray(data)
    struct.pack_into("<I", out, _Offsets(data).checksum, 0)
    return bytes(out)


def clear_dll_characteristics(data: bytes, flags: int) -> bytes:
    """Turn off mitigation opt-ins (ASLR, DEP, CFG)."""
    off = _Offsets(data).dll_characteristics
    out = bytearray(data)
    current = struct.unpack_from("<H", out, off)[0]
    struct.pack_into("<H", out, off, current & ~flags)
    return bytes(out)


def rename_section(data: bytes, index: int, name: str) -> bytes:
    """Give a section a packer-style name."""
    off = _Offsets(data).section(index)
    out = bytearray(data)
    out[off : off + 8] = name.encode("latin-1")[:8].ljust(8, b"\0")
    return bytes(out)


def make_section_wx(data: bytes, index: int) -> bytes:
    """Mark a section writable and executable."""
    off = _Offsets(data).section(index) + 36
    out = bytearray(data)
    current = struct.unpack_from("<I", out, off)[0]
    struct.pack_into("<I", out, off, current | SCN_MEM_EXECUTE | SCN_MEM_WRITE)
    return bytes(out)


def inflate_virtual_size(data: bytes, index: int, factor: int = 8) -> bytes:
    """Claim far more memory than the file supplies, the way a stub does."""
    off = _Offsets(data).section(index)
    out = bytearray(data)
    raw = struct.unpack_from("<I", out, off + 16)[0]
    struct.pack_into("<I", out, off + 8, max(raw * factor, 0x1000))
    return bytes(out)


def append_encrypted_overlay(data: bytes, size: int = 256 * 1024) -> bytes:
    """Append a high-entropy blob past the last section."""
    return data + os.urandom(size)


MUTATIONS: dict[str, Callable[[bytes], bytes]] = {
    "strip_signature": strip_signature,
    "zero_timestamp": zero_timestamp,
    "zero_checksum": zero_checksum,
    "upx_section_name": lambda d: rename_section(d, 0, "UPX0"),
    "wx_section": lambda d: make_section_wx(d, 0),
    "virtual_size_inflation": lambda d: inflate_virtual_size(d, 0),
    "encrypted_overlay": append_encrypted_overlay,
    "no_aslr": lambda d: clear_dll_characteristics(d, DLLCHAR_DYNAMIC_BASE),
    "no_dep": lambda d: clear_dll_characteristics(d, DLLCHAR_NX_COMPAT),
    "no_cfg": lambda d: clear_dll_characteristics(d, DLLCHAR_GUARD_CF),
}

# Which signal each mutation is supposed to switch on.
EXPECTED_SIGNAL: dict[str, str] = {
    "strip_signature": "unsigned",
    "zero_timestamp": "timestamp_implausible",
    "zero_checksum": "checksum_zero",
    "upx_section_name": "nonstandard_section_name",
    "wx_section": "wx_section",
    "virtual_size_inflation": "virtual_size_inflation",
    "encrypted_overlay": "high_entropy_overlay",
    "no_aslr": "aslr_disabled",
    "no_dep": "dep_disabled",
    "no_cfg": "no_control_flow_guard",
}
