"""Minimal PE/COFF parser, standard library only.

Written by hand instead of wrapping `pefile` for two reasons: the format stays
visible in the source, and the parser can be differentially tested against
pefile over thousands of real binaries (see tests/test_pe_differential.py).

Every field read is bounds-checked. In triage, malformed headers are the normal
case, not the exception: a parser that raises on a truncated section table is a
parser that cannot look at the interesting half of the corpus.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

MZ = b"MZ"
PE_SIG = b"PE\0\0"

MACHINE_I386 = 0x014C
MACHINE_AMD64 = 0x8664
MACHINE_ARM64 = 0xAA64

MAGIC_PE32 = 0x010B
MAGIC_PE32_PLUS = 0x020B

# Data directory indices this tool reads.
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_SECURITY = 4  # Authenticode blob: a file offset, not an RVA
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_TLS = 9
DIR_DELAY_IMPORT = 13
DIR_CLR = 14

# Section characteristics.
SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

# Guards against pathological headers claiming absurd counts.
MAX_SECTIONS = 96
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS = 8192
MAX_TOTAL_THUNKS = 65536


class PEFormatError(ValueError):
    """The file is not a PE, or is damaged past the point of parsing."""


@dataclass(frozen=True)
class DataDirectory:
    rva: int
    size: int


@dataclass(frozen=True)
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_EXECUTE)

    @property
    def is_writable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_WRITE)

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & SCN_CNT_CODE)


@dataclass(frozen=True)
class ImportedSymbol:
    dll: str
    name: str | None
    ordinal: int | None

    @property
    def display(self) -> str:
        return self.name if self.name is not None else f"ord{self.ordinal}"


@dataclass
class PEFile:
    data: bytes
    machine: int
    number_of_sections: int
    timestamp: int
    characteristics: int
    magic: int
    entry_point: int
    image_base: int
    section_alignment: int
    file_alignment: int
    subsystem: int
    dll_characteristics: int
    size_of_image: int
    size_of_headers: int
    checksum: int
    directories: list[DataDirectory]
    sections: list[Section]
    imports: list[ImportedSymbol] = field(default_factory=list)
    import_dlls: list[str] = field(default_factory=list)
    export_names: list[str] = field(default_factory=list)
    rich_ids: list[tuple[int, int, int]] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)

    @property
    def is_64bit(self) -> bool:
        return self.magic == MAGIC_PE32_PLUS

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & 0x2000)

    @property
    def is_dotnet(self) -> bool:
        return self.directory(DIR_CLR).size > 0

    @property
    def is_signed(self) -> bool:
        """An Authenticode blob is present. Says nothing about whether it validates."""
        d = self.directory(DIR_SECURITY)
        return d.rva > 0 and d.size > 0

    def directory(self, index: int) -> DataDirectory:
        if index < len(self.directories):
            return self.directories[index]
        return DataDirectory(0, 0)

    def rva_to_offset(self, rva: int) -> int | None:
        for s in self.sections:
            # Use raw size when it exceeds virtual size: some packers declare a
            # tiny VirtualSize and stash data past it.
            span = max(s.virtual_size, s.raw_size)
            if s.virtual_address <= rva < s.virtual_address + span:
                offset = rva - s.virtual_address + s.raw_offset
                return offset if offset < len(self.data) else None
        # An RVA inside the headers maps 1:1.
        if rva < self.size_of_headers and rva < len(self.data):
            return rva
        return None

    def section_data(self, s: Section) -> bytes:
        return self.data[s.raw_offset : s.raw_offset + s.raw_size]

    def section_at_rva(self, rva: int) -> Section | None:
        for s in self.sections:
            span = max(s.virtual_size, s.raw_size)
            if s.virtual_address <= rva < s.virtual_address + span:
                return s
        return None

    @property
    def overlay_offset(self) -> int:
        """First byte after the last section raw data."""
        end = self.size_of_headers
        for s in self.sections:
            if s.raw_size:
                end = max(end, s.raw_offset + s.raw_size)
        return min(end, len(self.data))

    @property
    def overlay_size(self) -> int:
        return len(self.overlay())

    def overlay(self) -> bytes:
        """Appended data past the last section, minus the Authenticode blob.

        The certificate table is stored in the overlay region and is
        high-entropy by nature. Counting it as appended payload makes every
        signed binary look like it carries an encrypted second stage, which is
        how a triage tool teaches its user to ignore it.
        """
        start = self.overlay_offset
        cert = self.directory(DIR_SECURITY)
        if cert.rva and cert.size and cert.rva >= start:
            # For this directory the "rva" field is a raw file offset.
            end = min(cert.rva + cert.size, len(self.data))
            return self.data[start : cert.rva] + self.data[end:]
        return self.data[start:]

    def imphash(self) -> str:
        """MD5 over dll.func pairs in import-table order.

        Matches the pefile algorithm except for its ordinal-name lookup tables
        (ws2_32/oleaut32/wsock32), where this returns ordN instead of the
        resolved name. Documented divergence: the differential test skips the
        imphash comparison for files importing by ordinal from those DLLs.

        Empty when the file has no import table, matching pefile: an imphash of
        "nothing" is a hash collision waiting to cluster unrelated files.
        """
        if not self.imports:
            return ""
        parts: list[str] = []
        for imp in self.imports:
            lib = imp.dll.lower()
            for ext in (".dll", ".ocx", ".sys"):
                if lib.endswith(ext):
                    lib = lib[: -len(ext)]
                    break
            parts.append(f"{lib}.{imp.display.lower()}")
        return hashlib.md5(",".join(parts).encode()).hexdigest()

    def rich_hash(self) -> str | None:
        """MD5 over the cleartext Rich header entries (MSVC toolchain provenance)."""
        if not self.rich_ids:
            return None
        blob = b"".join(struct.pack("<HHI", pid, ver, cnt) for pid, ver, cnt in self.rich_ids)
        return hashlib.md5(blob).hexdigest()


def _u16(data: bytes, off: int) -> int:
    if off + 2 > len(data):
        raise PEFormatError(f"truncated at 0x{off:x}")
    return int(struct.unpack_from("<H", data, off)[0])


def _u32(data: bytes, off: int) -> int:
    if off + 4 > len(data):
        raise PEFormatError(f"truncated at 0x{off:x}")
    return int(struct.unpack_from("<I", data, off)[0])


def _u64(data: bytes, off: int) -> int:
    if off + 8 > len(data):
        raise PEFormatError(f"truncated at 0x{off:x}")
    return int(struct.unpack_from("<Q", data, off)[0])


def _asciiz(data: bytes, off: int | None, limit: int = 512) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\0", off, min(off + limit, len(data)))
    if end == -1:
        end = min(off + limit, len(data))
    return data[off:end].decode("latin-1")


def parse(data: bytes) -> PEFile:
    if len(data) < 0x40 or data[:2] != MZ:
        raise PEFormatError("no MZ header")

    e_lfanew = _u32(data, 0x3C)
    if e_lfanew <= 0 or e_lfanew + 24 > len(data):
        raise PEFormatError(f"bad e_lfanew 0x{e_lfanew:x}")
    if data[e_lfanew : e_lfanew + 4] != PE_SIG:
        raise PEFormatError("no PE signature")

    coff = e_lfanew + 4
    machine = _u16(data, coff)
    number_of_sections = _u16(data, coff + 2)
    timestamp = _u32(data, coff + 4)
    size_of_optional = _u16(data, coff + 16)
    characteristics = _u16(data, coff + 18)

    opt = coff + 20
    magic = _u16(data, opt)
    if magic not in (MAGIC_PE32, MAGIC_PE32_PLUS):
        raise PEFormatError(f"unknown optional header magic 0x{magic:04x}")
    plus = magic == MAGIC_PE32_PLUS

    entry_point = _u32(data, opt + 16)
    # PE32+ drops BaseOfData and widens ImageBase to 8 bytes; both layouts put
    # SectionAlignment at opt+32.
    image_base = _u64(data, opt + 24) if plus else _u32(data, opt + 28)
    rest = opt + 32

    section_alignment = _u32(data, rest)
    file_alignment = _u32(data, rest + 4)
    size_of_image = _u32(data, rest + 24)
    size_of_headers = _u32(data, rest + 28)
    checksum = _u32(data, rest + 32)
    subsystem = _u16(data, rest + 36)
    dll_characteristics = _u16(data, rest + 38)
    # Stack/heap reserve+commit: four fields, 4 bytes each in PE32, 8 in PE32+.
    after_stack = rest + 40 + (32 if plus else 16)
    number_of_rva_and_sizes = _u32(data, after_stack + 4)

    warnings: list[str] = []
    dir_start = after_stack + 8
    if number_of_rva_and_sizes > 16:
        warnings.append(f"NumberOfRvaAndSizes={number_of_rva_and_sizes} clamped to 16")
    directories: list[DataDirectory] = []
    for i in range(min(number_of_rva_and_sizes, 16)):
        off = dir_start + i * 8
        if off + 8 > len(data):
            warnings.append("data directory table truncated")
            break
        directories.append(DataDirectory(_u32(data, off), _u32(data, off + 4)))

    sect_start = opt + size_of_optional
    if number_of_sections > MAX_SECTIONS:
        warnings.append(f"NumberOfSections={number_of_sections} clamped to {MAX_SECTIONS}")
    sections: list[Section] = []
    for i in range(min(number_of_sections, MAX_SECTIONS)):
        off = sect_start + i * 40
        if off + 40 > len(data):
            warnings.append("section table truncated")
            break
        name = data[off : off + 8].rstrip(b"\0").decode("latin-1", errors="replace")
        raw_size = _u32(data, off + 16)
        raw_offset = _u32(data, off + 20)
        if raw_offset > len(data):
            warnings.append(f"section {name} points past EOF")
            raw_size = 0
        elif raw_offset + raw_size > len(data):
            warnings.append(f"section {name} raw data truncated")
            raw_size = len(data) - raw_offset
        sections.append(
            Section(
                name=name,
                virtual_size=_u32(data, off + 8),
                virtual_address=_u32(data, off + 12),
                raw_size=raw_size,
                raw_offset=raw_offset,
                characteristics=_u32(data, off + 36),
            )
        )

    pe = PEFile(
        data=data,
        machine=machine,
        number_of_sections=number_of_sections,
        timestamp=timestamp,
        characteristics=characteristics,
        magic=magic,
        entry_point=entry_point,
        image_base=image_base,
        section_alignment=section_alignment,
        file_alignment=file_alignment,
        subsystem=subsystem,
        dll_characteristics=dll_characteristics,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        checksum=checksum,
        directories=directories,
        sections=sections,
        parse_warnings=warnings,
    )
    _parse_imports(pe)
    _parse_exports(pe)
    pe.rich_ids = _parse_rich(data, e_lfanew)
    return pe


def _parse_imports(pe: PEFile) -> None:
    d = pe.directory(DIR_IMPORT)
    if not d.rva:
        return
    base = pe.rva_to_offset(d.rva)
    if base is None:
        pe.parse_warnings.append("import directory RVA unmapped")
        return

    thunk_size = 8 if pe.is_64bit else 4
    ordinal_flag = 0x8000000000000000 if pe.is_64bit else 0x80000000
    seen_dlls: list[str] = []
    thunks_left = MAX_TOTAL_THUNKS

    for i in range(MAX_IMPORT_DESCRIPTORS):
        off = base + i * 20
        if off + 20 > len(pe.data):
            pe.parse_warnings.append("import descriptors truncated")
            break
        original_first_thunk = _u32(pe.data, off)
        name_rva = _u32(pe.data, off + 12)
        first_thunk = _u32(pe.data, off + 16)
        if not original_first_thunk and not name_rva and not first_thunk:
            break

        dll = _asciiz(pe.data, pe.rva_to_offset(name_rva) if name_rva else None)
        if not dll:
            dll = f"<unnamed:{i}>"
        seen_dlls.append(dll)

        thunk_rva = original_first_thunk or first_thunk
        thunk_off = pe.rva_to_offset(thunk_rva) if thunk_rva else None
        if thunk_off is None:
            continue

        if thunks_left <= 0:
            pe.parse_warnings.append(f"import thunks capped at {MAX_TOTAL_THUNKS}")
            break
        for j in range(min(MAX_THUNKS, thunks_left)):
            thunks_left -= 1
            t_off = thunk_off + j * thunk_size
            if t_off + thunk_size > len(pe.data):
                break
            value = _u64(pe.data, t_off) if pe.is_64bit else _u32(pe.data, t_off)
            if value == 0:
                break
            if value & ordinal_flag:
                pe.imports.append(ImportedSymbol(dll, None, value & 0xFFFF))
            else:
                # IMAGE_IMPORT_BY_NAME: u16 hint, then the asciiz name.
                hint_off = pe.rva_to_offset(value & 0x7FFFFFFF)
                if hint_off is None:
                    continue
                pe.imports.append(ImportedSymbol(dll, _asciiz(pe.data, hint_off + 2), None))

    pe.import_dlls = seen_dlls


def _parse_exports(pe: PEFile) -> None:
    d = pe.directory(DIR_EXPORT)
    if not d.rva:
        return
    base = pe.rva_to_offset(d.rva)
    if base is None or base + 40 > len(pe.data):
        return
    number_of_names = _u32(pe.data, base + 24)
    names_rva = _u32(pe.data, base + 32)
    names_off = pe.rva_to_offset(names_rva) if names_rva else None
    if names_off is None:
        return
    for i in range(min(number_of_names, 65536)):
        off = names_off + i * 4
        if off + 4 > len(pe.data):
            break
        name = _asciiz(pe.data, pe.rva_to_offset(_u32(pe.data, off)))
        if name:
            pe.export_names.append(name)


def _parse_rich(data: bytes, e_lfanew: int) -> list[tuple[int, int, int]]:
    """Recover the Rich header: MSVC toolchain provenance, XOR-masked.

    Backwards from the Rich marker: a 4-byte XOR key, then (product id, build,
    use count) triples, then a DanS marker once decoded.
    """
    stub = data[:e_lfanew]
    rich_at = stub.rfind(b"Rich")
    if rich_at == -1 or rich_at + 8 > len(stub):
        return []
    key = struct.unpack_from("<I", stub, rich_at + 4)[0]
    dans = None
    for off in range(rich_at - 4, 0x3F, -4):
        if struct.unpack_from("<I", stub, off)[0] ^ key == 0x536E6144:  # DanS
            dans = off
            break
    if dans is None:
        return []
    entries: list[tuple[int, int, int]] = []
    for off in range(dans + 16, rich_at, 8):
        if off + 8 > len(stub):
            break
        comp = struct.unpack_from("<I", stub, off)[0] ^ key
        count = struct.unpack_from("<I", stub, off + 4)[0] ^ key
        entries.append((comp >> 16, comp & 0xFFFF, count))
    return entries


def parse_file(path: str) -> PEFile:
    with open(path, "rb") as fh:
        return parse(fh.read())
