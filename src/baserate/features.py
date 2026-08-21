"""Turn a parsed PE into the flat feature set that signals are evaluated over.

Signals are pure predicates over a Features object. Keeping extraction separate
from evaluation means calibration reads each file once, and every signal can be
unit-tested against a hand-built Features instance without a binary on disk.
"""

from __future__ import annotations

import collections
import math
import re
from dataclasses import dataclass, field

from .pe import DIR_BASERELOC, DIR_DEBUG, DIR_TLS, PEFile

# Entropy is measured over at most this many bytes per region. A 256 KiB sample
# pins Shannon entropy to well within 0.01 bits for the thresholds used here,
# and keeps a full-corpus calibration to minutes instead of hours.
ENTROPY_SAMPLE = 256 * 1024

# Section names emitted by mainstream toolchains (MSVC, clang, MinGW, .NET, Go,
# Rust) plus the Windows-internal ones seen across System32.
# fmt: off
KNOWN_SECTIONS = {
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".pdata", ".xdata",
    ".rsrc", ".reloc", ".tls", ".didat", ".debug", ".sxdata", ".gfids", ".00cfg",
    ".CRT", ".detourc", ".detourd", ".imrsiv", "fothk", ".voltbl", ".textbss",
    ".rodata", ".symtab", ".shared", ".orpc", ".dsc", "PAGE", "INIT", ".msvcjmc",
}
# fmt: on

STRING_MIN = 4
_ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % STRING_MIN)
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % STRING_MIN)

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]{4,}", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RUNKEY_RE = re.compile(r"software\\+microsoft\\+windows\\+currentversion\\+run", re.I)
_PDB_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|]{3,}\.pdb", re.I)
_B64_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")

# API groups. Names are matched case-insensitively; a trailing A/W is stripped
# before comparison, so CreateFileW and CreateFileA both match "createfile".
# fmt: off
API_GROUPS: dict[str, set[str]] = {
    "injection": {
        "virtualallocex", "writeprocessmemory", "createremotethread",
        "createremotethreadex", "ntunmapviewofsection", "ntwritevirtualmemory",
        "ntcreatethreadex", "queueuserapc", "setthreadcontext", "resumethread",
        "ntmapviewofsection", "rtlcreateuserthread", "openprocess",
    },
    "dynamic_resolution": {
        "loadlibrary", "loadlibraryex", "getprocaddress", "ldrloaddll",
        "ldrgetprocedureaddress",
    },
    "anti_analysis": {
        "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
        "outputdebugstring", "queryperformancecounter", "gettickcount", "gettickcount64",
        "ntsetinformationthread", "blockinput", "findwindow",
    },
    "crypto": {
        "cryptacquirecontext", "cryptencrypt", "cryptdecrypt", "cryptgenkey",
        "cryptderivekey", "crypthashdata", "bcryptencrypt", "bcryptdecrypt",
        "bcryptgeneratesymmetrickey", "cryptstringtobinary", "cryptbinarytostring",
    },
    "network": {
        "internetopen", "internetopenurl", "internetreadfile", "httpsendrequest",
        "httpopenrequest", "winhttpopen", "winhttpconnect", "winhttpsendrequest",
        "winhttpreaddata", "urldownloadtofile", "socket", "connect", "send", "recv",
        "wsastartup", "gethostbyname", "getaddrinfo", "dnsquery",
    },
    "persistence": {
        "regsetvalueex", "regcreatekeyex", "createservice", "openscmanager",
        "startservice", "changeserviceconfig", "createprocessasuser",
        "netscheduleaddjob", "copyfile", "movefileex",
    },
    "privilege": {
        "adjusttokenprivileges", "lookupprivilegevalue", "openprocesstoken",
        "duplicatetokenex", "impersonateloggedonuser", "setsecuritydescriptordacl",
    },
    "discovery": {
        "createtoolhelp32snapshot", "process32first", "process32next",
        "enumprocesses", "enumprocessmodules", "getsysteminfo", "getcomputername",
        "getusername", "netuserenum", "getnativesysteminfo", "getvolumeinformation",
    },
    "capture": {
        "getasynckeystate", "getkeystate", "setwindowshookex", "getforegroundwindow",
        "bitblt", "getdc", "createcompatiblebitmap", "getwindowtext",
    },
}
# fmt: on


def shannon(data: bytes) -> float:
    """Byte-level Shannon entropy in bits, 0.0 for empty input."""
    if not data:
        return 0.0
    sample = data[:ENTROPY_SAMPLE]
    counts = collections.Counter(sample)
    n = len(sample)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _extract_strings(data: bytes, limit: int) -> list[str]:
    blob = data[:limit]
    out = [m.group().decode("latin-1") for m in _ASCII_RE.finditer(blob)]
    out += [m.group().decode("utf-16-le", errors="replace") for m in _UTF16_RE.finditer(blob)]
    return out


@dataclass
class Features:
    path: str = ""
    size: int = 0

    # Header facts
    is_64bit: bool = False
    is_dll: bool = False
    is_dotnet: bool = False
    is_signed: bool = False
    subsystem: int = 0
    timestamp: int = 0
    checksum: int = 0
    dll_characteristics: int = 0
    has_rich: bool = False
    has_tls_dir: bool = False
    has_debug_dir: bool = False
    has_reloc_dir: bool = False

    # Sections
    section_count: int = 0
    section_names: list[str] = field(default_factory=list)
    max_section_entropy: float = 0.0
    entry_section_entropy: float = 0.0
    entry_section_name: str = ""
    entry_in_executable: bool = False
    entry_in_writable: bool = False
    entry_in_last_section: bool = False
    has_wx_section: bool = False
    max_virt_over_raw: float = 0.0
    zero_raw_sections: int = 0

    # Overlay
    overlay_size: int = 0
    overlay_ratio: float = 0.0
    overlay_entropy: float = 0.0

    # Imports
    import_count: int = 0
    dll_count: int = 0
    ordinal_import_ratio: float = 0.0
    api_groups: set[str] = field(default_factory=set)
    imports_lower: set[str] = field(default_factory=set)

    # Strings
    string_count: int = 0
    has_url: bool = False
    has_ip_literal: bool = False
    has_run_key: bool = False
    has_pdb_path: bool = False
    pdb_path: str = ""
    has_long_b64: bool = False
    has_powershell_ref: bool = False


def _api_key(name: str) -> str:
    """Normalise an imported name so CreateFileW, CreateFileA and DnsQuery_A all
    collapse onto the base name the API groups are written against."""
    low = name.lower()
    if len(low) > 4 and low.endswith(("a", "w")):
        low = low[:-1].rstrip("_")
    return low


def extract(pe: PEFile, path: str = "", string_limit: int = 8 * 1024 * 1024) -> Features:
    f = Features(path=path, size=len(pe.data))

    f.is_64bit = pe.is_64bit
    f.is_dll = pe.is_dll
    f.is_dotnet = pe.is_dotnet
    f.is_signed = pe.is_signed
    f.subsystem = pe.subsystem
    f.timestamp = pe.timestamp
    f.checksum = pe.checksum
    f.dll_characteristics = pe.dll_characteristics
    f.has_rich = bool(pe.rich_ids)
    f.has_tls_dir = pe.directory(DIR_TLS).rva > 0
    f.has_debug_dir = pe.directory(DIR_DEBUG).rva > 0
    f.has_reloc_dir = pe.directory(DIR_BASERELOC).rva > 0

    f.section_count = len(pe.sections)
    f.section_names = [s.name for s in pe.sections]
    for s in pe.sections:
        body = pe.section_data(s)
        ent = shannon(body)
        f.max_section_entropy = max(f.max_section_entropy, ent)
        if s.is_executable and s.is_writable:
            f.has_wx_section = True
        if s.raw_size == 0 and s.virtual_size > 0:
            f.zero_raw_sections += 1
        elif s.raw_size:
            f.max_virt_over_raw = max(f.max_virt_over_raw, s.virtual_size / s.raw_size)

    entry_section = pe.section_at_rva(pe.entry_point)
    if entry_section is not None:
        f.entry_section_name = entry_section.name
        f.entry_section_entropy = shannon(pe.section_data(entry_section))
        f.entry_in_executable = entry_section.is_executable
        f.entry_in_writable = entry_section.is_writable
        f.entry_in_last_section = entry_section is pe.sections[-1] and len(pe.sections) > 1

    overlay = pe.overlay()
    f.overlay_size = len(overlay)
    f.overlay_ratio = len(overlay) / len(pe.data) if pe.data else 0.0
    if overlay:
        f.overlay_entropy = shannon(overlay)

    f.import_count = len(pe.imports)
    f.dll_count = len(pe.import_dlls)
    if pe.imports:
        ordinals = sum(1 for i in pe.imports if i.name is None)
        f.ordinal_import_ratio = ordinals / len(pe.imports)
    f.imports_lower = {_api_key(i.name) for i in pe.imports if i.name}
    for group, names in API_GROUPS.items():
        if f.imports_lower & names:
            f.api_groups.add(group)

    strings = _extract_strings(pe.data, string_limit)
    f.string_count = len(strings)
    joined = "\n".join(strings)
    f.has_url = bool(_URL_RE.search(joined))
    f.has_ip_literal = any(
        all(0 <= int(o) <= 255 for o in m.group().split(".")) and not m.group().startswith("0.")
        for m in _IP_RE.finditer(joined)
    )
    f.has_run_key = bool(_RUNKEY_RE.search(joined))
    pdb = _PDB_RE.search(joined)
    f.has_pdb_path = pdb is not None
    f.pdb_path = pdb.group() if pdb else ""
    f.has_long_b64 = bool(_B64_RE.search(joined))
    f.has_powershell_ref = "powershell" in joined.lower()
    return f
