"""The signal catalogue.

A signal is a named yes/no observation about a PE. It carries no severity and no
weight of its own: weight comes from the measured rate at which the signal fires
across the calibration corpus (see baseline.py). "Suspicious" is a claim about a
population, not about a file, and this module refuses to pretend otherwise.

Each signal states what it observes and why an analyst would care. The `evades`
field records the obvious way an adversary sidesteps it, because a signal whose
evasion is undocumented invites false confidence.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from .features import KNOWN_SECTIONS, Features

DLLCHAR_DYNAMIC_BASE = 0x0040
DLLCHAR_NX_COMPAT = 0x0100
DLLCHAR_GUARD_CF = 0x4000


@dataclass(frozen=True)
class Signal:
    id: str
    category: str
    title: str
    rationale: str
    evades: str
    predicate: Callable[[Features], bool]


SIGNALS: list[Signal] = [
    # ---- provenance -------------------------------------------------------
    Signal(
        "unsigned",
        "provenance",
        "No embedded Authenticode signature",
        "Most shipped software is signed; malware usually is not. Note that Windows "
        "also signs many system binaries by catalog rather than embedding a blob, so "
        "this fires on plenty of legitimate OS files.",
        "Steal or buy a code-signing certificate; sign the payload.",
        lambda f: not f.is_signed,
    ),
    Signal(
        "no_rich_header",
        "provenance",
        "No Rich header",
        "The Rich header records which MSVC toolchain components built the file. "
        "Its absence means a non-MSVC toolchain, a stripped header, or a packer.",
        "Copy a Rich header from a legitimate binary.",
        lambda f: not f.has_rich,
    ),
    Signal(
        "no_debug_directory",
        "provenance",
        "No debug directory",
        "Release builds from mainstream toolchains normally keep a debug directory "
        "with a CodeView entry. Packers and hand-built loaders often drop it.",
        "Emit a debug directory; it is not load-bearing.",
        lambda f: not f.has_debug_dir,
    ),
    Signal(
        "timestamp_implausible",
        "provenance",
        "Compile timestamp is zero, pre-1995, or in the future",
        "A zeroed or nonsensical TimeDateStamp is either a reproducible-build "
        "setting or a deliberate attempt to break timeline analysis.",
        "Write a plausible timestamp.",
        lambda f: f.timestamp == 0 or f.timestamp < 788918400 or f.timestamp > time.time(),
    ),
    Signal(
        "pdb_path_present",
        "provenance",
        "Build machine PDB path left in the file",
        "A leaked PDB path exposes the developer's directory layout and username, "
        "and is one of the most useful clustering artefacts in the file.",
        "Strip the debug directory before shipping.",
        lambda f: f.has_pdb_path,
    ),
    # ---- packing / obfuscation -------------------------------------------
    Signal(
        "high_entropy_entry_section",
        "packing",
        "Entry-point section entropy >= 7.0",
        "Compressed or encrypted code approaches 8 bits of entropy per byte. "
        "Native x86 code normally sits between 5.5 and 6.5.",
        "Pad with low-entropy filler, or encode rather than compress.",
        lambda f: f.entry_section_entropy >= 7.0,
    ),
    Signal(
        "high_entropy_any_section",
        "packing",
        "Some section has entropy >= 7.2",
        "Catches a packed payload stored in a section other than the one the entry "
        "point lives in - the usual shape of a stub plus an encrypted blob.",
        "Split the blob, or store it in resources or the overlay instead.",
        lambda f: f.max_section_entropy >= 7.2,
    ),
    Signal(
        "tiny_import_table",
        "packing",
        "Fewer than 10 imported symbols",
        "A real program needs dozens of APIs. A near-empty import table means the "
        "imports are resolved at runtime, which is what unpacking stubs do.",
        "Import a plausible set of unused APIs.",
        lambda f: f.import_count < 10,
    ),
    Signal(
        "no_imports",
        "packing",
        "No import table at all",
        "Almost nothing legitimate reaches the loader with zero imports.",
        "Import at least one API.",
        lambda f: f.import_count == 0,
    ),
    Signal(
        "nonstandard_section_name",
        "packing",
        "Section name outside the known-toolchain set",
        "Packers name their sections after themselves (UPX0, .aspack, .themida) or "
        "randomise them. Mainstream toolchains use a small, stable vocabulary.",
        "Use .text/.data/.rdata names.",
        lambda f: any(n not in KNOWN_SECTIONS for n in f.section_names),
    ),
    Signal(
        "virtual_size_inflation",
        "packing",
        "A section's virtual size is 3x its raw size or more",
        "The loader is being asked to reserve far more memory than the file "
        "supplies - room for a payload the stub will write at runtime.",
        "Pad the raw section to match.",
        lambda f: f.max_virt_over_raw >= 3.0,
    ),
    Signal(
        "wx_section",
        "packing",
        "Writable and executable section",
        "W+X is what self-modifying code needs and what modern toolchains never "
        "emit. It is one of the strongest structural signals in the catalogue.",
        "Set the page protections at runtime with VirtualProtect instead.",
        lambda f: f.has_wx_section,
    ),
    Signal(
        "entry_point_outside_code",
        "packing",
        "Entry point is not in an executable section",
        "Either the file is corrupt or the entry section is made executable at runtime by a stub.",
        "Mark the entry section executable.",
        lambda f: not f.entry_in_executable,
    ),
    Signal(
        "entry_point_in_last_section",
        "packing",
        "Entry point is in the last section",
        "Compilers put the entry point in the first code section. Packers append "
        "their stub as a new final section and repoint the entry there.",
        "Insert the stub section before .text.",
        lambda f: f.entry_in_last_section,
    ),
    Signal(
        "entry_point_in_writable_section",
        "packing",
        "Entry point sits in a writable section",
        "The code that runs first can rewrite itself.",
        "Separate the stub from its data.",
        lambda f: f.entry_in_writable,
    ),
    # ---- structure --------------------------------------------------------
    Signal(
        "large_overlay",
        "structure",
        "Overlay is more than 20% of the file",
        "Data appended past the last section is invisible to the loader. It is "
        "where installers keep their payload - and where droppers keep theirs.",
        "Store the payload in a resource instead.",
        lambda f: f.overlay_ratio > 0.20,
    ),
    Signal(
        "high_entropy_overlay",
        "structure",
        "Overlay entropy >= 7.0 and at least 1 KB",
        "An encrypted or compressed appended blob.",
        "Encode the blob to lower its entropy.",
        lambda f: f.overlay_size >= 1024 and f.overlay_entropy >= 7.0,
    ),
    Signal(
        "tls_callbacks",
        "structure",
        "TLS directory present",
        "TLS callbacks run before the entry point, which is the classic place to "
        "put an anti-debug check that a breakpoint on main will never see.",
        "Move the check into the entry point.",
        lambda f: f.has_tls_dir,
    ),
    Signal(
        "aslr_disabled",
        "structure",
        "ASLR not requested (no DYNAMIC_BASE)",
        "Shellcode and injectors sometimes need a fixed image base. Legitimate "
        "modern builds opt in to ASLR.",
        "Set the DYNAMIC_BASE flag.",
        lambda f: not (f.dll_characteristics & DLLCHAR_DYNAMIC_BASE),
    ),
    Signal(
        "dep_disabled",
        "structure",
        "DEP not requested (no NX_COMPAT)",
        "Code that executes data needs a non-NX heap or stack.",
        "Set the NX_COMPAT flag and allocate RX pages explicitly.",
        lambda f: not (f.dll_characteristics & DLLCHAR_NX_COMPAT),
    ),
    Signal(
        "no_control_flow_guard",
        "structure",
        "Control Flow Guard not enabled",
        "CFG is default-on in current MSVC. Its absence points at an older or "
        "non-Microsoft toolchain.",
        "Build with /guard:cf.",
        lambda f: not (f.dll_characteristics & DLLCHAR_GUARD_CF),
    ),
    Signal(
        "checksum_zero",
        "structure",
        "Optional header checksum is zero",
        "The loader only enforces the checksum for drivers and some system DLLs, so "
        "a zero value is common in hand-assembled or patched files.",
        "Recompute the checksum after patching.",
        lambda f: f.checksum == 0,
    ),
    Signal(
        "high_ordinal_imports",
        "structure",
        "More than half of imports are by ordinal",
        "Importing by ordinal hides API names from a strings pass. Legitimate for "
        "a few DLLs, unusual across the whole table.",
        "Import by name.",
        lambda f: f.ordinal_import_ratio > 0.5,
    ),
    # ---- capability (imports) --------------------------------------------
    Signal(
        "api_injection",
        "capability",
        "Process injection APIs imported",
        "VirtualAllocEx / WriteProcessMemory / CreateRemoteThread and friends: the "
        "file can write code into another process.",
        "Resolve these dynamically, or use direct syscalls.",
        lambda f: "injection" in f.api_groups,
    ),
    Signal(
        "api_dynamic_resolution",
        "capability",
        "LoadLibrary + GetProcAddress present",
        "The import table is not the whole story: the file can resolve any API at "
        "runtime. Ubiquitous in legitimate software too - the base rate says how much.",
        "Walk the export table by hash instead.",
        lambda f: "dynamic_resolution" in f.api_groups,
    ),
    Signal(
        "api_anti_analysis",
        "capability",
        "Debugger-detection APIs imported",
        "IsDebuggerPresent, NtQueryInformationProcess and similar: the file cares "
        "whether it is being watched.",
        "Read the PEB directly instead of calling the API.",
        lambda f: "anti_analysis" in f.api_groups,
    ),
    Signal(
        "api_crypto",
        "capability",
        "Cryptography APIs imported",
        "Ransomware needs them; so do updaters and browsers.",
        "Ship your own crypto implementation.",
        lambda f: "crypto" in f.api_groups,
    ),
    Signal(
        "api_network",
        "capability",
        "Network APIs imported",
        "The file can reach a network. Combined with injection or crypto, this is "
        "the shape of a downloader or a C2 implant.",
        "Resolve the network stack dynamically.",
        lambda f: "network" in f.api_groups,
    ),
    Signal(
        "api_persistence",
        "capability",
        "Registry/service persistence APIs imported",
        "The file can install itself to survive a reboot.",
        "Persist through COM or a scheduled task via WMI.",
        lambda f: "persistence" in f.api_groups,
    ),
    Signal(
        "api_privilege",
        "capability",
        "Token and privilege manipulation APIs imported",
        "AdjustTokenPrivileges and friends: the file manipulates its own or another "
        "process's security context.",
        "Resolve dynamically.",
        lambda f: "privilege" in f.api_groups,
    ),
    Signal(
        "api_discovery",
        "capability",
        "Process and host enumeration APIs imported",
        "Snapshotting processes or reading host identity: reconnaissance, or a "
        "check for which analysis tools are running.",
        "Read \\Device\\ objects or use NtQuerySystemInformation.",
        lambda f: "discovery" in f.api_groups,
    ),
    Signal(
        "api_capture",
        "capability",
        "Keyboard/screen capture APIs imported",
        "GetAsyncKeyState, SetWindowsHookEx, BitBlt: the shape of a keylogger or screen grabber.",
        "Use raw input or DXGI capture.",
        lambda f: "capture" in f.api_groups,
    ),
    # ---- content ----------------------------------------------------------
    Signal(
        "url_string",
        "content",
        "Contains a URL",
        "A hardcoded URL is the cheapest C2 or download target there is - and also "
        "how every legitimate program links to its own documentation.",
        "Build the URL at runtime from fragments.",
        lambda f: f.has_url,
    ),
    Signal(
        "ip_literal_string",
        "content",
        "Contains a dotted-quad IP literal",
        "Hardcoded IPs skip DNS. Much rarer in legitimate software than URLs.",
        "Encode the address, or resolve a domain.",
        lambda f: f.has_ip_literal,
    ),
    Signal(
        "run_key_string",
        "content",
        "References a CurrentVersion\\Run registry path",
        "The single most common autostart location on Windows.",
        "Build the key path at runtime.",
        lambda f: f.has_run_key,
    ),
    Signal(
        "powershell_string",
        "content",
        "References PowerShell",
        "A native binary that names PowerShell is usually about to launch it.",
        "Reference the interpreter indirectly.",
        lambda f: f.has_powershell_ref,
    ),
    Signal(
        "long_base64_blob",
        "content",
        "Contains a base64 run of 80+ characters",
        "Embedded encoded data: a certificate, a config blob, or a second stage.",
        "Use a different encoding.",
        lambda f: f.has_long_b64,
    ),
]

BY_ID: dict[str, Signal] = {s.id: s for s in SIGNALS}


def evaluate(f: Features) -> list[str]:
    """Return the ids of every signal that fires on these features."""
    return [s.id for s in SIGNALS if s.predicate(f)]
