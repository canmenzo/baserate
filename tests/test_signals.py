"""Every signal must have both a case where it fires and a case where it does not.

The parametrised test below is generated from the catalogue itself, so adding a
signal without declaring how to trigger it fails the suite. That keeps the
catalogue honest: a predicate nobody can demonstrate is a predicate nobody has
checked.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from baserate.features import Features
from baserate.signals import SIGNALS, Signal, evaluate

DLLCHAR_ALL = 0x0040 | 0x0100 | 0x4000  # DYNAMIC_BASE | NX_COMPAT | GUARD_CF


def clean() -> Features:
    """A well-formed, signed, MSVC-built binary: the null hypothesis."""
    return Features(
        path="clean.exe",
        size=200_000,
        is_signed=True,
        has_rich=True,
        has_debug_dir=True,
        has_reloc_dir=True,
        timestamp=1_700_000_000,
        checksum=0x1234,
        dll_characteristics=DLLCHAR_ALL,
        section_count=5,
        section_names=[".text", ".rdata", ".data", ".rsrc", ".reloc"],
        max_section_entropy=6.4,
        entry_section_entropy=6.1,
        entry_section_name=".text",
        entry_in_executable=True,
        max_virt_over_raw=1.05,
        import_count=180,
        dll_count=9,
    )


# What it takes to make each signal fire, one field at a time.
TRIGGERS: dict[str, dict[str, Any]] = {
    "unsigned": {"is_signed": False},
    "no_rich_header": {"has_rich": False},
    "no_debug_directory": {"has_debug_dir": False},
    "timestamp_implausible": {"timestamp": 0},
    "pdb_path_present": {"has_pdb_path": True},
    "high_entropy_entry_section": {"entry_section_entropy": 7.4},
    "high_entropy_any_section": {"max_section_entropy": 7.6},
    "tiny_import_table": {"import_count": 4},
    "no_imports": {"import_count": 0},
    "nonstandard_section_name": {"section_names": [".text", "UPX0"]},
    "virtual_size_inflation": {"max_virt_over_raw": 12.0},
    "wx_section": {"has_wx_section": True},
    "entry_point_outside_code": {"entry_in_executable": False},
    "entry_point_in_last_section": {"entry_in_last_section": True},
    "entry_point_in_writable_section": {"entry_in_writable": True},
    "large_overlay": {"overlay_ratio": 0.6, "overlay_size": 120_000},
    "high_entropy_overlay": {"overlay_size": 40_000, "overlay_entropy": 7.9},
    "tls_callbacks": {"has_tls_dir": True},
    "aslr_disabled": {"dll_characteristics": DLLCHAR_ALL & ~0x0040},
    "dep_disabled": {"dll_characteristics": DLLCHAR_ALL & ~0x0100},
    "no_control_flow_guard": {"dll_characteristics": DLLCHAR_ALL & ~0x4000},
    "checksum_zero": {"checksum": 0},
    "high_ordinal_imports": {"ordinal_import_ratio": 0.9},
    "api_injection": {"api_groups": {"injection"}},
    "api_dynamic_resolution": {"api_groups": {"dynamic_resolution"}},
    "api_anti_analysis": {"api_groups": {"anti_analysis"}},
    "api_crypto": {"api_groups": {"crypto"}},
    "api_network": {"api_groups": {"network"}},
    "api_persistence": {"api_groups": {"persistence"}},
    "api_privilege": {"api_groups": {"privilege"}},
    "api_discovery": {"api_groups": {"discovery"}},
    "api_capture": {"api_groups": {"capture"}},
    "url_string": {"has_url": True},
    "ip_literal_string": {"has_ip_literal": True},
    "run_key_string": {"has_run_key": True},
    "powershell_string": {"has_powershell_ref": True},
    "long_base64_blob": {"has_long_b64": True},
}


def test_every_signal_declares_a_trigger() -> None:
    missing = [s.id for s in SIGNALS if s.id not in TRIGGERS]
    assert not missing, f"signals with no declared trigger: {missing}"
    extra = set(TRIGGERS) - {s.id for s in SIGNALS}
    assert not extra, f"triggers for signals that no longer exist: {extra}"


def test_clean_fixture_fires_nothing() -> None:
    assert evaluate(clean()) == []


@pytest.mark.parametrize("signal", SIGNALS, ids=lambda s: s.id)
def test_signal_fires_on_its_trigger(signal: Signal) -> None:
    assert not signal.predicate(clean())
    assert signal.predicate(replace(clean(), **TRIGGERS[signal.id]))


@pytest.mark.parametrize("signal", SIGNALS, ids=lambda s: s.id)
def test_signal_is_documented(signal: Signal) -> None:
    assert signal.title and signal.rationale and signal.evades
    assert signal.category in {"provenance", "packing", "structure", "capability", "content"}


def test_ids_are_unique() -> None:
    ids = [s.id for s in SIGNALS]
    assert len(ids) == len(set(ids))
