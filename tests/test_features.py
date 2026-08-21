from __future__ import annotations

import os

from baserate.features import API_GROUPS, _api_key, shannon


def test_entropy_bounds() -> None:
    assert shannon(b"") == 0.0
    assert shannon(bytes(4096)) == 0.0
    assert 7.9 < shannon(os.urandom(65536)) <= 8.0
    # English-ish text lands in the range real code occupies.
    assert 3.0 < shannon(b"the quick brown fox " * 200) < 5.0


def test_entropy_uses_a_bounded_sample() -> None:
    # A megabyte of zeroes followed by noise: only the sampled prefix counts.
    assert shannon(bytes(512 * 1024) + os.urandom(1024)) == 0.0


def test_api_key_strips_ansi_unicode_suffix() -> None:
    assert _api_key("CreateFileW") == "createfile"
    assert _api_key("CreateFileA") == "createfile"
    assert _api_key("WriteProcessMemory") == "writeprocessmemory"
    # Short names are left alone: "recv" must not become "rec".
    assert _api_key("recv") == "recv"
    assert _api_key("DnsQuery_A") == "dnsquery"


def test_api_groups_are_lowercase() -> None:
    for group, names in API_GROUPS.items():
        for name in names:
            assert name == name.lower(), f"{group}: {name} is not lowercase"


def test_no_group_entry_is_an_ansi_variant_of_another() -> None:
    """CreateFileW must be listed as "createfile"; listing both never matches twice."""
    every = {n for names in API_GROUPS.values() for n in names}
    for name in every:
        if len(name) > 4 and name.endswith(("a", "w")):
            assert name[:-1].rstrip("_") not in every, f"{name} duplicates its own base name"


def test_api_groups_do_not_overlap_confusingly() -> None:
    seen: dict[str, str] = {}
    for group, names in API_GROUPS.items():
        for name in names:
            if name in seen:
                assert seen[name] == group, f"{name} claimed by {seen[name]} and {group}"
            seen[name] = group
