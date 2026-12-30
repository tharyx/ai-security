"""Tests for the strings / file-triage lab (lesson 04, section 2.8).

Run from the repository root:
    python -m pytest cybersecurity-track/05-soc-fundamentals -p no:cacheprovider
"""

import hashlib

from aisec_lab import load_lab_module

sl = load_lab_module(__file__, "strings_lite")
SAMPLE = sl.make_sample()


def texts(hits):
    return [h.text for h in hits]


def test_ascii_strings_are_found_with_their_offsets():
    hits = sl.extract_strings(SAMPLE, wide=False)
    first = hits[0]
    assert first.text == "This program cannot be run in DOS mode."
    assert SAMPLE[first.offset:first.offset + 4] == b"This"


def test_single_byte_mode_misses_the_wide_url():
    assert not any("203.0.113.50" in t for t in texts(sl.extract_strings(SAMPLE, wide=False)))


def test_wide_mode_finds_utf16_url_and_run_key():
    wide = [h for h in sl.extract_strings(SAMPLE) if h.encoding == "utf-16le"]
    assert texts(wide) == ["http://203.0.113.50/stage2.ps1",
                           "Software\\Microsoft\\Windows\\CurrentVersion\\Run"]


def test_min_len_drops_short_noise():
    assert "ok" not in texts(sl.extract_strings(SAMPLE))
    assert "ok" in texts(sl.extract_strings(SAMPLE, min_len=2))


def test_leads_are_classified_and_urls_defanged():
    cats = {lead[2]: lead[3] for lead in sl.triage(SAMPLE)["leads"]}
    assert cats["url"] == "hxxp://203[.]0[.]113[.]50/stage2.ps1"
    assert {"injection_api", "registry_run_key", "shell_command"} <= set(cats)
    assert "ipv4" not in cats  # the URL lead already carries the address


def test_defang_keeps_the_path_readable():
    assert sl.defang("https://cdn-stage.example/a.b/c.ps1") == "hxxps://cdn-stage[.]example/a.b/c.ps1"
    assert sl.defang("login-update.example") == "login-update[.]example"


def test_sha256_matches_hashlib():
    assert sl.triage(SAMPLE)["sha256"] == hashlib.sha256(SAMPLE).hexdigest()


def test_entropy_bounds():
    assert sl.entropy(b"") == 0.0
    assert sl.entropy(b"A" * 100) == 0.0
    assert round(sl.entropy(bytes(range(256))), 6) == 8.0


def test_packed_file_is_not_called_clean():
    t = sl.triage(sl.make_packed_sample())
    assert t["entropy"] > 7.2
    assert t["leads"] == []
    assert "not 'clean'" in t["note"]


def test_plain_sample_note_says_leads_not_verdict():
    assert sl.triage(SAMPLE)["note"] == "strings give leads to check, not a verdict"
