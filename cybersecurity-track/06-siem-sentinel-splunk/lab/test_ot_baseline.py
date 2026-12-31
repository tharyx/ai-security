"""Tests for ot_baseline.py (lesson 02, section 2.8): learn a passive OT baseline, flag deviations.

Run from the repository root:
    python -m pytest cybersecurity-track/06-siem-sentinel-splunk -p no:cacheprovider
"""

import ipaddress
import re

import pytest

from aisec_lab import load_lab_module

ob = load_lab_module(__file__, "ot_baseline")

LEARN = ob.make_learning_flows()
BASE = ob.learn(LEARN)
TEST = ob.make_test_flows()
FIND = ob.detect(BASE, TEST)


def kinds_for(src=None, dst=None, findings=FIND):
    return sorted({f.kind for f in findings
                   if (src is None or f.flow["src"] == src) and (dst is None or f.flow["dst"] == dst)})


def test_synthetic_data_is_deterministic_and_uses_documentation_addresses():
    assert ob.make_learning_flows() == LEARN and ob.make_test_flows() == TEST
    docs = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    for f in LEARN + TEST:
        for ip in (f["src"], f["dst"]):
            assert any(ipaddress.ip_address(ip) in n for n in docs), ip


def test_learning_builds_talkers_functions_and_byte_maxima():
    assert len(LEARN) == 200 and BASE.start == "2026-12-12T00:00:00"
    assert ("192.0.2.21", "192.0.2.11", "modbus", 502) in BASE.talkers
    assert BASE.functions[("192.0.2.21", "192.0.2.11", "modbus")] == {3, 6}
    assert BASE.functions[("192.0.2.31", "192.0.2.11", "s7")] == {"read_var"}
    assert BASE.max_bytes[("192.0.2.41", "198.51.100.20", "https")] == 50_000


def test_normal_day_traffic_produces_no_findings():
    normal = ob.make_learning_flows("2026-12-15T00:00:00", 24)
    assert ob.detect(BASE, normal) == []


def test_clean_learning_window_has_no_warnings():
    assert ob.learning_quality(BASE, LEARN) == []


def test_short_learning_window_is_flagged():
    short = ob.make_learning_flows(hours=6)
    warns = ob.learning_quality(ob.learn(short), short)
    assert any("shorter than 24 h" in w for w in warns)


def test_off_shift_parameter_write_from_the_engineering_workstation():
    f = [x for x in FIND if x.flow["func"] == "write_var"]
    assert {x.kind for x in f} == {"NEW_FUNCTION", "OFF_SHIFT_WRITE"}
    assert all(x.flow["ts"] == "2026-12-15T02:14:00" for x in f)
    off = next(x for x in f if x.kind == "OFF_SHIFT_WRITE")
    assert off.severity == "high" and off.technique.startswith("T1692.001")


def test_program_download_is_high_and_maps_to_t0843():
    pc = [x for x in FIND if x.kind == "PROGRAM_CHANGE"]
    assert len(pc) == 1 and pc[0].flow["dst"] == "192.0.2.12"
    assert pc[0].technique.startswith("T0843 Program Download")


def test_day_shift_new_function_is_medium_not_off_shift():
    k = [x for x in FIND if x.flow["func"] == 16]
    assert [x.kind for x in k] == ["NEW_FUNCTION"] and k[0].severity == "medium"


def test_unregistered_laptop_is_a_new_asset_on_every_plc():
    assert kinds_for(src="192.0.2.99") == ["NEW_ASSET", "NEW_TALKER", "UNAUTHORISED_PROTO"]
    assert sorted({x.flow["dst"] for x in FIND if x.kind == "NEW_ASSET"}) == ["192.0.2.11", "192.0.2.12"]


def test_historian_database_protocol_to_the_jump_host_is_unauthorised():
    assert kinds_for(src="192.0.2.41", dst="198.51.100.10") == ["NEW_TALKER", "UNAUTHORISED_PROTO"]


def test_external_destination_from_the_dmz():
    ext = [x for x in FIND if x.kind == "EXTERNAL_DEST"]
    assert len(ext) == 1 and ext[0].flow["dst"] == "203.0.113.66"


def test_large_transfer_on_an_allowed_path():
    lt = [x for x in FIND if x.kind == "LARGE_TRANSFER"]
    assert len(lt) == 1 and lt[0].flow["dst"] == "198.51.100.20"
    assert "UNAUTHORISED_PROTO" not in kinds_for(src="192.0.2.41", dst="198.51.100.20")


def test_summary_counts():
    assert ob.summarise(FIND) == {"EXTERNAL_DEST": 1, "LARGE_TRANSFER": 1, "NEW_ASSET": 2, "NEW_FUNCTION": 2,
                                  "NEW_TALKER": 5, "OFF_SHIFT_WRITE": 1, "PROGRAM_CHANGE": 1,
                                  "UNAUTHORISED_PROTO": 3}


def test_ioc_only_baseline_misses_every_plc_change():
    hits = ob.ioc_only(TEST)
    assert len(hits) == 1 and hits[0]["dst"] == "203.0.113.66"
    assert not any(h["dst"].startswith("192.0.2.") for h in hits)


def test_dirty_learning_hides_baseline_findings_but_rules_survive_and_warn():
    dirty = LEARN + [f for f in TEST if f["src"] == "192.0.2.31" and f["proto"] == "s7"]
    dbase = ob.learn(dirty)
    warns = ob.learning_quality(dbase, dirty)
    assert any("learned as normal" in w for w in warns) and any("program-change" in w for w in warns)
    ews = kinds_for(src="192.0.2.31", findings=ob.detect(dbase, TEST))
    assert ews == ["OFF_SHIFT_WRITE", "PROGRAM_CHANGE"]


def test_staffed_hours_are_configurable_including_a_night_shift_that_wraps():
    f = dict(TEST[0], proto="modbus", func=6)
    night = (21, 5)                                   # staffed 21:00-04:59, lights-out by day
    assert ob.off_shift(dict(f, ts="2026-12-15T02:00:00"), night) is False
    assert ob.off_shift(dict(f, ts="2026-12-15T12:00:00"), night) is True
    assert ob.off_shift(dict(f, ts="2026-12-15T12:00:00"), (0, 24)) is False
    # under a night-shift plant the planted 02:14 write is staffed, the 13:00 write is not
    found = ob.detect(BASE, TEST, staffed=night)
    offs = sorted(x.flow["ts"] for x in found if x.kind == "OFF_SHIFT_WRITE")
    assert offs[-1] == "2026-12-15T14:20:00" and "2026-12-15T02:14:00" not in offs


def test_technique_ids_have_the_ics_or_v19_shape():
    for text in ob.TECHNIQUE.values():
        for tid in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", text):
            assert tid.startswith(("T08", "T16", "T17")) and tid != "T0855", tid


def test_demo_runs(capsys):
    assert ob.main([]) == 0
    out = capsys.readouterr().out
    assert "Baseline deviations: 16 findings" in out and "dirty baseline: ['OFF_SHIFT_WRITE', 'PROGRAM_CHANGE']" in out
