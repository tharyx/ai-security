"""Tests for removable_media.py (lesson 02, section 2.9).

Run from the repository root:
    python -m pytest cybersecurity-track/06-siem-sentinel-splunk -p no:cacheprovider
"""

import pytest

from aisec_lab import load_lab_module

rm = load_lab_module(__file__, "removable_media")

EVENTS, APPROVED, SCANS, HISTORY, CHANGES = rm.sample()
FIND = rm.detect(EVENTS, APPROVED, SCANS, HISTORY, CHANGES)


def kinds(host=None, findings=FIND):
    return sorted(k for k, h, _, _ in findings if host is None or h == host)


def test_three_sources_normalise_to_one_shape():
    assert {e["source"] for e in EVENTS} == {"driverframeworks", "security_6416", "mde"}
    for e in EVENTS:
        assert set(e) == {"ts", "host", "action", "serial", "cls", "user", "source"}
    assert [e["action"] for e in EVENTS[:3]] == ["connect", "connect", "disconnect"]
    assert EVENTS[1]["serial"] == "SN-UNKNOWN-77"           # taken from the 6416 device instance path


def test_unknown_source_is_rejected():
    with pytest.raises(ValueError):
        rm.normalise({"source": "syslog"})


def test_one_insert_seen_by_two_sources_is_counted_once():
    assert rm.count_only(EVENTS)["EWS-01"] == 2              # the naive dashboard double counts
    assert rm.count_only(rm.collapse(EVENTS))["EWS-01"] == 1


def test_unapproved_stick_on_engineering_workstation_then_hmi_change():
    assert kinds("EWS-01") == ["FIRST_SEEN_SERIAL", "USB_ON_OT_HOST", "USB_THEN_CHANGE"]
    detail = next(d for k, h, _, d in FIND if k == "USB_THEN_CHANGE")
    assert "9 min after USB SN-UNKNOWN-77" in detail


def test_change_outside_the_window_is_not_correlated():
    late = [{"ts": "2026-12-14T03:30:00", "host": "EWS-01", "what": "HMI project transfer"}]
    f = rm.detect(EVENTS, APPROVED, SCANS, HISTORY, late)
    assert "USB_THEN_CHANGE" not in kinds("EWS-01", f)


def test_approved_stick_needs_a_recent_clean_scan():
    assert kinds("EWS-02") == ["NOT_SCANNED"]                # SN-KIOSK-001 scanned 15 min before: fine
    fresh = dict(SCANS, **{"SN-KIOSK-002": ["2026-12-14T10:55:00"]})
    assert kinds("EWS-02", rm.detect(EVENTS, APPROVED, fresh, HISTORY, CHANGES)) == []


def test_a_scan_after_the_insert_does_not_count():
    after = dict(SCANS, **{"SN-KIOSK-002": ["2026-12-14T11:30:00"]})
    assert kinds("EWS-02", rm.detect(EVENTS, APPROVED, after, HISTORY, CHANGES)) == ["NOT_SCANNED"]


def test_it_laptop_gets_no_ot_rule_but_non_system_6416_is_noted():
    assert kinds("FIN-LT-07") == ["NON_SYSTEM_6416"]


def test_silent_ot_host_is_a_coverage_finding_not_a_clean_bill():
    silent = [f for f in FIND if f[0] == "SILENT_SOURCE"]
    assert [f[1] for f in silent] == ["HMI-SUP-01"]
    none_at_all = rm.detect([], APPROVED, SCANS, HISTORY, CHANGES)
    assert sorted(h for k, h, _, _ in none_at_all) == sorted(rm.OT_HOSTS)


def test_demo_runs(capsys):
    assert rm.main([]) == 0
    assert "USB_THEN_CHANGE" in capsys.readouterr().out
