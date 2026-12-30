"""Tests for fail_modes.py (lesson 05, section 2.10). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -p no:cacheprovider -k fail_modes
"""

import copy

from aisec_lab import load_lab_module

fm = load_lab_module(__file__, "fail_modes")


def by_device(devices=None):
    out = {}
    for f in fm.audit(devices or fm.DEVICES):
        out.setdefault(f.device, []).append(f.code)
    return out


def dev(i):
    return copy.deepcopy([d for d in fm.DEVICES if d["id"] == i][0])


def test_expected_findings_on_the_fake_estate():
    assert by_device() == {"D02": ["FM-01"], "D03": ["FM-02", "FM-03"], "D05": ["FM-04"], "D07": ["FM-05"]}


def test_hardened_devices_pass():
    found = by_device()
    for good in ("D01", "D04", "D06", "D08", "D09"):
        assert good not in found
    assert "fallback VLAN" in fm.recommend(dev("D08"))      # fail-open accepted only with its reason


def test_tap_cannot_block_and_loses_only_visibility():
    d = dev("D09")
    assert fm.outcome(d, healthy=True, malicious=True) == "passes, alert raised"
    assert fm.outcome(d, healthy=False, malicious=True) == "passes, unseen (visibility lost)"


def test_inline_fail_open_lets_attacks_through_uninspected():
    assert fm.outcome(dev("D03"), healthy=False, malicious=True) == "passes, UNINSPECTED"
    assert fm.outcome(dev("D03"), healthy=True, malicious=True) == "blocked"


def test_inline_fail_closed_turns_failure_into_outage():
    assert fm.outcome(dev("D07"), healthy=False, malicious=False) == "dropped (outage)"


def test_compensating_control_clears_fm02_but_silent_bypass_still_flagged():
    d = dev("D03")
    d["compensating"] = "origin accepts traffic only from the WAF; app-layer input validation"
    assert by_device([d]) == {"D03": ["FM-03"]}
    d["bypass_alert"] = True
    assert by_device([d]) == {}


def test_ha_pair_clears_single_point_of_failure():
    d = dev("D07")
    d["ha_pair"] = True
    assert by_device([d]) == {}


def test_door_recommendations_split_by_purpose():
    assert fm.recommend(dev("D05")).startswith("fail-safe")
    assert fm.recommend(dev("D06")).startswith("fail-closed")
    fixed = dev("D05")
    fixed["fail"] = "open"
    assert by_device([fixed]) == {}
