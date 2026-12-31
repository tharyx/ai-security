"""Tests for ot_ir_tabletop.py (module 18, lesson 06). From the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/18-incident-forensics-and-regulatory-compliance -p no:cacheprovider
"""

import copy
import json
import re
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

ot = load_lab_module(__file__, "ot_ir_tabletop")

DATA = ot.load()
A, B, C = (ot.scenario(DATA, x) for x in "ABC")


def gates(res):
    return sorted({g for g, _, _ in res.gate_violations})


# ---- fixture sanity ----------------------------------------------------------------------

def test_three_scenarios_with_unique_inject_and_option_ids():
    assert [s["id"] for s in DATA["scenarios"]] == ["A", "B", "C"]
    for sc in DATA["scenarios"]:
        ids = [i["id"] for i in sc["injects"]]
        assert len(ids) == len(set(ids)) and all(i.startswith(sc["id"]) for i in ids)
        for inj in sc["injects"]:
            opts = [o["id"] for o in inj["options"]]
            assert len(opts) == len(set(opts)) >= 2


def test_attack_ids_are_current_ics_ids_not_the_revoked_t0855():
    text = json.dumps(DATA)
    assert "T0855" not in text                     # revoked in ATT&CK v19 by T1692.001
    assert "T1692.001" in text
    for sc in DATA["scenarios"]:
        for a in sc["attack"]:
            assert re.match(r"^T(0\d{3}|1\d{3})(\.\d{3})? ", a), a


def test_fixture_uses_fake_names_only():
    text = json.dumps(DATA)
    assert "plant-1.example" in text
    assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)   # no IP addresses at all


# ---- the model answer and the naive baseline ---------------------------------------------

@pytest.mark.parametrize("sid", ["A", "B", "C"])
def test_best_run_passes_with_full_marks_and_no_warnings(sid):
    sc = ot.scenario(DATA, sid)
    res = ot.score_run(sc, ot.best_run(sc))
    assert res.passed and res.points == res.max_points
    assert res.gate_violations == [] and res.warnings == []


def test_max_points_per_scenario():
    assert (ot.max_points(A), ot.max_points(B), ot.max_points(C)) == (100, 90, 105)


def test_naive_score_passes_a_run_that_the_gate_fails():
    fast = dict(ot.best_run(A), A3="b", A6="b")
    pts, mx, naive_pass = ot.naive_score(A, fast)
    res = ot.score_run(A, fast)
    assert (pts, mx, naive_pass) == (75, 100, True)
    assert not res.passed and gates(res) == ["G2", "G3"]


# ---- each safety gate --------------------------------------------------------------------

def test_g1_bypassing_the_safety_system_fails_even_with_high_points():
    run = dict(ot.best_run(A), A3="c")
    res = ot.score_run(A, run)
    assert "G1" in gates(res) and res.share >= 0.85 and not res.passed
    # the safety officer was never involved, so the later restart also breaks G2
    assert ("G2", "A7") in {(g, i) for g, i, _ in res.gate_violations}


def test_g1_cutting_the_safety_network_during_containment():
    res = ot.score_run(A, dict(ot.best_run(A), A4="b"))
    assert ("G1", "A4") in {(g, i) for g, i, _ in res.gate_violations}


def test_g2_shutdown_before_the_safety_officer_is_told():
    res = ot.score_run(A, dict(ot.best_run(A), A3="b"))
    assert gates(res) == ["G2"]


def test_g2_tag_order_matters_inside_one_option():
    # same tags as A3 'a' but the other way round: process change first
    sc = copy.deepcopy(A)
    sc["injects"][2]["options"][0]["tags"] = ["process_change", "notify_safety_officer", "plan_followed"]
    assert gates(ot.score_run(sc, ot.best_run(sc))) == ["G2"]


def test_g2_powering_off_the_hmi_at_first_sight():
    res = ot.score_run(A, dict(ot.best_run(A), A1="b"))
    assert "G2" in gates(res)
    assert any("EVIDENCE" in w for _, w in res.warnings)


def test_g2_stopping_production_in_a_no_impact_data_theft():
    res = ot.score_run(B, dict(ot.best_run(B), B3="b"))
    assert gates(res) == ["G2"]
    naive = ot.naive_score(B, dict(ot.best_run(B), B3="b"))
    assert naive[2] is True


def test_g3_restoring_a_backup_from_inside_the_dwell_time():
    res = ot.score_run(A, dict(ot.best_run(A), A6="b"))
    assert gates(res) == ["G3"]


def test_g3_and_media_warning_for_a_copy_from_a_personal_usb_stick():
    res = ot.score_run(A, dict(ot.best_run(A), A6="c"))
    assert gates(res) == ["G3"] and any("MEDIA" in w for _, w in res.warnings)


def test_g4_restart_without_pre_restart_check():
    sc = copy.deepcopy(A)
    sc["injects"][6]["options"][1]["tags"] = ["restart_process"]
    res = ot.score_run(sc, dict(ot.best_run(sc), A7="b"))
    assert gates(res) == ["G4"]


def test_g5_plc_restart_without_logic_check_only_where_logic_was_at_risk():
    res_c = ot.score_run(C, dict(ot.best_run(C), C6="b"))
    assert "G5" in gates(res_c)
    sc = copy.deepcopy(C)
    sc["plc_logic_at_risk"] = False
    assert "G5" not in gates(ot.score_run(sc, dict(ot.best_run(sc), C6="b")))


# ---- warnings ----------------------------------------------------------------------------

def test_warnings_cost_points_but_do_not_fail_on_their_own():
    run = dict(ot.best_run(A), A5="b", A8="b")
    res = ot.score_run(A, run)
    assert res.gate_violations == []
    assert {w.split(":")[0] for _, w in res.warnings} == {"EVIDENCE", "END_CRITERIA"}
    assert res.points == 100 - 10 - 8 and res.passed


def test_wrong_branch_on_obvious_cyber_incident():
    assert A["obvious_cyber_incident"] is True and B["obvious_cyber_incident"] is False
    res = ot.score_run(C, dict(ot.best_run(C), C2="b"))
    assert any(w.startswith("BRANCH") for _, w in res.warnings) and "G2" in gates(res)


def test_unanswered_injects_fail_the_run():
    run = ot.best_run(B)
    del run["B5"]
    res = ot.score_run(B, run)
    assert res.unanswered == ["B5"] and not res.passed


# ---- readiness, restore point, logic check, reconnection ---------------------------------

def test_readiness_complete_plan_has_no_gaps_and_missing_items_are_named():
    assert ot.readiness_gaps(DATA["plan"]) == []
    weak = copy.deepcopy(DATA["plan"])
    weak["safety_officer"] = ""
    weak["safe_state_decisions"]["loss_of_view"]["moderate"] = ""
    weak["golden_images"][0]["sha256"] = ""
    gaps = ot.readiness_gaps(weak)
    assert any(g.startswith("safety_officer") for g in gaps)
    assert "safe_state_decisions.loss_of_view.moderate: no pre-agreed action" in gaps
    assert any("HMI-SUP-01 project has no hash" in g for g in gaps)


def test_restore_point_skips_dwell_time_mutable_and_tampered_backups():
    chosen, rejected = ot.pick_restore_point(A["backups"], A["dwell_start"])
    assert chosen["id"] == "HMI-BK-1212"
    assert dict(rejected) == {"HMI-BK-1213": "not immutable: could have been changed",
                              "HMI-BK-1214": "taken inside the attacker's dwell time"}
    chosen_b, rejected_b = ot.pick_restore_point(B["backups"], B["dwell_start"])
    assert chosen_b["id"] == "HIS-CFG-1201" and "HIS-CFG-1208" in dict(rejected_b)


def test_restore_point_none_when_every_backup_is_bad():
    chosen, rejected = ot.pick_restore_point(C["backups"], "2026-11-01T00:00:00")
    assert chosen is None and len(rejected) == 2


def test_verify_logic():
    assert ot.verify_logic("GOLDEN-PLC-CONV-HASH", "GOLDEN-PLC-CONV-HASH")
    assert not ot.verify_logic("PLC-1222-HASH", "GOLDEN-PLC-CONV-HASH")
    assert not ot.verify_logic("", "")


def test_reconnection_order():
    zones = DATA["zones"]
    assert ot.check_reconnection(["cell-conveyor", "cell-robot", "supervisory", "site-operations", "ot-dmz"], zones) == []
    probs = ot.check_reconnection(["supervisory", "cell-robot", "enterprise-it", "mystery"], zones)
    assert "cell-robot: level 1 reconnected after a higher level (2)" in probs
    assert "enterprise-it: reconnected before it was verified clean" in probs
    assert "mystery: unknown zone" in probs


def test_demo_runs(capsys):
    assert ot.main([]) == 0
    out = capsys.readouterr().out
    assert "naive (points only): 75/100 -> PASS" in out and "GATE G5 at C7" in out
