"""Tests for the enterprise AI security audit toolkit (lesson 06).

They check that the compliance checker flags real gaps (including the CERT-In 6-hour
readiness gap) and fails closed on missing evidence, that the risk register rates and
orders findings correctly, that the roadmap puts quick wins in 30 days and orders each
bucket by cost-benefit, and that the capstone rubric weights and scoring are right.

Run from the repository root:
    python -m pytest 10-capstone-project -v
"""

import copy
import json
import tempfile
from pathlib import Path

from aisec_lab import load_lab_module

kit = load_lab_module(__file__, "audit_toolkit")

AUDIT = kit.run_audit()


def result(control_id, target):
    return next(r for r in AUDIT.results if r.control_id == control_id and r.target == target)


def plan_by_id():
    return {p.id: p for p in AUDIT.plan}


# --- compliance checker ------------------------------------------------------

def test_six_hour_cert_in_readiness_gap_is_flagged():
    r = result("CERTIN-01", "ORG")
    assert not r.passed
    assert "last_drill_report_hours=19" in r.evidence
    risk = next(x for x in AUDIT.register if x.control_id == "CERTIN-01")
    assert risk.severity == "Critical"


def test_six_hour_readiness_passes_when_drill_meets_the_clock():
    estate = copy.deepcopy(AUDIT.estate)
    estate["organisation"]["incident"].update(six_hour_runbook=True, last_drill_report_hours=5)
    res = kit.run_compliance(estate, kit.load_catalog())
    assert next(r for r in res if r.control_id == "CERTIN-01").passed


def test_log_retention_needs_180_days_and_india():
    assert result("CERTIN-02", "AIS-01").passed          # 365 days, in India
    assert not result("CERTIN-02", "AIS-02").passed      # 30 days, abroad
    assert not result("CERTIN-02", "AIS-05").passed      # no logs at all


def test_missing_evidence_fails_closed():
    # AIS-05 was never security-tested: None is a finding, not a pass
    assert not result("NIST-MEA-01", "AIS-05").passed
    assert kit.check({"field": "no.such.field", "op": "<=", "value": 6}, {}) is False


def test_applies_if_limits_scope():
    targets = {r.target for r in AUDIT.results if r.control_id == "NIST-MAN-01"}
    assert targets == {"AIS-01", "AIS-04"}               # only high-impact decision systems
    dpa_targets = {r.target for r in AUDIT.results if r.control_id == "DPDP-04"}
    assert dpa_targets == {"AIS-02", "AIS-03", "AIS-05"}  # only systems with a vendor


def test_shadow_ai_and_owasp_coverage_gaps():
    assert not result("NIST-GOV-01", "AIS-05").passed
    assert ("AIS-02", "LLM05") in AUDIT.gaps
    assert sum(1 for sid, _ in AUDIT.gaps if sid == "AIS-05") == 6


# --- risk register -------------------------------------------------------------

def test_every_failed_check_becomes_one_risk():
    failed = [r for r in AUDIT.results if not r.passed]
    assert len(AUDIT.register) == len(failed)


def test_context_adjusts_likelihood_and_impact():
    inj = next(r for r in AUDIT.register if r.control_id == "LLM01:2026" and r.target == "AIS-02")
    assert (inj.likelihood, inj.impact, inj.score, inj.severity) == (5, 4, 20, "Critical")  # +1 customer-facing
    hitl = next(r for r in AUDIT.register if r.control_id == "NIST-MAN-01")
    assert (hitl.likelihood, hitl.impact, hitl.score) == (4, 5, 20)                         # +1 high-impact decision


def test_register_sorted_by_score_with_business_impact():
    scores = [r.score for r in AUDIT.register]
    assert scores == sorted(scores, reverse=True)
    assert all(r.business_impact for r in AUDIT.register)
    assert [kit.severity(s) for s in (25, 20, 19, 12, 11, 6, 5)] == \
        ["Critical", "Critical", "High", "High", "Medium", "Medium", "Low"]


# --- roadmap -------------------------------------------------------------------

def test_quick_wins_land_in_30_days():
    p = plan_by_id()
    for aid in ("A01", "A02", "A03", "A06", "A10", "A12"):
        assert p[aid].bucket == 30 and p[aid].label == "quick win", aid
    assert all(x.effort_weeks <= kit.QUICK_WIN_WEEKS for x in AUDIT.plan if x.bucket == 30)


def test_critical_risk_pulls_a_large_action_into_90_days():
    p = plan_by_id()
    assert p["A08"].effort_weeks > kit.CORE_WEEKS and p["A08"].closes_critical
    assert p["A08"].bucket == 90
    assert p["A11"].bucket == 180 and not p["A11"].closes_critical   # big effort, no Critical
    assert kit.bucket_for(14, closes_critical=True) == 180


def test_cost_benefit_ratio_and_ordering():
    p = plan_by_id()
    assert p["A01"].risk_reduction == 20 and p["A01"].ratio == 10.0     # 20 pts / INR 2 lakh
    assert p["A10"].risk_reduction == 28 and p["A10"].ratio == 18.67    # 16 + 12 pts / INR 1.5 lakh
    for bucket in (30, 90, 180):
        ratios = [x.ratio for x in AUDIT.plan if x.bucket == bucket]
        assert ratios == sorted(ratios, reverse=True), bucket
    assert [x.id for x in AUDIT.plan if x.bucket == 30][:3] == ["A10", "A02", "A01"]


def test_every_risk_is_covered_and_unneeded_actions_are_dropped():
    assert kit.uncovered_risks(AUDIT.register, AUDIT.plan) == []
    extra = kit.load_actions() + [{"id": "A99", "kind": "tooling", "owner": "x", "title": "nothing to fix",
                                   "closes": ["CERTIN-04"], "effort_weeks": 1, "cost_inr_lakh": 1}]
    assert "A99" not in {x.id for x in kit.plan_roadmap(AUDIT.register, extra)}   # CERTIN-04 already passes


# --- self-assessment -----------------------------------------------------------

def test_rubric_weights_sum_to_100_and_match_brochure():
    assert sum(c.weight for c in kit.RUBRIC) == 100
    assert [c.weight for c in kit.RUBRIC] == [30, 25, 20, 15, 10]


def test_rubric_scoring():
    all_ids = [i for c in kit.RUBRIC for i, _, _ in c.items]
    assert kit.score_rubric({i: True for i in all_ids})["Total"] == 100
    assert kit.score_rubric({})["Total"] == 0
    s = kit.score_rubric({"T1": True, "T2": True, "P1": True, "V1": True})
    assert (s["Technical depth"], s["Practical application"], s["Viva performance"]) == (15.0, 6.25, 2.5)
    assert s["Total"] == 23.75
    assert AUDIT.scores["Total"] == 80.0


def test_auto_items_cannot_be_self_reported():
    # T2 is auto-checked: the OWASP coverage gaps make it False even if you claim True
    merged = kit.merge_answers({"T2": True, "T1": True}, {"T2": False})
    assert merged == {"T2": False, "T1": True}
    assert AUDIT.answers["T2"] is False and AUDIT.answers["S3"] is True


def test_runs_from_a_copied_fixture():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "estate.json"
        estate = kit.load_estate()
        estate["systems"][4]["in_inventory"] = True
        path.write_text(json.dumps(estate), encoding="utf-8")
        audit = kit.run_audit(estate=json.loads(path.read_text(encoding="utf-8")))
    assert not any(r.control_id == "NIST-GOV-01" for r in audit.register)
    assert "A03" not in {x.id for x in audit.plan}
