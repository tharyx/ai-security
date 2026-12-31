"""AI system impact assessment tests (policy 08, Lesson 01 section 2.6).

Assert impact: does a tick-box assessment that a checkbox review passes get caught? Is a
residual rating lowered on planned safeguards refused? Does the decision have to fit the
residual level, and does the approver need the right authority? Does the assessment feed the
risk register and follow the register's ISO/IEC 22989 roles into EU AI Act roles?

Run from the repository root:
    python -m pytest 07-ai-governance -v
"""

import copy
import json

from aisec_lab import load_lab_module

ia = load_lab_module(__file__, "impact_assessment")

REGISTER = ia.load_register()
RISKS = ia.load_risks()
GOOD = json.loads((ia.FIX / "impact_assessment_ai002.json").read_text(encoding="utf-8"))
TICKBOX = json.loads((ia.FIX / "impact_assessment_ai002_tickbox.json").read_text(encoding="utf-8"))


def run(a, register=None):
    return ia.check(a, REGISTER if register is None else register, RISKS)


def good():
    return copy.deepcopy(GOOD)


def test_good_assessment_is_clean_and_feeds_two_medium_harms_to_the_risk_register():
    res = run(GOOD)
    assert res.findings == [] and res.acceptable
    assert res.max_residual == "medium"
    assert [r["risk_id"] for r in res.proposed_risks] == ["PROPOSED-AIA-2026-002-H3",
                                                          "PROPOSED-AIA-2026-002-H5"]


def test_checkbox_review_passes_the_tickbox_version_but_the_real_check_does_not():
    assert ia.checkbox_review(TICKBOX) and ia.checkbox_review(GOOD)
    res = run(TICKBOX)
    assert not res.acceptable
    assert {"IA-02", "IA-04", "IA-05", "IA-07", "IA-08", "IA-10", "IA-12", "IA-13"} <= set(res.codes())


def test_scoring_method():
    assert ia.score(3, 3, "hard_to_reverse", True) == 13 and ia.level(13) == "critical"
    assert ia.score(2, 2, "reversible", False) == 4 and ia.level(4) == "low"
    assert ia.score(4, 4, "irreversible", False) == 20
    assert [ia.level(s) for s in (4, 5, 8, 9, 12, 13)] == ["low", "medium", "medium", "high", "high", "critical"]


def test_no_foreseeable_misuse_is_a_finding():
    a = good()
    for i in a["impacts"]:
        if i.get("source") == "foreseeable_misuse":
            i["source"] = "intended_use"
    assert "IA-05" in run(a).codes()


def test_residual_lowered_on_planned_safeguards_gets_no_credit():
    a = good()
    h1 = next(i for i in a["impacts"] if i["id"] == "H1")
    for s in h1["safeguards"]:
        s["status"] = "planned"
    res = run(a)
    assert "IA-07" in res.codes()
    rated = next(x for x in res.harms if x.impact_id == "H1")
    assert rated.residual_level == "critical" and not rated.credited
    # with a critical residual, 'proceed_with_conditions' no longer fits, and the board must sign
    assert "IA-08" in res.codes()


def test_plain_proceed_does_not_fit_a_high_residual():
    a = good()
    h4 = next(i for i in a["impacts"] if i["id"] == "H4")
    h4["residual"] = {"severity": 3, "reach": 3}  # safeguards credited, but residual still high
    h4["risk_id"] = "R-003"
    a["decision"] = {"outcome": "proceed", "rationale": "x", "conditions": []}
    codes = run(a).codes()
    assert "IA-08" in codes
    a["decision"]["outcome"] = "proceed_with_conditions"
    assert "IA-08" in run(a).codes()  # conditions are required
    a["decision"]["conditions"] = [{"id": "C9", "text": "x", "owner": "", "due": "2027-01-01"}]
    assert {"IA-09"} <= set(run(a).codes()) and "IA-08" not in run(a).codes()


def test_assessor_cannot_approve_and_authority_must_match_residual():
    a = good()
    a["sign_off"][2]["name"] = "aig.analyst1"
    assert "IA-10" in run(a).codes()
    a = good()
    a["sign_off"][2]["authority"] = "business_owner"  # medium residual needs the governance office
    assert any("below 'ai_governance_office'" in f.message for f in run(a).findings)
    a["sign_off"][2]["authority"] = "ai_governance_office"
    assert run(a).findings == []


def test_stale_model_version_and_missing_register_people_are_caught():
    a = good()
    a["model_version"] = "vendor-b-large-2"
    a["affected_parties"] = [p for p in a["affected_parties"] if p["group"] != "job applicants"]
    a["impacts"] = [i for i in a["impacts"] if i["party"] != "P1"]
    msgs = [f.message for f in run(a).findings if f.code == "IA-12"]
    assert any("re-assess" in m for m in msgs) and any("job applicants" in m for m in msgs)


def test_risk_links_must_exist_and_belong_to_the_same_system():
    a = good()
    next(i for i in a["impacts"] if i["id"] == "H1")["risk_id"] = "R-999"
    assert any("unknown risk R-999" in f.message for f in run(a).findings)
    next(i for i in a["impacts"] if i["id"] == "H1")["risk_id"] = "R-001"  # belongs to AI-001
    assert any("another system" in f.message for f in run(a).findings)


def test_review_needs_triggers_and_a_date_within_twelve_months():
    a = good()
    a["review"] = {"next_review": "2028-01-01", "triggers": []}
    msgs = [f.message for f in run(a).findings if f.code == "IA-11"]
    assert len(msgs) == 2 and any("12 months" in m for m in msgs)


def test_register_roles_map_to_eu_ai_act_roles():
    assert ia.eu_roles(REGISTER["AI-002"]["ai_roles"]) == ["provider", "deployer"]
    assert ia.eu_roles(REGISTER["AI-006"]["ai_roles"]) == ["deployer"]
    assert ia.eu_roles(["ai_partner"]) == []


def test_fria_is_required_for_an_eu_public_body_deployer_and_missing_dpia_is_flagged():
    res = run(GOOD)
    assert "IA-14" not in res.codes()  # private employer: Art 27 does not apply to AI-002
    a = good()
    a["scope"]["public_body"] = True
    assert any("Art 27" in f.message for f in run(a).findings)
    a["related_assessments"]["fria"] = "FRIA-2026-003 notified to the market surveillance authority"
    a["related_assessments"].pop("dpia")
    msgs = [f.message for f in run(a).findings if f.code == "IA-14"]
    assert msgs == ["system processes personal data but no DPIA is linked"]


def test_unknown_system_and_missing_fields():
    a = good()
    a["system_id"] = "AI-999"
    del a["review"]
    codes = run(a).codes()
    assert "IA-01" in codes and "IA-12" in codes
