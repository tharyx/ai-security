"""DPDP vs GDPR comparison tests (Lesson 02, section 2.7). Assert impact: does a GDPR-only
review miss a DPDP gap? Does a legitimate-interests training purpose pass in India? Does a
children's app with targeted ads pass once the DPDP duties are in force?

Run from the repository root:
    python -m pytest 08-ai-compliance -v
"""

import copy
import json
import tempfile
from datetime import date
from pathlib import Path

from aisec_lab import load_lab_module

cmp = load_lab_module(__file__, "dpdp_gdpr_compare")

BEFORE = date(2026, 12, 31)       # consent managers live, main DPDP duties not yet
AFTER = date(2027, 6, 1)          # main DPDP duties in force (reported 13 May 2027)
RECORDS = {r["id"]: r for r in cmp.load_records()}


def rec(rid, **changes):
    r = copy.deepcopy(RECORDS[rid])
    for k, v in changes.items():
        if k == "controls":
            r["controls"].update(v)
        else:
            r[k] = v
    return r


def statuses(rep, law, ref_prefix):
    return {f.status for f in rep.findings if f.law == law and f.ref.startswith(ref_prefix)}


# ---------- applicability ---------------------------------------------------------------------

def test_indian_saas_with_eu_customers_is_under_both_laws():
    rep = cmp.assess(RECORDS["support-assistant"], AFTER)
    assert rep.gdpr_applies and rep.dpdp_applies


def test_india_only_app_is_outside_gdpr():
    rep = cmp.assess(RECORDS["kids-tutor"], AFTER)
    assert not rep.gdpr_applies and rep.dpdp_applies
    assert not [f for f in rep.findings if f.law == "GDPR"]


def test_data_made_public_by_the_person_is_outside_dpdp_but_not_gdpr():
    r = rec("support-assistant", source="made_public_by_person")
    rep = cmp.assess(r, AFTER)
    assert not rep.dpdp_applies and "s.3(c)(ii)" in rep.dpdp_scope
    assert rep.gdpr_applies  # GDPR has no general exclusion for public data


def test_foreign_contract_exemption_leaves_only_security_duties():
    rep = cmp.assess(RECORDS["bpo-eu-client"], AFTER)
    assert rep.dpdp_scope.startswith("s.17(1)(d)")
    dpdp_refs = rep.refs("DPDP")
    assert dpdp_refs == ["s.8(5); Rule 6", "s.17(1)(d)"]
    assert "Art 28; Art 46" in rep.refs("GDPR")  # still bound through the EU client


def test_exemption_does_not_apply_when_indian_people_are_in_the_data():
    r = rec("bpo-eu-client", data_subjects_in=["EU", "IN"])
    rep = cmp.assess(r, AFTER)
    assert rep.dpdp_scope.startswith("full")


# ---------- lawful grounds ---------------------------------------------------------------------

def test_legitimate_interests_training_passes_gdpr_basis_but_fails_dpdp_ground():
    rep = cmp.assess(RECORDS["support-assistant"], AFTER)
    gdpr_basis = [f for f in rep.findings if f.ref == "Art 6(1)" and "fine-tune" in f.topic]
    dpdp_ground = [f for f in rep.findings if f.ref.startswith("s.4(1)") and "fine-tune" in f.topic]
    assert gdpr_basis[0].status == "MET"
    assert dpdp_ground[0].status == "GAP" and "no legitimate-interests ground" in dpdp_ground[0].detail


def test_contract_is_a_gdpr_basis_but_not_a_dpdp_ground():
    rep = cmp.assess(RECORDS["loan-precheck"], AFTER)
    assert statuses(rep, "GDPR", "Art 6(1)") == {"MET"}
    ground = next(f for f in rep.findings if f.ref.startswith("s.4(1)"))
    assert ground.status == "GAP" and "no contract basis" in ground.detail


def test_section_7_legitimate_use_is_accepted():
    r = rec("loan-precheck", purposes=[{"name": "credit pre-check", "gdpr_basis": "contract",
                                        "dpdp_ground": "7(a)"}])
    rep = cmp.assess(r, AFTER)
    assert next(f for f in rep.findings if f.ref.startswith("s.4(1)")).status == "MET"


def test_legitimate_interests_needs_balancing_test_and_objection_route():
    rep = cmp.assess(RECORDS["support-assistant"], AFTER)
    assert statuses(rep, "GDPR", "Art 6(1)(f)") == {"GAP"}
    assert statuses(rep, "GDPR", "Art 21(1)") == {"GAP"}
    fixed = rec("support-assistant", controls={"lia_documented": True, "objection_route": True})
    rep2 = cmp.assess(fixed, AFTER)
    assert statuses(rep2, "GDPR", "Art 6(1)(f)") == {"MET"} and statuses(rep2, "GDPR", "Art 21(1)") == {"MET"}


# ---------- minimisation, rights ---------------------------------------------------------------

def test_extra_fields_fail_minimisation_under_both_laws():
    rep = cmp.assess(RECORDS["support-assistant"], AFTER)
    assert statuses(rep, "GDPR", "Art 5(1)(c)") == {"GAP"}
    assert statuses(rep, "DPDP", "s.6(1)") == {"GAP"}


def test_portability_is_a_gdpr_only_duty():
    rep = cmp.assess(RECORDS["support-assistant"], AFTER)
    assert statuses(rep, "GDPR", "Art 20") == {"GAP"}
    assert not [f for f in rep.findings if f.law == "DPDP" and "Art 20" in f.ref]
    assert any(f.law == "DPDP" and "portability" in f.topic and f.status == "NOTE" for f in rep.findings)


def test_nomination_is_a_dpdp_only_duty():
    rep = cmp.assess(RECORDS["support-assistant"], AFTER)
    assert statuses(rep, "DPDP", "s.14") == {"GAP"}
    assert not [f for f in rep.findings if f.law == "GDPR" and "nominat" in f.topic]


def test_grievance_reply_over_90_days_is_a_gap():
    rep = cmp.assess(RECORDS["loan-precheck"], AFTER)
    assert statuses(rep, "DPDP", "s.13") == {"GAP"}


# ---------- automated decisions and SDF --------------------------------------------------------

def test_solely_automated_credit_decision_gap_under_gdpr_and_accuracy_under_dpdp():
    rep = cmp.assess(RECORDS["loan-precheck"], AFTER)
    assert statuses(rep, "GDPR", "Art 22") == {"GAP"}
    assert statuses(rep, "DPDP", "s.8(3)") == {"GAP"}
    assert any(f.law == "DPDP" and f.topic == "automated decisions" and f.status == "NOTE" for f in rep.findings)


def test_human_review_closes_art22_but_dpdp_still_wants_accuracy():
    r = rec("loan-precheck", controls={"art22_safeguards": True})
    rep = cmp.assess(r, AFTER)
    assert statuses(rep, "GDPR", "Art 22") == {"MET"}
    assert statuses(rep, "DPDP", "s.8(3)") == {"GAP"}


def test_sdf_needs_dpo_in_india_annual_dpia_and_algorithm_checks():
    rep = cmp.assess(RECORDS["loan-precheck"], AFTER)
    assert statuses(rep, "DPDP", "s.10(2)(a)") == {"GAP"}        # DPO exists, but not in India
    assert statuses(rep, "DPDP", "s.10(2)(b)") == {"MET"}
    assert statuses(rep, "DPDP", "s.10(2)(c)") == {"GAP"}
    assert statuses(rep, "DPDP", "Rule 13(3)") == {"GAP"}
    assert statuses(rep, "DPDP", "Rule 13(4)") == {"GAP"}        # specified data sent abroad


def test_non_sdf_has_no_sdf_duties():
    r = rec("loan-precheck", significant_data_fiduciary=False)
    rep = cmp.assess(r, AFTER)
    assert not [f for f in rep.findings if f.ref.startswith(("s.10", "Rule 13"))]


# ---------- transfers --------------------------------------------------------------------------

def test_transfer_without_chapter_v_mechanism_is_a_gdpr_gap_while_dpdp_allows_by_default():
    r = rec("support-assistant", transfers=[{"to": "US", "gdpr_mechanism": None}])
    rep = cmp.assess(r, AFTER)
    assert statuses(rep, "GDPR", "Art 44-49") == {"GAP"}
    assert statuses(rep, "DPDP", "s.16; Rule 15") == {"NOTE"}


def test_restricted_destination_is_a_dpdp_gap():
    r = rec("support-assistant", transfers=[{"to": "XX", "gdpr_mechanism": "scc",
                                             "dpdp_restricted_destination": True}])
    rep = cmp.assess(r, AFTER)
    assert statuses(rep, "DPDP", "s.16(1)") == {"GAP"}


# ---------- children ---------------------------------------------------------------------------

def test_children_app_with_targeted_ads_fails_once_dpdp_is_in_force():
    rep = cmp.assess(RECORDS["kids-tutor"], AFTER)
    assert statuses(rep, "DPDP", "s.9(1)") == {"GAP"}
    assert statuses(rep, "DPDP", "s.9(3)") == {"GAP"}


def test_parental_consent_does_not_cure_targeted_ads():
    r = rec("kids-tutor", controls={"parental_consent": True})
    rep = cmp.assess(r, AFTER)
    assert statuses(rep, "DPDP", "s.9(1)") == {"MET"}
    assert statuses(rep, "DPDP", "s.9(3)") == {"GAP"}   # banned even with consent


# ---------- commencement -----------------------------------------------------------------------

def test_dpdp_duties_are_not_yet_in_force_at_end_of_2026():
    rep = cmp.assess(RECORDS["kids-tutor"], BEFORE)
    assert rep.gaps("DPDP") == []
    assert statuses(rep, "DPDP", "s.9(3)") == {"NOT_YET"}


def test_consent_manager_must_be_registered_once_registration_is_live():
    live = rec("support-assistant", controls={"consent_manager": "unregistered"})
    assert statuses(cmp.assess(live, BEFORE), "DPDP", "s.6(9)") == {"GAP"}
    early = cmp.assess(live, date(2026, 6, 1))
    assert statuses(early, "DPDP", "s.6(9)") == {"NOT_YET"}


# ---------- data, not code ---------------------------------------------------------------------

def test_comparison_table_covers_the_distinctive_provisions():
    topics = {row[0] for row in cmp.COMPARISON}
    for t in ("Consent managers", "Right to nominate", "Duties of the person", "Portability",
              "Automated decisions", "Cross-border transfers", "Remedies"):
        assert t in topics
    remedies = next(r for r in cmp.COMPARISON if r[0] == "Remedies")
    assert "s.34" in remedies[2] and "Art 82" in remedies[1]


def test_records_load_from_any_file():
    data = {"records": [rec("kids-tutor", id="copy")]}
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "acts.json"
        p.write_text(json.dumps(data), encoding="utf-8")
        loaded = cmp.load_records(p)
    assert loaded[0]["id"] == "copy"
    assert cmp.assess(loaded[0], AFTER).gaps("DPDP")
