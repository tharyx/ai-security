"""Tests for the ISO/IEC 42001 control-level SoA linter, scope reconciliation and readiness
scorecard (lesson 04). Each test starts from the clean fixture, breaks one thing, and asserts
which finding appears. Run from the repository root:

    python -m pytest 07-ai-governance/lab/test_aims_soa_lint.py -v
"""

import copy
from pathlib import Path

from aisec_lab import load_lab_module

lint_mod = load_lab_module(__file__, "aims_soa_lint")

FIX = Path(__file__).with_name("fixtures")
BASE = Path(__file__).resolve().parent.parent          # 07-ai-governance/
CLEAN = lint_mod.load(FIX / "aims_soa_clean.yaml")
PLANTED = lint_mod.load(FIX / "aims_soa.yaml")


def clean():
    return copy.deepcopy(CLEAN)


def codes(doc, base=BASE):
    return {(f.code, f.ref) for f in lint_mod.lint(doc, base=base)}


def row(doc, cid):
    return next(r for r in doc["soa"] if r["id"] == cid)


# ------------------------------------------------------------------ the control list


def test_annex_a_has_38_controls_in_nine_areas():
    assert len(lint_mod.ANNEX_A) == 38
    per_area = {}
    for area, _ in lint_mod.ANNEX_A.values():
        per_area[area] = per_area.get(area, 0) + 1
    assert per_area == {"A.2": 3, "A.3": 2, "A.4": 5, "A.5": 4, "A.6": 9, "A.7": 5,
                        "A.8": 4, "A.9": 3, "A.10": 3}


def test_development_controls_are_real_annex_a_ids():
    assert lint_mod.DEVELOPMENT_CONTROLS <= set(lint_mod.ANNEX_A)
    assert set(lint_mod.CLAUSE_BACKED) <= set(lint_mod.ANNEX_A)


# ------------------------------------------------------------------ fixtures


def test_clean_fixture_has_no_findings_and_every_evidence_path_exists():
    assert lint_mod.lint(CLEAN, base=BASE) == []


def test_planted_fixture_fires_every_rule():
    found = {code for code, _ in codes(PLANTED)}
    expected = {f"SOA-{n:02d}" for n in range(1, 14)} | {f"SCOPE-0{n}" for n in range(1, 7)} | {"DOC-01"}
    assert found == expected


def test_naive_review_passes_the_planted_draft():
    assert lint_mod.naive_review(PLANTED)["verdict"] == "looks complete"
    assert any(f.severity == "high" for f in lint_mod.lint(PLANTED, base=BASE))


# ------------------------------------------------------------------ SoA rules


def test_missing_control_row():
    doc = clean()
    doc["soa"] = [r for r in doc["soa"] if r["id"] != "A.8.3"]
    assert ("SOA-01", "A.8.3") in codes(doc)


def test_27001_id_is_not_an_annex_a_control():
    doc = clean()
    doc["soa"].append({"id": "A.5.15", "applicable": True, "status": "implemented",
                       "evidence": ["policies/README.md"]})
    assert ("SOA-02", "A.5.15") in codes(doc)


def test_duplicate_row():
    doc = clean()
    doc["soa"].append(copy.deepcopy(row(doc, "A.4.2")))
    assert ("SOA-03", "A.4.2") in codes(doc)


def test_excluded_without_justification():
    doc = clean()
    r = row(doc, "A.8.5")
    r.clear()
    r.update({"id": "A.8.5", "applicable": False})
    assert ("SOA-04", "A.8.5") in codes(doc)


def test_excluded_with_justification_is_accepted():
    doc = clean()
    r = row(doc, "A.8.5")
    r.clear()
    r.update({"id": "A.8.5", "applicable": False,
              "justification": "No external interested parties receive AI information duties."})
    assert not any(code == "SOA-04" for code, _ in codes(doc))


def test_implemented_with_no_evidence():
    doc = clean()
    row(doc, "A.6.2.6")["evidence"] = []
    assert ("SOA-05", "A.6.2.6") in codes(doc)


def test_evidence_path_must_exist_but_external_records_are_not_checked():
    doc = clean()
    row(doc, "A.7.4")["evidence"] = ["lab/fixtures/no_such_report.csv", "record:DMS/quality"]
    found = [f for f in lint_mod.lint(doc, base=BASE) if f.code == "SOA-06"]
    assert len(found) == 1 and "no_such_report.csv" in found[0].detail
    assert ("SOA-06", "A.7.4") not in codes(doc, base=None)


def test_planned_control_is_an_open_gap():
    doc = clean()
    row(doc, "A.10.4")["status"] = "planned"
    assert ("SOA-07", "A.10.4") in codes(doc)


def test_use_only_system_needs_a_reason_to_skip_a_development_control():
    doc = clean()
    row(doc, "A.6.2.3")["not_applicable_to"] = [{"system": "AI-003"}]
    assert ("SOA-08", "A.6.2.3/AI-003") in codes(doc)


def test_use_only_organisation_excluding_development_control_without_reason():
    doc = clean()
    for system in doc["inventory"]:
        system["roles"] = ["ai_customer"]
    r = row(doc, "A.6.2.2")
    r.clear()
    r.update({"id": "A.6.2.2", "applicable": False})
    found = codes(doc)
    assert ("SOA-08", "A.6.2.2") in found and ("SOA-04", "A.6.2.2") not in found


def test_use_only_organisation_may_exclude_development_controls_with_a_reason():
    doc = clean()
    for system in doc["inventory"]:
        system["roles"] = ["ai_customer"]
    for cid in lint_mod.DEVELOPMENT_CONTROLS:
        r = row(doc, cid)
        r.clear()
        r.update({"id": cid, "applicable": False,
                  "justification": "All AI systems are bought and used as delivered."})
    assert lint_mod.lint(doc, base=BASE) == []


def test_exclusion_contradicts_producer_role():
    doc = clean()
    r = row(doc, "A.6.1.2")
    r.clear()
    r.update({"id": "A.6.1.2", "applicable": False, "justification": "We only use vendor models."})
    found = [f for f in lint_mod.lint(doc, base=BASE) if f.code == "SOA-09"]
    assert found and "AI-004" in found[0].detail


def test_per_system_exclusion_contradicts_role_even_with_a_reason():
    doc = clean()
    row(doc, "A.6.2.2")["not_applicable_to"] = [
        {"system": "AI-004", "reason": "The vendor wrote the specification."}]
    assert ("SOA-09", "A.6.2.2/AI-004") in codes(doc)


def test_clause_backed_control_cannot_be_waved_away():
    doc = clean()
    r = row(doc, "A.5.2")
    r.clear()
    r.update({"id": "A.5.2", "applicable": False, "justification": "Our DPIA process covers this."})
    assert ("SOA-10", "A.5.2") in codes(doc)


def test_row_naming_unknown_or_out_of_scope_system():
    doc = clean()
    row(doc, "A.6.2.8")["applies_to"] = ["AI-001", "AI-009", "AI-005"]
    found = codes(doc)
    assert ("SOA-11", "A.6.2.8/AI-009") in found
    assert ("SOA-12", "A.6.2.8/AI-005") in found


def test_unknown_status_value():
    doc = clean()
    row(doc, "A.3.3")["status"] = "done"
    assert ("SOA-13", "A.3.3") in codes(doc)


# ------------------------------------------------------------------ scope <-> inventory


def test_silent_exclusion_from_scope():
    doc = clean()
    doc["scope"]["in_scope_systems"].remove("AI-006")
    assert ("SCOPE-01", "AI-006") in codes(doc)


def test_exclusion_needs_a_reason():
    doc = clean()
    doc["scope"]["in_scope_systems"].remove("AI-007")
    doc["scope"]["exclusions"].append({"system": "AI-007", "reason": ""})
    assert ("SCOPE-02", "AI-007") in codes(doc)


def test_scope_names_system_not_in_inventory():
    doc = clean()
    doc["scope"]["in_scope_systems"].append("AI-008")
    assert ("SCOPE-03", "AI-008") in codes(doc)


def test_weak_scope_statement_and_missing_interfaces():
    doc = clean()
    doc["scope"]["statement"] = "All AI at ACME."
    doc["scope"]["interfaces"] = []
    found = codes(doc)
    assert ("SCOPE-04", "statement") in found and ("SCOPE-04", "interfaces") in found


def test_in_scope_system_without_role():
    doc = clean()
    next(s for s in doc["inventory"] if s["id"] == "AI-001").pop("roles")
    assert ("SCOPE-05", "AI-001") in codes(doc)


def test_excluding_a_high_tier_live_system_is_flagged_even_with_a_reason():
    doc = clean()
    doc["scope"]["in_scope_systems"].remove("AI-002")
    doc["scope"]["exclusions"].append({"system": "AI-002", "reason": "Pilot; add next year."})
    found = codes(doc)
    assert ("SCOPE-06", "AI-002") in found and ("SCOPE-02", "AI-002") not in found


def test_retired_system_excluded_with_reason_is_fine():
    assert not any(ref == "AI-005" for _, ref in codes(clean()))


# ------------------------------------------------------------------ documented information


def test_missing_mandatory_documented_information():
    doc = clean()
    del doc["documented_information"]["6.2"]
    doc["documented_information"]["9.3"] = "records/management-review-2026.pdf"
    found = codes(doc)
    assert ("DOC-01", "6.2") in found and ("DOC-01", "9.3") in found


def test_mandatory_documents_cover_the_clauses_in_the_lesson():
    assert set(lint_mod.MANDATORY_DOCS) == {"4.3", "5.2", "6.1.2", "6.1.3", "6.1.4", "6.2", "7.2",
                                            "8.1", "8.2", "8.3", "8.4", "9.1", "9.2", "9.3", "10.2"}


# ------------------------------------------------------------------ readiness (stretch)


def test_readiness_planted_is_not_ready_and_names_blockers():
    card = lint_mod.readiness_scorecard(PLANTED)
    assert card["verdict"] == "not ready for Stage 1"
    assert card["blockers_stage1"] == ["9", "10"] and card["weakest"] == "9"


def test_readiness_clean_is_ready_for_stage_1_only():
    card = lint_mod.readiness_scorecard(CLEAN)
    assert card["verdict"] == "ready for Stage 1" and card["blockers_stage2"] == ["10"]


def test_readiness_needs_operating_clause_9_for_stage_1():
    doc = clean()
    doc["readiness"] = {str(c): 4 for c in range(4, 11)}
    doc["readiness"]["9"] = 2
    card = lint_mod.readiness_scorecard(doc)
    assert card["verdict"] == "not ready for Stage 1" and card["blockers_stage1"] == ["9"]


def test_cli_exit_codes():
    assert lint_mod.main([str(FIX / "aims_soa.yaml")]) == 1
    assert lint_mod.main([str(FIX / "aims_soa_clean.yaml"), "--readiness"]) == 0
