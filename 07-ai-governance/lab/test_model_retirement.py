"""Model retirement tests (lesson 06 section 2.5).

Assert impact: can a retired model still deploy? Does a copy that only the hash scan found
block closure? Does "we disabled the endpoint" count as retired? Not just wording.

Run from the repository root:
    python -m pytest 07-ai-governance/lab/test_model_retirement.py -v
"""

import copy
from datetime import date
from pathlib import Path

import yaml

from aisec_lab import load_lab_module

ret = load_lab_module(__file__, "model_retirement")
appr = load_lab_module(__file__, "model_approval")

FIX = Path(__file__).with_name("fixtures")
AS_OF = date(2026, 11, 15)
VULN = ret.load_plan(FIX / "retirement_plan_vulnerable.json")
GOOD = ret.load_plan(FIX / "retirement_plan_governed.json")


def codes(findings):
    return {c for c, _, _ in findings}


def registry():
    reqs = yaml.safe_load((FIX / "model_requests.yaml").read_text(encoding="utf-8"))
    return [appr.assess_request(r, AS_OF) for r in reqs]


def test_retire_model_blocks_deployment_of_the_exact_approved_artifact():
    reg = registry()
    approved = next(r for r in reg if r.request_id == "MAR-001")
    ok, _ = appr.can_deploy(reg, "AI-002", "cv-summarizer", approved.artifact_sha256, AS_OF)
    assert ok  # before retirement the approved hash deploys
    result = ret.retire_model(reg, "AI-002", "cv-summarizer", date(2026, 12, 15))
    assert result.retired_request_ids == ["MAR-001"]
    ok, why = appr.can_deploy(reg, "AI-002", "cv-summarizer", approved.artifact_sha256, date(2026, 12, 16))
    assert not ok and "no approved version" in why


def test_retire_model_keeps_history_and_leaves_other_models_alone():
    reg = registry()
    ret.retire_model(reg, "AI-002", "cv-summarizer", date(2026, 12, 15))
    mar1 = next(r for r in reg if r.request_id == "MAR-001")
    assert mar1.decision == "RETIRED" and mar1.valid_until == date(2026, 12, 15)  # record kept, not deleted
    assert any(r.model == "code-helper" and r.decision == "APPROVED" for r in reg)


def test_checklist_starts_with_people_and_evidence_and_revokes_access_before_deleting():
    steps = ret.retire_model([], "AI-002", "cv-summarizer", date(2026, 12, 15)).checklist
    revoke = next(i for i, s in enumerate(steps) if s.startswith("Revoke"))
    dispose = next(i for i, s in enumerate(steps) if s.startswith("Dispose"))
    assert revoke < dispose
    assert "preserve evidence" in steps[1]


def test_naive_view_calls_it_done_while_the_audit_finds_every_failure_class():
    assert ret.naive_retirement_done(VULN) is True
    found = codes(ret.audit_retirement(VULN))
    assert found == {f"RET-{n:02d}" for n in range(1, 10)}


def test_governed_plan_closes_with_no_findings_and_registry_retired():
    reg = registry()
    assert "RET-10" in codes(ret.audit_retirement(GOOD, reg))  # still approved: cannot close yet
    ret.retire_model(reg, "AI-002", "cv-summarizer", date(2026, 12, 15))
    assert ret.audit_retirement(GOOD, reg) == []


def test_copy_found_only_by_the_hash_scan_blocks_closure():
    plan = copy.deepcopy(GOOD)
    plan["items"] = [i for i in plan["items"] if i["id"] != "L1"]  # forget the laptop copy
    f = ret.audit_retirement(plan)
    assert [c for c, _, _ in f] == ["RET-01"] and "LT-0042" in f[0][2]


def test_method_must_fit_the_data_class():
    plan = copy.deepcopy(GOOD)
    a1 = next(i for i in plan["items"] if i["id"] == "A1")
    a1["method"] = "clear"
    assert "RET-03" in codes(ret.audit_retirement(plan))
    plan["data_class"] = "internal"  # clear is enough for internal data
    assert "RET-03" not in codes(ret.audit_retirement(plan))


def test_crypto_erase_fails_on_a_shared_key_or_a_key_that_is_still_enabled():
    plan = copy.deepcopy(GOOD)
    plan["keys"]["kms-ai002-backup"]["protects"].append("HR payroll backups")
    msgs = [m for c, i, m in ret.audit_retirement(plan) if c == "RET-04"]
    assert any("also protects other data sets" in m for m in msgs)
    plan = copy.deepcopy(GOOD)
    plan["keys"]["kms-ai002-vectors"]["state"] = "enabled"
    assert {i for c, i, _ in ret.audit_retirement(plan) if c == "RET-04"} == {"V1"}


def test_late_encryption_makes_crypto_erase_unreliable():
    plan = copy.deepcopy(GOOD)
    plan["keys"]["kms-ai002-backup"]["encrypted_from_start"] = False
    assert any("from the start" in m for c, _, m in ret.audit_retirement(plan) if c == "RET-04")


def test_dangling_dns_and_live_identities_are_open_access_paths():
    plan = copy.deepcopy(GOOD)
    next(i for i in plan["items"] if i["id"] == "D1")["status"] = "disabled"
    next(i for i in plan["items"] if i["id"] == "N1")["status"] = "active"
    f = [(c, i) for c, i, _ in ret.audit_retirement(plan) if c == "RET-05"]
    assert sorted(f) == [("RET-05", "D1"), ("RET-05", "N1")]


def test_self_verification_is_not_verification():
    plan = copy.deepcopy(GOOD)
    w1 = next(i for i in plan["items"] if i["id"] == "W1")
    w1["verified_by"] = w1["done_by"]
    assert [(c, i) for c, i, _ in ret.audit_retirement(plan)] == [("RET-06", "W1")]


def test_privacy_signoff_required_only_when_personal_data_was_involved():
    plan = copy.deepcopy(GOOD)
    plan["signoff"] = [s for s in plan["signoff"] if s["role"] != "privacy"]
    assert "RET-09" in codes(ret.audit_retirement(plan))
    plan["personal_data"] = False
    assert "RET-09" not in codes(ret.audit_retirement(plan))


def test_vendor_copy_needs_written_confirmation_and_archives_need_an_end_date():
    plan = copy.deepcopy(GOOD)
    del next(i for i in plan["items"] if i["id"] == "VC1")["vendor_confirmation"]
    del next(i for i in plan["items"] if i["id"] == "R1")["retain_until"]
    assert codes(ret.audit_retirement(plan)) == {"RET-07", "RET-08"}
