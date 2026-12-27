"""Tests for module 19 (GRC and audit). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/19-grc-and-audit -p no:cacheprovider
"""

import copy
import tempfile
from datetime import date
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

uar = load_lab_module(__file__, "uar")
itgc = load_lab_module(__file__, "itgc_tests")
reg = load_lab_module(__file__, "registers")


# ---- (a) user access review -------------------------------------------------------------

def run_uar(mutate=None):
    data = uar.load()
    if mutate:
        mutate(data)
    return data, uar.review(data)


def find(result, code, account=None, person=None):
    return [f for f in result.findings if f.code == code
            and (account is None or f.account == account) and (person is None or f.person == person)]


def test_naming_convention_maps_oracle_users_to_people():
    data = uar.load()
    assert uar.ora_name(data["hr"]["E1004"]) == "RKUMAR"
    accts = {(a.system, a.account): a for a in uar.normalise(data)}
    assert accts[("ORA", "PMENON")].employee_id == "E1005"
    assert accts[("ORA", "TEMP_MIGR")].employee_id is None


def test_leaver_db_account_used_after_leaving_is_critical():
    _, r = run_uar()
    [f] = find(r, "UAR-01", "ASHAH")
    assert f.severity == "critical" and "USED after leaving on 2026-12-05" in f.message


def test_leaver_saas_account_is_high_and_disabled_directory_accounts_pass():
    _, r = run_uar()
    [f] = find(r, "UAR-01", "neha.gupta@kestrel.example")
    assert f.severity == "high"
    assert {f.account for f in find(r, "UAR-01")} == {"ASHAH", "neha.gupta@kestrel.example"}


def test_orphans_are_found_and_registered_service_accounts_are_not():
    _, r = run_uar()
    orphans = {f.account: f.severity for f in find(r, "UAR-02")}
    assert orphans == {"TEMP_MIGR": "critical", "vendor.support@payhub-vendor.example": "critical",
                       "ext.audit.temp": "high"}
    assert "svc-backup" not in orphans and "PAY_BATCH" not in orphans


def test_builtin_accounts_are_excluded_but_counted_for_completeness():
    data, r = run_uar()
    assert not [f for f in r.findings if f.account in ("SYS", "SYSTEM")]
    c = uar.completeness(data, r)["ORA"]
    assert c["rows"] == 9 and c["excluded_builtin"] == ["SYS", "SYSTEM"] and c["in_review_scope"] == 7


def test_mover_keeps_dba_access_and_expired_exception_does_not_help():
    _, r = run_uar()
    [ora] = find(r, "UAR-03", "PMENON")
    assert ora.severity == "high" and "DBA, APP_READ" in ora.message and "previous role DBA" in ora.message
    [dir_] = find(r, "UAR-03", "priya.menon")
    assert "exception EX-03 expired 2026-11-30" in dir_.message


def test_valid_exception_covers_excess_access_but_not_sod():
    _, r = run_uar()
    assert not find(r, "UAR-03", "vikram.nair@kestrel.example")
    assert any("EX-07" in n for n in r.noted)
    [sod] = find(r, "UAR-04", person="E1002")
    assert sod.message.startswith("SOD-01")


def test_sod_is_checked_per_person_across_systems():
    _, r = run_uar()
    [sod] = find(r, "UAR-04", person="E1003")
    assert sod.system == "ORA+SAAS" and "SOD-03" in sod.message

    def drop_db_write(data):
        data["ora"] = [u for u in data["ora"] if u["username"] != "MIYER"]
    _, r2 = run_uar(drop_db_write)
    assert not find(r2, "UAR-04", person="E1003")


def test_dba_with_audit_admin_is_an_sod_conflict():
    _, r = run_uar()
    [sod] = find(r, "UAR-04", person="E1004")
    assert "ORA:DBA + ORA:AUDIT_ADMIN" in sod.message


def test_dormant_privileged_account_depends_on_last_use():
    _, r = run_uar()
    [f] = find(r, "UAR-05")
    assert f.account == "adm.sanjay.bose" and "201 days" in f.message

    def recent(data):
        for a in data["dir"]:
            if a["account"] == "adm.sanjay.bose":
                a["last_sign_in"] = "2026-12-01"
    _, r2 = run_uar(recent)
    assert not find(r2, "UAR-05")


def test_lifecycle_findings_take_precedence_over_dormant_and_unreviewed():
    _, r = run_uar()
    for acct in ("TEMP_MIGR", "ASHAH", "vendor.support@payhub-vendor.example"):
        assert not find(r, "UAR-05", acct) and not find(r, "UAR-06", acct)


def test_not_reviewed_service_accounts_new_privilege_and_new_joiners():
    _, r = run_uar()
    unreviewed = {f.account for f in find(r, "UAR-06")}
    assert unreviewed == {"svc-backup", "PAY_BATCH", "vikram.nair@kestrel.example"}
    assert "divya.pillai" not in unreviewed          # joined 2026-10-01: first yearly review not due yet


def test_self_certification_and_rubber_stamping_are_flagged():
    _, r = run_uar()
    msgs = [f.message for f in find(r, "UAR-07")]
    assert any("self-certification" in m for m in msgs)
    assert any("rubber-stamp" in m and "E1011" in m for m in msgs)


def test_certification_sheets_never_ask_owners_to_review_themselves():
    data, r = run_uar()
    sheets = uar.certification_sheets(data, r)
    for reviewer, rows in sheets.items():
        for row in rows:
            assert row["owner"] != reviewer
    rows = {(x["system"], x["account"]): x for rows in sheets.values() for x in rows}
    assert rows[("ORA", "TEMP_MIGR")]["recommended"] == "REVOKE"
    assert rows[("ORA", "TEMP_MIGR")] in sheets["E1011"]            # orphan -> system (data) owner
    assert rows[("ORA", "ASHAH")]["recommended"] == "REVOKE"
    assert rows[("ORA", "MIYER")]["flags"] == "UAR-03;UAR-04"
    assert rows[("DIR", "meera.iyer")]["recommended"] == "KEEP"     # SoD flag only on conflicting accounts
    assert all(x["decision"] == "" for x in rows.values())


def test_evidence_pack_manifest_detects_change_addition_and_deletion():
    data, r = run_uar()
    with tempfile.TemporaryDirectory() as tmp:
        pack = Path(tmp) / "pack"
        uar.write_evidence_pack(data, r, pack)
        assert uar.verify_manifest(pack) == []
        assert (pack / "population" / "oracle_paydb_users.csv").exists()
        (pack / "findings.json").write_text("{}", encoding="utf-8")
        (pack / "extra.txt").write_text("late addition", encoding="utf-8")
        (pack / "sheets" / "certify-E1003.csv").unlink()
        assert uar.verify_manifest(pack) == ["ADDED extra.txt", "CHANGED findings.json",
                                             "MISSING sheets/certify-E1003.csv"]


# ---- (b) ITGC tests ---------------------------------------------------------------------

def results(data=None):
    data = data or itgc.load()
    return {r.control["id"]: r for r in itgc.run(data)}


def test_sample_size_table_and_population_cap():
    s = itgc.sample_size
    assert [s("as_needed", n) for n in (0, 3, 10, 30, 100, 1000)] == [0, 3, 2, 5, 20, 25]
    assert s("daily", 365) == 20 and s("quarterly", 4) == 2 and s("annual", 1) == 1
    assert s("weekly", 3) == 3                      # never more than the population


def test_sampling_is_deterministic_seed_dependent_and_without_duplicates():
    ids = [f"DEP-{i}" for i in range(1000, 1100)]
    a = itgc.draw_sample(ids, 10, "seed-1")
    assert a == itgc.draw_sample(list(reversed(ids)), 10, "seed-1")
    assert a != itgc.draw_sample(ids, 10, "seed-2")
    assert len(set(a)) == 10


def test_change_without_approved_ticket_before_deployment():
    r = results()["CHG-01"]
    assert r.conclusion == "NOT_EFFECTIVE" and r.population == 30
    assert [d.split(":")[0].split(" ")[0] for d in r.deviations] == ["DEP-1009", "DEP-1017", "DEP-1024"]
    assert "AFTER deployment" in r.deviations[2]


def test_approver_must_not_be_implementer():
    r = results()["CHG-02"]
    assert r.deviations == ["DEP-1013: CR-2013 approved and deployed by rahul.kumar"]


def test_emergency_changes_reviewed_within_n_days():
    r = results()["CHG-03"]
    assert r.population == 3 and len(r.deviations) == 2
    assert not any(d.startswith("DEP-1006") for d in r.deviations)       # reviewed after 3 days

    data = itgc.load()
    data["cfg"]["emergency_review_days"] = 10
    assert len(results(data)["CHG-03"].deviations) == 1                  # only the never-reviewed one


def test_sampled_attribute_test_and_sampling_risk():
    r = results()["CHG-04"]
    assert r.tested == 5 and r.population == 25
    assert r.deviations == ["DEP-1019: CR-2019 missing test evidence"]
    assert r.conclusion == "NOT_EFFECTIVE"                               # one deviation in a small sample is enough
    data = itgc.load()
    bad = {t for t, x in data["tickets"].items() if "N" in (x["test_evidence"], x["backout_plan"])}
    assert bad == {"CR-2011", "CR-2019", "CR-2022"}                      # the full population has more


def test_backup_success_rate_follow_up_and_scope_limitation():
    r = results()["BKP-01"]
    assert "PAYDB: 27/30 succeeded (90.0%), below target 95%" in r.deviations
    assert sum("no incident ticket" in d for d in r.deviations) == 2
    assert any("scope limitation" in n and "168 days" in n for n in r.notes)


def test_restore_test_age_and_latest_result_decides():
    r = results()["BKP-02"]
    assert r.deviations == ["PAYDB: last restore test 2026-07-14 is 159 days old (limit 90)"]
    assert any(n.startswith("PAYHUB-INT: restored in 2.5 h") for n in r.notes)   # Oct fail superseded by Nov pass


def test_patch_sla_with_exception_and_expired_exception():
    r = results()["PAT-01"]
    assert len(r.deviations) == 3 and any("EXC-PAT-12" in n for n in r.notes)
    data = itgc.load()
    data["patch_exc"]["EXC-PAT-12"]["expires"] = "2026-12-10"
    assert len(results(data)["PAT-01"].deviations) == 4


def test_design_deficient_control_is_not_tested_for_operation():
    r = results()["JOB-01"]
    assert r.conclusion == "DESIGN_DEFICIENT" and r.tested == 0


def test_control_is_effective_when_population_is_clean():
    data = itgc.load()
    data["tickets"]["CR-2013"]["approver"] = "sanjay.bose"
    assert results(data)["CHG-02"].conclusion == "EFFECTIVE"


def test_findings_have_five_parts_and_no_cause_means_draft():
    data = itgc.load()
    fs = {f.control: f for f in itgc.findings(data, itgc.run(data))}
    assert set(fs) == {"CHG-01", "CHG-02", "CHG-03", "CHG-04", "BKP-01", "BKP-02", "PAT-01", "JOB-01"}
    assert fs["PAT-01"].status == "DRAFT" and fs["PAT-01"].cause is None
    for cid, f in fs.items():
        if cid != "PAT-01":
            assert f.status == "READY_TO_ISSUE"
            assert all([f.condition, f.criteria, f.cause, f.effect, f.recommendation])
    assert fs["CHG-01"].condition.startswith("3 exception(s) in 30 item(s) tested")


# ---- (c) registers and finding life cycle -----------------------------------------------

def test_decision_table_classifies_the_four_kinds():
    c = reg.classify
    assert c({"happened": False, "adverse": False, "standing": False}) == "risk"
    assert c({"happened": True, "adverse": False, "standing": False}) == "event"
    assert c({"happened": True, "adverse": True, "standing": False}) == "incident"
    assert c({"happened": True, "adverse": False, "standing": True}) == "issue"


def test_stream_lands_in_the_right_registers_with_owners():
    items = reg.load("items.json")["items"]
    regs = reg.registers(items)
    assert {k: [i["id"] for i in v] for k, v in regs.items()} == {
        "risk": ["R-01", "R-02"], "issue": ["ISS-01", "ISS-02"],
        "incident": ["INC-01", "INC-02"], "event": ["EV-01", "EV-02", "EV-03", "EV-04"]}
    assert reg.KINDS["incident"]["owner"] == "incident manager"
    assert reg.KINDS["issue"]["register"] == "issue log"


def test_risk_cannot_jump_straight_to_an_incident():
    data = reg.load("items.json")
    ok, problems = reg.validate_links(data["items"], data["links"])
    assert len(ok) == 7 and len(problems) == 1 and problems[0].startswith("R-02 -> INC-02")


def test_chains_and_not_every_event_becomes_an_incident():
    data = reg.load("items.json")
    ok, _ = reg.validate_links(data["items"], data["links"])
    assert reg.chain("R-01", ok) == ["R-01", "EV-01", "INC-01", "ISS-01", "R-01 (re-rate)"]
    assert reg.chain("EV-04", ok) == ["EV-04"]
    assert reg.chain("EV-03", ok) == ["EV-03", "INC-02"]                 # incident with no follow-up issue
    assert reg.materialised_risks(data["items"], ok) == ["R-01", "R-02"]


def test_finding_replay_final_states():
    recs, refused = reg.replay(reg.load("findings_log.json"))
    assert {k: v.state for k, v in recs.items()} == {
        "IA-2026-H1-01": "READY_FOR_RETEST", "IA-2026-H1-02": "CLOSED",
        "IA-2026-H1-03": "IN_REMEDIATION", "IA-2026-H1-04": "RISK_ACCEPTED"}
    assert recs["IA-2026-H1-01"].reopened == 1
    assert len(refused) == 3


def test_cannot_close_without_independent_retest_evidence():
    f = reg.FindingRecord("T-1", "t", "high", "anita.desai")
    d = date(2026, 12, 1)
    f.issue(d, "ia.lead", "rahul.kumar", "2026-12-31", "Agreed")
    f.start(d, "rahul.kumar")
    f.submit(d, "rahul.kumar", "fix.txt")
    with pytest.raises(reg.LifecycleError, match="cannot close"):
        f.close(d, "ia.lead")
    with pytest.raises(reg.LifecycleError, match="not independent"):
        f.retest(d, "rahul.kumar", "pass", "wp")
    with pytest.raises(reg.LifecycleError, match="its own evidence"):
        f.retest(d, "ia.auditor", "pass", "")
    f.retest(d, "ia.auditor", "pass", "WP-1")
    f.close(d, "ia.lead")
    assert f.state == "CLOSED"


def test_issue_needs_owner_due_and_response_and_overdue_is_counted():
    f = reg.FindingRecord("T-2", "t", "medium", "sanjay.bose")
    with pytest.raises(reg.LifecycleError, match="named owner"):
        f.issue(date(2026, 7, 31), "ia.lead", "", "2026-11-30", "Agreed")
    f.issue(date(2026, 7, 31), "ia.lead", "sanjay.bose", "2026-11-30", "Agreed")
    assert f.overdue_days(date(2026, 12, 20)) == 20
    assert f.overdue_days(date(2026, 11, 1)) == 0


def test_risk_acceptance_needs_risk_owner_and_expires():
    log = copy.deepcopy(reg.load("findings_log.json"))
    recs, refused = reg.replay(log)
    assert any("only the risk owner (sanjay.bose)" in x for x in refused)
    r = recs["IA-2026-H1-04"]
    assert not r.acceptance_expired(date(2026, 12, 20)) and r.acceptance_expired(date(2027, 4, 1))
    assert r.overdue_days(date(2026, 12, 20)) == 0
