"""Tests for module 18 (incident response, forensics, regulatory compliance). From the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/18-incident-forensics-and-regulatory-compliance -p no:cacheprovider

Every deadline below was checked by hand with a calendar. EDUCATIONAL, NOT LEGAL ADVICE.
"""

import copy
import json
import os
import tempfile
from datetime import date, datetime
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

bc = load_lab_module(__file__, "breach_clock")
cu = load_lab_module(__file__, "custody")
ps = load_lab_module(__file__, "psirt_intake")
pc = load_lab_module(__file__, "privacy_compare")
pt = load_lab_module(__file__, "pan_tools")

INCS = bc.load_incidents()


def ob(inc_id, key, **overrides):
    inc = copy.deepcopy(INCS[inc_id])
    inc.update(overrides)
    return next(o for o in bc.obligations(inc) if o.key == key)


def keys(inc):
    return {o.key for o in bc.obligations(inc)}


# ---- (a) breach clocks -----------------------------------------------------------------

def test_certin_six_hours_and_gdpr_nydfs_72_hours():
    # detected Fri 2026-12-04 22:00 UTC
    assert ob("INC-2026-1204", "CERT-In:initial").deadline == datetime(2026, 12, 5, 4, 0)
    assert ob("INC-2026-1204", "GDPR:authority").deadline == datetime(2026, 12, 7, 22, 0)
    assert ob("INC-2026-1204", "UK GDPR:authority").deadline == datetime(2026, 12, 7, 22, 0)
    assert ob("INC-2026-1204", "NYDFS:incident").deadline == datetime(2026, 12, 7, 22, 0)


def test_nydfs_ransom_payment_24_hours_and_30_days():
    # payment Sun 2026-12-06 10:00
    assert ob("INC-2026-1204", "NYDFS:ransom-24h").deadline == datetime(2026, 12, 7, 10, 0)
    assert ob("INC-2026-1204", "NYDFS:ransom-30d").deadline == datetime(2027, 1, 5, 10, 0)


def test_sec_8k_counts_business_days_from_materiality_not_detection():
    # determined Thu 2026-12-10 -> Fri 11 (1), Mon 14 (2), Tue 15 (3), Wed 16 (4)
    assert ob("INC-2026-1204", "SEC:8-K").deadline.date() == date(2026, 12, 16)


def test_sec_8k_skips_christmas():
    # determined Tue 2026-12-22 -> Wed 23 (1), Thu 24 (2), [Fri 25 holiday, weekend], Mon 28 (3), Tue 29 (4)
    assert ob("INC-2026-1222", "SEC:8-K").deadline.date() == date(2026, 12, 29)


def test_sec_without_materiality_decision_asks_for_one():
    inc = copy.deepcopy(INCS["INC-2026-1222"])
    del inc["materiality_determined_at"]
    o = next(o for o in bc.obligations(inc) if o.key.startswith("SEC"))
    assert o.key == "SEC:materiality" and o.deadline is None


def test_status_met_late_missed_open():
    obs = {o.key: o.status for o in bc.obligations(INCS["INC-2026-1204"])}
    assert obs["CERT-In:initial"] == "MET"        # sent 03:30, due 04:00
    assert obs["NYDFS:ransom-24h"] == "LATE"      # sent 12:00, due 10:00
    assert obs["GDPR:authority"] == "MISSED"      # not sent, now is past due
    assert obs["SEC:8-K"] == "OPEN"
    assert set(bc.missed(INCS["INC-2026-1204"])) == {"GDPR:authority", "UK GDPR:authority", "NYDFS:ransom-24h"}


def test_dpdp_not_in_force_before_commencement_but_shown():
    o = ob("INC-2026-1204", "DPDP:board-report-72h")
    assert not o.in_force and o.status == "NOT_YET_IN_FORCE"


def test_dpdp_after_commencement_72h_report():
    o = ob("INC-2027-0601", "DPDP:board-report-72h")
    assert o.in_force and o.deadline == datetime(2027, 6, 4, 10, 0)
    assert ob("INC-2027-0601", "DPDP:principals").status == "ASAP"


def test_nis2_three_stage_reporting():
    assert ob("INC-2027-0601", "NIS2:early-warning").deadline == datetime(2027, 6, 2, 10, 0)
    assert ob("INC-2027-0601", "NIS2:notification").deadline == datetime(2027, 6, 4, 10, 0)
    assert ob("INC-2027-0601", "NIS2:final").deadline == datetime(2027, 7, 4, 10, 0)


def test_first_deadline_is_certin():
    assert bc.first_deadline(INCS["INC-2027-0601"]).key == "CERT-In:initial"


def test_hipaa_large_breach_60_days_hhs_and_media_only_where_over_500():
    # discovered 2026-12-04 22:00 + 60 days = 2027-02-02 22:00
    assert ob("INC-2026-1211", "HIPAA:individuals").deadline == datetime(2027, 2, 2, 22, 0)
    k = keys(INCS["INC-2026-1211"])
    assert "HIPAA:HHS" in k and "HIPAA:media:US-TX" in k
    assert "HIPAA:media:US-FL" not in k       # 350 residents: no media notice


def test_hipaa_small_breach_goes_to_annual_log():
    o = ob("INC-2026-1215", "HIPAA:HHS-annual")
    assert o.deadline.date() == date(2027, 3, 1)     # 60 days after 31 Dec 2026
    assert "HIPAA:HHS" not in keys(INCS["INC-2026-1215"])


def test_glba_ftc_30_days_only_for_500_plus_unencrypted():
    assert ob("INC-2026-1230", "GLBA:FTC").deadline == datetime(2027, 1, 3, 22, 0)
    small = copy.deepcopy(INCS["INC-2026-1230"])
    small["affected"] = {"US-TX": 499}
    assert "GLBA:FTC" not in keys(small)
    enc = copy.deepcopy(INCS["INC-2026-1230"])
    enc["encrypted"] = True
    assert "GLBA:FTC" not in keys(enc)


def test_state_thresholds():
    k = keys(INCS["INC-2026-1204"])
    assert "STATE:US-TX:regulator" in k        # 260 >= 250
    assert "STATE:US-FL:regulator" not in k    # 120 < 500
    assert "STATE:US-CA:regulator" in k        # 650 > 500
    assert ob("INC-2026-1204", "STATE:US-CA:regulator").deadline == datetime(2027, 1, 18, 22, 0)
    assert ob("INC-2026-1204", "STATE:US-TX:residents").deadline == datetime(2027, 2, 2, 22, 0)


def test_encryption_safe_harbour_removes_state_notices():
    k = keys(INCS["INC-2026-1222"])
    assert not any(x.startswith("STATE:") for x in k)
    assert k == {"SEC:8-K"}


def test_gdpr_no_risk_means_record_only():
    inc = copy.deepcopy(INCS["INC-2027-0601"])
    inc["risk_to_individuals"] = "none"
    k = keys(inc)
    assert "GDPR:record" in k and "GDPR:authority" not in k


def test_unknown_state_is_flagged_not_ignored():
    inc = copy.deepcopy(INCS["INC-2026-1230"])
    inc["affected"] = {"US-WA": 10}
    assert "STATE:US-WA:check" in keys(inc)


def test_checklist_puts_without_delay_items_first():
    lines = bc.checklist(INCS["INC-2027-0601"])
    assert "without delay" in lines[0] and "CERT-In:initial" in lines[2]


# ---- (b) custody and volatility --------------------------------------------------------

@pytest.fixture()
def case():
    d = tempfile.mkdtemp()
    a = Path(d) / "a.bin"
    a.write_bytes(b"FAKE IMAGE" * 100)
    log = cu.CustodyLog("CASE-T")
    log.intake(a, "EV-1", "alice", "2026-12-04T22:00:00", "memory", "WS-1")
    log.transfer("EV-1", "alice", "lab", "2026-12-05T09:00:00", "analysis")
    yield log, a
    os.remove(a)
    os.rmdir(d)


def test_intake_hash_matches_sha256(case):
    log, a = case
    import hashlib
    assert log.entries[0]["sha256"] == hashlib.sha256(a.read_bytes()).hexdigest()


def test_intact_chain_has_no_problems_and_survives_save_load(case):
    log, a = case
    assert log.verify_item("EV-1", a, "lab", "2026-12-05T09:05:00")
    assert cu.verify_chain(log.entries) == []
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "custody.jsonl"
        log.save(p)
        assert cu.verify_chain(cu.CustodyLog.load(p).entries) == []


def test_changed_evidence_is_detected(case):
    log, a = case
    a.write_bytes(a.read_bytes() + b"x")
    assert not log.verify_item("EV-1", a, "lab", "2026-12-05T09:05:00")
    assert any("integrity lost" in p for p in cu.verify_chain(log.entries))


def test_edited_entry_is_detected(case):
    log, _ = case
    bad = [dict(e) for e in log.entries]
    bad[0]["reason"] = "nothing to see"
    assert any("edited" in p for p in cu.verify_chain(bad))


def test_deleted_entry_breaks_the_chain(case):
    log, a = case
    log.verify_item("EV-1", a, "lab", "2026-12-05T09:05:00")
    gap = [log.entries[0], log.entries[2]]
    problems = cu.verify_chain(gap)
    assert any("sequence gap" in p for p in problems) and any("broken link" in p for p in problems)


def test_only_the_custodian_can_hand_over(case):
    log, _ = case
    with pytest.raises(cu.CustodyError):
        log.transfer("EV-1", "alice", "bob", "2026-12-05T10:00:00", "alice no longer holds it")


def test_backdated_entry_is_flagged(case):
    log, a = case
    log.verify_item("EV-1", a, "lab", "2026-12-01T00:00:00")
    assert any("backwards" in p for p in cu.verify_chain(log.entries))


def test_volatility_plan_memory_first_destructive_last_short_retention_promoted():
    steps = [cu.Step("disk", "disk_image"), cu.Step("off", "power_off"), cu.Step("ram", "memory"),
             cu.Step("trail", "cloud_control_plane_logs", retention_hours=6),
             cu.Step("old logs", "remote_logs")]
    ordered, warnings = cu.plan(steps)
    names = [s.name for s in ordered]
    assert names[0] == "ram" and names[-1] == "off"
    assert names.index("trail") < names.index("disk") < names.index("old logs")
    assert any("volatile evidence would be lost" in w for w in warnings)


# ---- (c) PSIRT ---------------------------------------------------------------------------

CAT = ps.load_catalog()
REP = {r["id"]: r for r in CAT["reports"]}


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
])
def test_reused_cvss_calculator(vector, score):
    assert ps.cvss31_base(vector) == score


def test_triage_decisions():
    assert ps.triage(REP["R-101"], CAT).decision == "ACCEPTED"
    assert ps.triage(REP["R-102"], CAT).decision == "DUPLICATE"
    assert ps.triage(REP["R-104"], CAT).decision == "OUT_OF_SCOPE"
    no_detail = {"id": "R-9", "received": "2026-12-01", "component": "Acme EdgeGW firmware"}
    assert ps.triage(no_detail, CAT).decision == "NEED_INFO"


def test_exploited_gets_emergency_fix_target_and_90_day_disclosure():
    t = ps.triage(REP["R-105"], CAT)
    assert t.fix_by == date(2026, 11, 27) and t.disclose_by == date(2027, 2, 18)


def test_advisory_versions_credit_and_publish_rules():
    adv = ps.advisory(REP["R-101"], CAT, date(2026, 12, 17), 1, CAT["reports"])
    assert adv["affected_versions"] == ["3.1.0", "3.1.1", "3.2.0"]
    assert adv["fixed_versions"] == ["3.2.1"] and adv["related_reports"] == ["R-102"]
    assert adv["publishable"] and adv["cvss_score"] == 9.8 and adv["severity"] == "Critical"
    xss = ps.advisory(REP["R-103"], CAT, date(2026, 12, 17), 2, CAT["reports"])
    assert not xss["publishable"] and xss["fixed_versions"] == []
    late = ps.advisory(REP["R-103"], CAT, date(2027, 1, 31), 2, CAT["reports"])
    assert late["publishable"] and "workaround" in late["publish_reason"]


def test_no_advisory_for_duplicates():
    with pytest.raises(ValueError):
        ps.advisory(REP["R-102"], CAT, date(2026, 12, 17), 9, CAT["reports"])


# ---- (d) privacy laws ----------------------------------------------------------------------

LAWS = pc.load_laws()


def test_erasure_and_portability_answers():
    assert pc.answer("right_to_erasure", LAWS)["yes"] == ["CCPA", "DPDP", "GDPR", "UK_GDPR"]
    assert pc.answer("right_to_erasure", LAWS)["limited"] == ["PIPEDA"]
    assert pc.answer("right_to_portability", LAWS)["yes"] == ["CCPA", "GDPR", "UK_GDPR"]


def test_dpo_extraterritorial_and_72h_answers():
    dpo = pc.answer("requires_dpo", LAWS)
    assert dpo["no"] == ["CCPA"] and "DPDP" in dpo["limited"]
    assert pc.answer("extraterritorial", LAWS)["limited"] == ["PIPEDA"]
    assert pc.answer("regulator_breach_72h", LAWS)["yes"] == ["DPDP", "GDPR", "UK_GDPR"]
    assert pc.answer("right_to_nominate", LAWS)["yes"] == ["DPDP"]
    assert pc.strictest_child_age(LAWS) == ("DPDP", 18)


def test_answers_follow_the_fixture_not_the_code():
    raw = json.loads((Path(pc.FIXTURES) / "privacy_laws.json").read_text(encoding="utf-8"))
    for law in raw["laws"]:
        if law["id"] == "PIPEDA":
            law["rights"]["portability"] = "yes"      # pretend a new law added portability
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "laws.json"
        p.write_text(json.dumps(raw), encoding="utf-8")
        assert "PIPEDA" in pc.answer("right_to_portability", pc.load_laws(p))["yes"]


def test_every_law_answers_every_question():
    for q in pc.QUESTIONS:
        a = pc.answer(q, LAWS)
        assert sorted(a["yes"] + a["limited"] + a["no"]) == sorted(LAWS)


# ---- (e) PCI --------------------------------------------------------------------------------

def test_luhn_and_brand_filter_false_positives():
    assert pt.luhn_valid("4111 1111 1111 1111") and not pt.luhn_valid("4111111111111112")
    hits = pt.find_pans("id 1234567890123456, card 4111-1111-1111-1111, amex 378282246310005")
    assert [h["brand"] for h in hits] == ["Visa", "Amex"]
    assert hits[0]["masked"] == "411111******1111"


@pytest.mark.parametrize("profile,saq", [
    ({"channel": "ecommerce", "fully_outsourced_payment_page": True}, "A"),
    ({"channel": "ecommerce", "site_can_affect_payment_page": True}, "A-EP"),
    ({"channel": "card_present", "terminal": "p2pe"}, "P2PE"),
    ({"channel": "card_present", "terminal": "standalone_ip"}, "B-IP"),
    ({"channel": "ecommerce", "fully_outsourced_payment_page": True, "stores_cardholder_data": True}, "D"),
])
def test_saq_picker(profile, saq):
    assert pt.pick_saq(profile)[0] == saq


def test_fixtures_use_fake_values_only():
    text = (Path(bc.FIXTURES) / "incidents.json").read_text() + (Path(ps.FIXTURES) / "vuln_reports.json").read_text()
    assert "CVE-20" not in text.replace("CVE-2099", "")
    assert ".example" in text
