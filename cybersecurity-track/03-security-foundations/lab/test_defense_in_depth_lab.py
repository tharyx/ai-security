"""Tests for the defense-in-depth control-testing lab.

Run from the repository root:
    .venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -v
"""

import copy
import ipaddress
import json
import re

from aisec_lab import load_lab_module

did = load_lab_module(__file__, "defense_in_depth")

BASE = did.load_estate()


def run(estate=None):
    return did.run_controls(estate or BASE)


def mutate(fn):
    e = copy.deepcopy(BASE)
    fn(e)
    return e


def status(estate, cid):
    return did.run_controls(estate)[cid].status


# ---------- catalog ----------

def test_forty_controls_eight_per_layer_unique_ids():
    assert len(did.CONTROLS) == 40
    assert len(did.BY_ID) == 40
    for layer in did.LAYERS:
        assert len(did.layer_controls(layer)) == 8


def test_every_control_has_a_test_record_and_a_result():
    res = run()
    assert set(res) == set(BASE["control_tests"]) == set(did.BY_ID)
    assert all(r.status in (did.PASS, did.PARTIAL, did.FAIL) and r.evidence for r in res.values())


def test_baseline_statuses_are_exactly_the_planted_gaps():
    res = run()
    assert {c for c, r in res.items() if r.status == did.FAIL} == {"D4", "A2", "E3", "N5"}
    assert {c for c, r in res.items() if r.status == did.PARTIAL} == {"E7", "N4"}


# ---------- individual control checks ----------

def test_allowlisting_audit_mode_fails_enforce_passes():
    assert "audit mode" in run()["E3"].evidence
    e = mutate(lambda e: e["endpoints"]["app_control"].update(mode="enforce"))
    assert did.run_controls(e)["E3"].config_status == did.PASS


def test_backup_lock_modes():
    gov = mutate(lambda e: e["data"]["backups"][0].update(immutability="governance"))
    none = mutate(lambda e: e["data"]["backups"][0].update(immutability="none"))
    shared = mutate(lambda e: e["data"]["backups"][1].update(same_admins_as_prod=True))
    assert did.d7_immutable_backups(gov)[0] == did.PARTIAL
    assert did.d7_immutable_backups(none)[0] == did.FAIL
    assert did.d7_immutable_backups(shared)[0] == did.FAIL


def test_restore_test_must_be_recent_and_within_rto_and_rpo():
    stale = mutate(lambda e: e["data"]["backups"][1].update(last_restore_test="2026-08-01"))
    slow = mutate(lambda e: e["data"]["backups"][0].update(measured_restore_hours=5.0))
    lossy = mutate(lambda e: e["data"]["backups"][0].update(measured_data_loss_minutes=30))
    assert did.d8_recovery(stale) == (did.FAIL, "fileshare-finance last restore test 136d ago")
    assert "> RTO" in did.d8_recovery(slow)[1]
    assert "> RPO" in did.d8_recovery(lossy)[1]


def test_masking_names_the_unmasked_pii_column():
    st, ev = did.d4_masking(BASE)
    assert st == did.FAIL and "CUSTOMERS.PHONE" in ev


def test_macro_and_asr_policies():
    assert did.e4_macros(BASE)[0] == did.PASS
    allow = mutate(lambda e: e["endpoints"]["macros"].update(block_from_internet=False))
    assert did.e4_macros(allow)[0] == did.FAIL
    audit = mutate(lambda e: e["endpoints"]["asr_rules"].update(block_office_child_processes="audit"))
    assert did.e6_exploit_asr(audit)[0] == did.PARTIAL


def test_usb_secure_boot_dns_and_egress():
    assert did.e8_usb(mutate(lambda e: e["endpoints"]["usb"].update(removable_storage="read_only")))[0] == did.PARTIAL
    assert did.e1_secure_boot(mutate(lambda e: e["endpoints"].update(secure_boot_on=100)))[0] == did.FAIL
    assert did.n3_dns(mutate(lambda e: e["network"]["dns_filtering"].update(direct_dns_blocked=False)))[0] == did.PARTIAL
    assert did.n5_egress(BASE)[0] == did.FAIL
    assert did.n5_egress(mutate(lambda e: e["network"]["egress"].update(default="deny")))[0] == did.PASS


def test_microsegmentation_only_app_tier_reaches_db():
    e = mutate(lambda e: e["network"]["allowed_flows"].append({"from": "user-vlan", "to": "db-tier", "port": 1521}))
    st, ev = did.n2_microsegmentation(e)
    assert st == did.FAIL and "user-vlan->db-tier:1521" in ev


def test_admin_access_pim_max_8h_and_no_standing_admins():
    long = mutate(lambda e: e["people"]["pim"].update(max_activation_hours=12))
    standing = mutate(lambda e: e["people"]["standing_admin_assignments"].append("adm-ben@corp.example.com"))
    assert did.p3_time_limited_admin(long)[0] == did.FAIL
    assert "adm-ben" in did.p3_time_limited_admin(standing)[1]


def test_separate_admin_accounts_and_paws():
    no_paw = mutate(lambda e: e["people"]["admins"][1].update(uses_paw=False))
    same = mutate(lambda e: e["people"]["admins"][0].update(admin_account="asha@corp.example.com"))
    assert did.p5_separate_admin(no_paw)[0] == did.PARTIAL
    assert did.p5_separate_admin(same)[0] == did.FAIL


def test_fido2_for_admins_only_is_partial():
    e = mutate(lambda e: e["people"]["phishing_resistant_mfa"].update(all_users=False))
    assert did.p1_fido2(e)[0] == did.PARTIAL


def test_phishing_report_rate_must_beat_click_rate():
    e = mutate(lambda e: e["people"]["phishing_program"].update(report_rate=0.05, click_rate=0.09))
    assert did.p6_phishing(e)[0] == did.FAIL


def test_late_leaver_revocation_fails():
    e = mutate(lambda e: e["people"]["leavers"][0].update(disabled="2026-12-05"))
    assert did.p4_revocation(e)[0] == did.FAIL


# ---------- control drift ----------

def test_stale_test_downgrades_configured_control_to_partial():
    r = run()["E7"]
    assert r.config_status == did.PASS and r.status == did.PARTIAL and "stale" in r.drift


def test_failed_test_downgrades_configured_control_to_partial():
    r = run()["N4"]
    assert r.config_status == did.PASS and r.status == did.PARTIAL and "FAILED" in r.drift


def test_missing_test_record_is_partial_and_config_fail_stays_fail():
    e = mutate(lambda e: e["control_tests"].pop("P7"))
    assert did.run_controls(e)["P7"].drift == "never tested"
    assert run()["E3"].status == did.FAIL and run()["E3"].drift == ""


def test_retest_restores_pass():
    e = mutate(lambda e: e["control_tests"].update(E7={"date": "2026-12-15", "result": "pass", "how": "scan"}))
    assert status(e, "E7") == did.PASS


# ---------- scorecard ----------

def test_scorecard_answers_the_five_questions():
    rows = {s.layer: s for s in did.scorecard(run())}
    assert {k: v.answer for k, v in rows.items()} == {
        "data": "partial", "application": "partial", "endpoint": "partial", "network": "partial", "people": "yes"}
    assert rows["endpoint"].passed == 6 and any("E3 FAIL" in g for g in rows["endpoint"].gaps)


def test_scorecard_says_no_when_most_controls_fail():
    def breaks(e):
        ep = e["endpoints"]
        ep["macros"]["block_from_internet"] = False
        ep["edr"]["mode"] = "audit"
        ep["usb"]["removable_storage"] = "allow"
    rows = {s.layer: s.answer for s in did.scorecard(did.run_controls(mutate(breaks)))}
    assert rows["endpoint"] == "no"


def test_fixed_estate_answers_yes_everywhere():
    assert all(s.answer == "yes" for s in did.scorecard(did.run_controls(did.fixed_estate(BASE))))


# ---------- attack chain ----------

def test_baseline_chain_stopped_at_macro_step_by_endpoint():
    rep = did.simulate(run())
    assert rep.stopped_at == 2
    assert rep.outcomes[1].holding == ["E4", "E6"]
    assert rep.steps_blocked == 8 and rep.recovery == "recoverable"


def test_partial_controls_do_not_count_as_blockers():
    rep = did.simulate(run())
    assert rep.outcomes[5].holding == ["N2"]          # E7 (stale) does not count
    assert "N4" not in rep.outcomes[3].detected_by     # failed IDS test: no credit


def test_removing_any_single_layer_still_stops_the_chain():
    res = run()
    for layer in did.LAYERS:
        rep = did.simulate(res, did.layer_controls(layer))
        assert rep.stopped, layer
    assert did.simulate(res, did.layer_controls("endpoint")).stopped_at == 3  # DNS filtering takes over


def test_correlated_dependency_lets_the_chain_through():
    res = run()
    need = did.must_defeat(res)
    assert len(need) == 10
    deps = did.dependency_report(BASE, res)
    assert deps[0][0] == "corp-tenant" and deps[0][1] == need and len(deps[0][2]) == 4
    rep = did.simulate(res, did.dependency_controls(BASE, "corp-tenant"))
    assert not rep.stopped
    assert rep.recovery == "recoverable"  # immutable backups live in a separate account


def test_backups_in_a_separate_account_are_the_last_independent_layer():
    rep = did.simulate(run(), did.dependency_controls(BASE, "corp-tenant", "aws-backup-account-444455556666"))
    assert not rep.stopped and rep.recovery == "not recoverable"


def test_independent_egress_survives_tenant_failure():
    fixed = did.fixed_estate(BASE)
    res = did.run_controls(fixed)
    assert not did.simulate(res, did.dependency_controls(fixed, "corp-tenant")).stopped
    fixed["dependencies"]["corp-tenant"].remove("N5")
    fixed["dependencies"]["perimeter-firewall"] = ["N5"]
    rep = did.simulate(res, did.dependency_controls(fixed, "corp-tenant"))
    assert rep.stopped_at == 3 and [o.step.n for o in rep.outcomes if o.holding] == [3, 4, 8]


# ---------- fake data only ----------

def test_estate_uses_only_fake_values():
    text = json.dumps(BASE)
    for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", text):
        assert ipaddress.ip_address(ip) in ipaddress.ip_network("10.0.0.0/8"), ip
    for dom in re.findall(r"[a-z0-9.-]+\.(?:com|net|org)\b", text):
        assert dom.endswith("example.com"), dom
    assert set(re.findall(r"\b\d{12}\b", text)) <= {"111122223333", "444455556666"}
