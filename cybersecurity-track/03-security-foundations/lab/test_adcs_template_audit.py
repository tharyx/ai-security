"""Tests for adcs_template_audit.py (lesson 03, sections 2.12 to 2.14). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -p no:cacheprovider -k adcs
"""

import copy
from datetime import date

from aisec_lab import load_lab_module

aa = load_lab_module(__file__, "adcs_template_audit")
ESTATE = aa.load_estate()
TODAY = date(2026, 12, 31)


def tpl(name):
    return copy.deepcopy([t for t in ESTATE["templates"] if t["name"] == name][0])


def codes(findings):
    return [(f.code, f.target) for f in findings]


def test_expected_findings_on_the_fake_estate():
    assert codes(aa.audit_templates(ESTATE)) == [
        ("ESC1", "VPNUser-Legacy"), ("ESC2", "AnyPurpose-Test"),
        ("ESC3", "EnrollAgent-Helpdesk"), ("ESC4", "Workstation-Custom"),
        ("ESC6", "Example Issuing CA 1")]


def test_esc1_needs_every_condition():
    base = tpl("VPNUser-Legacy")
    assert [f.code for f in aa.audit_template(base)] == ["ESC1"]
    for change in ({"enrollee_supplies_subject": False}, {"manager_approval": True},
                   {"authorized_signatures": 1}, {"published": False},
                   {"enroll": ["PKI Admins"]}, {"ekus": ["Server Authentication"]}):
        t = dict(base, **change)
        assert "ESC1" not in [f.code for f in aa.audit_template(t)], change


def test_no_eku_counts_as_authentication_and_as_esc2():
    t = dict(tpl("VPNUser-Legacy"), ekus=[])
    assert aa.allows_auth(t)
    assert [f.code for f in aa.audit_template(t)] == ["ESC1", "ESC2"]


def test_smart_card_and_pkinit_ekus_allow_authentication():
    for eku in ("Smart Card Logon", "PKINIT Client Authentication", "Any Purpose"):
        assert aa.allows_auth({"ekus": [eku]})
    assert not aa.allows_auth({"ekus": ["Server Authentication", "Code Signing"]})


def test_web_server_template_with_supplied_subject_is_not_esc1():
    # Supplying the subject is normal for TLS certificates: no auth EKU, no low-priv enrolment.
    assert aa.audit_template(tpl("WebServer")) == []


def test_manager_approval_blocks_the_smartcard_template():
    assert aa.audit_template(tpl("SmartcardUser-Approved")) == []


def test_unpublished_template_cannot_be_requested():
    assert aa.audit_template(tpl("OldUser-Unpublished")) == []


def test_esc4_from_write_rights_or_owner_even_when_unpublished():
    t = dict(tpl("CorpUser"), owner="Domain Users", published=False)
    assert [f.code for f in aa.audit_template(t)] == ["ESC4"]


def test_esc3_enrollment_agent_template():
    f = aa.audit_template(tpl("EnrollAgent-Helpdesk"))
    assert [x.code for x in f] == ["ESC3"] and f[0].severity == "high"


def test_esc6_is_a_ca_setting():
    clean = {"name": "CA", "host": "ca.corp.example", "edit_flags": [], "enrollment_agent_restrictions": True}
    assert aa.audit_ca(clean) == []
    assert [f.code for f in aa.audit_ca(dict(clean, edit_flags=["EDITF_ATTRIBUTESUBJECTALTNAME2"]))] == ["ESC6"]


def test_harden_clears_every_template_finding():
    fixed = dict(ESTATE, templates=[aa.harden(t) for t in ESTATE["templates"]])
    assert codes(aa.audit_templates(fixed)) == [("ESC6", "Example Issuing CA 1")]
    assert ESTATE["templates"][1]["enrollee_supplies_subject"] is True  # harden() copies


def test_crl_findings_today():
    got = codes(aa.check_crls(ESTATE["hierarchy"], TODAY))
    assert got == [("CRL-02", "Example Root CA"), ("CRL-04", "Example Root CA"),
                   ("CRL-05", "Example Root CA"), ("CRL-03", "Example Issuing CA 2")]


def test_root_crl_expiry_breaks_every_chain():
    later = date(2027, 1, 11)
    moved = aa.advance(ESTATE["hierarchy"], later)
    assert ("CRL-01", "Example Root CA") in codes(aa.check_crls(moved, later))
    for issuer in ("Example Issuing CA 1", "Example Issuing CA 2"):
        assert aa.chain_blockers(issuer, moved, later) == ["Example Root CA"]
    # the online issuing CAs republished themselves, so they are not the problem
    assert all(c["crl_next_update"] > later.isoformat() for c in moved if c["online"])


def test_republishing_the_root_in_time_fixes_the_outage():
    h = copy.deepcopy(ESTATE["hierarchy"])
    h[0].update(crl_this_update="2026-12-20", crl_next_update="2027-06-22",
                planned_republish="2027-05-22",
                cdp=["http://pki.corp.example/pki/ExampleRootCA.crl"])
    later = date(2027, 1, 11)
    moved = aa.advance(h, later)
    assert [c for c in codes(aa.check_crls(moved, later)) if c[1] == "Example Root CA"] == []
    assert aa.chain_blockers("Example Issuing CA 1", moved, later) == []


def test_issuing_ca_crl_expiry_only_hits_its_own_leaves():
    h = copy.deepcopy(ESTATE["hierarchy"])
    h[2].update(online=False)  # publishing broke on CA 2: it no longer republishes
    later = date(2027, 1, 7)
    moved = aa.advance(h, later)
    assert aa.chain_blockers("Example Issuing CA 2", moved, later) == ["Example Issuing CA 2"]
    assert aa.chain_blockers("Example Issuing CA 1", moved, later) == []


def test_offline_root_without_a_republish_plan():
    h = copy.deepcopy(ESTATE["hierarchy"])
    h[0]["planned_republish"] = None
    msgs = [f.message for f in aa.check_crls(h, TODAY) if f.code == "CRL-05"]
    assert msgs and "no republish planned" in msgs[0]
