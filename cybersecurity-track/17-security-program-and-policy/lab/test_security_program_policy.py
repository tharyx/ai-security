"""Tests for module 17 (security program and policy). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/17-security-program-and-policy -p no:cacheprovider
"""

import copy
import json
import os
import tempfile
from datetime import date
from pathlib import Path

from aisec_lab import load_lab_module

pl = load_lab_module(__file__, "policy_lint")
hm = load_lab_module(__file__, "handling_matrix")
jml = load_lab_module(__file__, "joiner_mover_leaver")
pq = load_lab_module(__file__, "pqc_inventory")


# ---- (a) policy library lint ------------------------------------------------------------

def lint():
    return pl.lint_library(pl.load_library())


def codes(results, doc_id):
    return [f.code for f in results[doc_id]]


def test_well_written_chain_passes():
    r = lint()
    for doc in ("POL-IAM-01", "STD-IAM-01", "BAS-WIN-01", "GDL-IAM-01", "PRC-IAM-01"):
        assert r[doc] == [], (doc, r[doc])


def test_missing_components_and_owner_are_found():
    c = codes(lint(), "POL-DATA-02")
    assert c.count("PL-01") == 2           # exceptions + enforcement
    assert "PL-02" in c                    # empty owner


def test_policy_with_click_steps_breaks_hierarchy_discipline():
    assert codes(lint(), "POL-DATA-02").count("PL-03") == 2


def test_procedure_without_parent_and_standard_with_unknown_parent():
    r = lint()
    assert codes(r, "PRC-HR-04") == ["PL-04"]
    assert codes(r, "STD-NET-03") == ["PL-04"]


def test_parent_of_wrong_level_is_rejected():
    lib = {d.doc_id: d for d in pl.load_library()}
    text = (pl.FIXTURES / "BAS-WIN-01-windows-sign-in-baseline.md").read_text(encoding="utf-8")
    bad = pl.parse(text.replace("| Parent | STD-IAM-01 |", "| Parent | POL-IAM-01 |"))
    found = pl.lint_doc(bad, lib)
    assert [f.code for f in found] == ["PL-04"] and "must sit under standard" in found[0].message


def test_legalese_scores_far_below_plain_language():
    docs = {d.doc_id: d for d in pl.load_library()}
    bad = pl.readability(pl.prose(docs["POL-DATA-02"])).flesch
    good = pl.readability(pl.prose(docs["POL-IAM-01"])).flesch
    assert bad < pl.READABILITY_TARGET <= 60 <= good
    assert "PL-05" in codes(lint(), "POL-DATA-02")


def test_passive_and_jargon_sentences_are_flagged():
    r = pl.readability("Access shall be granted by the manager. We leverage synergies. Managers approve access.")
    reasons = [reason for reason, _ in r.flagged]
    assert reasons[0] == "passive" and reasons[1].startswith("jargon")
    assert len(r.flagged) == 2             # the active, plain sentence is not flagged


def test_syllable_heuristic_is_reasonable():
    assert [pl.count_syllables(w) for w in ("cat", "policy", "make", "information")] == [1, 3, 1, 4]


def test_stale_review_date_depends_on_as_of():
    lib = {d.doc_id: d for d in pl.load_library()}
    doc = lib["POL-DATA-02"]
    assert "PL-07" in [f.code for f in pl.lint_doc(doc, lib, as_of=date(2026, 12, 17))]
    assert "PL-07" not in [f.code for f in pl.lint_doc(doc, lib, as_of=date(2025, 1, 1))]


def test_guideline_with_must_is_really_a_standard():
    with tempfile.TemporaryDirectory() as tmp:
        src = (pl.FIXTURES / "GDL-IAM-01-passphrase-guideline.md").read_text(encoding="utf-8")
        Path(tmp, "g.md").write_text(src.replace("Pick four", "You must pick four"), encoding="utf-8")
        for p in pl.FIXTURES.glob("STD-IAM-01*.md"):
            Path(tmp, p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
        r = pl.lint_library(pl.load_library(Path(tmp)))
        assert codes(r, "GDL-IAM-01") == ["PL-08"]


# ---- (b) handling matrix ----------------------------------------------------------------

def violations():
    return {(v.flow_id, v.rule) for v in hm.check_all(hm.load_flows())}


def test_handling_expected_violations_and_only_those():
    assert violations() == {("F02", "HM-01"), ("F03", "HM-02"), ("F04", "HM-03"), ("F06", "HM-04"),
                            ("F07", "HM-07"), ("F09", "HM-05"), ("F10", "HM-06"), ("F11", "HM-08"),
                            ("F11", "HM-03"), ("F13", "HM-09")}


def test_handling_compliant_flows_pass():
    clean = {"F01", "F05", "F08", "F12", "F14", "F15"}
    assert not clean & {f for f, _ in violations()}


def test_handling_unlabelled_data_is_treated_as_confidential():
    flow = {"id": "X", "classification": "", "action": "ai_prompt", "destination": "enterprise_ai"}
    assert [v.rule for v in hm.check_flow(flow)] == ["HM-08"]   # enterprise AI allows Confidential


def test_handling_crypto_erase_counts_as_purge_but_not_destroy():
    base = {"id": "X", "action": "dispose", "method": "crypto_erase"}
    assert hm.check_flow({**base, "classification": "Confidential"}) == []
    assert [v.rule for v in hm.check_flow({**base, "classification": "Restricted"})] == ["HM-09"]


def test_handling_restricted_is_critical_and_classes_are_ordered():
    sev = {v.flow_id: v.severity for v in hm.check_all(hm.load_flows())}
    assert sev["F04"] == "critical" and sev["F03"] == "high"
    mins = [hm.DISPOSAL_STRENGTH[hm.HANDLING[c]["disposal_min"]] for c in hm.CLASSES]
    assert mins == sorted(mins)


# ---- (c) joiner / mover / leaver --------------------------------------------------------

def jml_findings(data=None):
    return jml.reconcile(data or jml.load())


def test_leaver_using_access_after_leaving_is_critical():
    f = [x for x in jml_findings() if x.user == "E101"]
    assert len(f) == 1 and f[0].code == "JML-01" and f[0].severity == "critical" and "USED" in f[0].message


def test_privileged_revocation_one_day_late_breaks_zero_day_sla():
    f = [x for x in jml_findings() if x.user == "E102"]
    assert [(x.code, x.severity) for x in f] == [("JML-01", "high")]
    assert "db-prod-admin" in f[0].message        # vpn revoked next day is inside the 1-day SLA


def test_clean_leaver_and_clean_employee_have_no_findings():
    users = {x.user for x in jml_findings()}
    assert "E106" not in users and "E105" not in users


def test_dba_to_cloud_security_mover_keeps_old_privileges():
    f = [x for x in jml_findings() if x.code == "JML-02"]
    assert {x.message.split("'")[1] for x in f} == {"db-prod-admin", "oracle-oem"}
    assert all(x.user == "E100" for x in f)


def test_mover_inside_grace_period_is_not_flagged():
    data = copy.deepcopy(jml.load())
    data["as_of"] = "2026-09-20"            # 19 days after the move; grace is 30
    assert not [x for x in jml.reconcile(data) if x.code == "JML-02"]


def test_agreements_and_access_before_nda():
    f = [x.message for x in jml_findings() if x.code == "JML-03"]
    assert any("edr-console" in m and "before the NDA" in m for m in f)
    assert any("AI-AUP" in m for m in f)
    assert not any("'email'" in m for m in f)     # birthright access is not flagged


def test_training_overdue_and_new_joiner_window():
    f = [x for x in jml_findings() if x.code == "JML-04"]
    assert [x.user for x in f] == ["E104"]        # E103 joined 16 days ago; 30-day window
    data = copy.deepcopy(jml.load())
    data["as_of"] = "2027-01-05"
    assert "E103" in [x.user for x in jml.reconcile(data) if x.code == "JML-04"]


def test_orphan_privileged_account_is_critical():
    f = [x for x in jml_findings() if x.code == "JML-05"]
    assert [(x.user, x.severity) for x in f] == [("E099", "critical")]


# ---- (d) PQC roadmap --------------------------------------------------------------------

def plan(data=None):
    return {a.id: a for a in pq.roadmap(data or pq.load())}


def test_key_exchange_is_hndl_risk_but_aes256_and_sha256_are_not():
    assert pq.quantum_risk("key_exchange", "ECDHE-P256") == 5
    assert pq.quantum_risk("signature", "RSA-3072") == 3
    assert pq.quantum_risk("symmetric", "AES-256") == 0
    assert pq.quantum_risk("hash", "SHA-256") == 0
    assert pq.quantum_risk("key_exchange", "X25519MLKEM768") == 0


def test_long_lived_confidential_data_goes_first():
    order = [a.id for a in pq.roadmap(pq.load())]
    assert order[:3] == ["C01", "C05", "C02"]     # same score; lowest effort first
    assert plan()["C05"].wave.startswith("Wave 1")   # backups: AES-256 data, but RSA key wrap


def test_short_lived_jwt_signatures_are_low_priority():
    a = plan()["C06"]
    assert a.wave.startswith("Wave 3") and not a.mosca_late


def test_mosca_depends_on_the_crqc_assumption():
    data = copy.deepcopy(pq.load())
    assert plan(data)["C01"].mosca_late            # 10 + 1 > 10
    data["years_to_crqc_assumption"] = 15
    assert not plan(data)["C01"].mosca_late        # 10 + 1 < 15
    assert plan(data)["C08"].mosca_late            # 20-year signatures are late either way


def test_weak_today_and_agility_notes():
    notes = plan()["C11"].notes
    assert any("weak TODAY" in n for n in notes) and any("agility" in n for n in notes)


def test_no_action_for_symmetric_hash_and_hybrid():
    p = plan()
    assert {i for i, a in p.items() if a.wave == "none"} == {"C04", "C10", "C12"}


def test_cbom_export_is_json_and_complete():
    data = pq.load()
    cbom = pq.to_cbom(data)
    assert len(cbom["components"]) == len(data["items"])
    assert all(c["type"] == "cryptographic-asset" for c in cbom["components"])
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "cbom.json")
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(cbom, fh)
        with open(out, encoding="utf-8") as fh:
            assert json.load(fh)["bomFormat"] == "CycloneDX"
