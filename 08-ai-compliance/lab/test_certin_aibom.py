"""CERT-In AIBOM minimum-elements checker (Lesson 08). Educational.

Assert impact: does a vendor AIBOM with "latest" versions, no vulnerabilities list and no
signature pass? Does a stale AIBOM (production runs another version) pass? Does an
"affected" VEX statement without an action pass?

Run from the repository root:
    python -m pytest 08-ai-compliance -v
"""

import copy
import json
import tempfile
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

ab = load_lab_module(__file__, "certin_aibom_check")
vuln = load_lab_module(__file__, "vulnerable_compliance")

FIX = Path(__file__).with_name("fixtures")
GOOD = json.loads((FIX / "aibom_hardened_claims_triage.cdx.json").read_text(encoding="utf-8"))
VENDOR = json.loads((FIX / "aibom_vendor_claims_triage.cdx.json").read_text(encoding="utf-8"))
VEX = json.loads((FIX / "aibom_vex.json").read_text(encoding="utf-8"))


def problems(rep):
    return {(f.element, f.status) for f in rep.problems()}


def good(**meta):
    bom = copy.deepcopy(GOOD)
    for k, v in meta.items():
        bom[k] = v
    return bom


def model(bom):
    return next(c for c in bom["components"] if c["type"] == "machine-learning-model")


# ---------- Part 1: the naive check passes anything that looks like a BOM --------------------------

def test_naive_check_calls_the_incomplete_vendor_bom_compliant():
    assert vuln.naive_aibom_check(VENDOR) == "COMPLIANT"


def test_engine_fails_the_same_vendor_bom():
    rep = ab.full_check(VENDOR, deployed={"claims-triage": "2.1.0"})
    assert rep.verdict == "FAIL"


# ---------- Part 2: the 19 CERT-In minimum elements ------------------------------------------------

def test_there_are_19_minimum_elements_in_cert_in_order():
    names = list(ab.ELEMENTS)
    assert len(names) == 19
    assert names[0] == "Model Name" and names[-1] == "Attestations"


def test_hardened_bom_passes_all_elements():
    rep = ab.full_check(GOOD, VEX, {"claims-triage": "2.1.0"})
    assert rep.verdict == "PASS", ab.render(rep)
    assert sum(1 for f in rep.findings if f.element in ab.ELEMENTS and f.status == "OK") == 19


@pytest.mark.parametrize("element", ["Security Requirements", "Out of Scope Usage", "Environmental Impact",
                                     "Vulnerabilities", "Attestations"])
def test_vendor_bom_misses_these_elements(element):
    assert (element, "MISSING") in problems(ab.check_aibom(VENDOR))


@pytest.mark.parametrize("element,needle", [
    ("Model Version", "floating version"),
    ("Software Dependencies", "unpinned dependency"),
    ("Data Sets", "without name and version"),
    ("Model Performance Metrics", "without a value"),
])
def test_present_but_weak_elements_are_flagged(element, needle):
    rep = ab.check_aibom(VENDOR)
    f = next(f for f in rep.findings if f.element == element)
    assert f.status == "WEAK" and needle in f.detail


def test_empty_vulnerabilities_list_means_none_known_and_is_ok():
    bom = good(vulnerabilities=[])
    f = next(f for f in ab.check_aibom(bom).findings if f.element == "Vulnerabilities")
    assert f.status == "OK"


def test_absent_vulnerabilities_list_means_never_assessed():
    bom = good()
    del bom["vulnerabilities"]
    f = next(f for f in ab.check_aibom(bom).findings if f.element == "Vulnerabilities")
    assert f.status == "MISSING" and "never assessed" in f.detail


def test_signature_without_model_hash_is_weak():
    bom = good()
    del model(bom)["hashes"]
    f = next(f for f in ab.check_aibom(bom).findings if f.element == "Attestations")
    assert f.status == "WEAK"


def test_dependency_not_listed_as_component_is_weak():
    bom = good()
    bom["dependencies"][0]["dependsOn"].append("pkg:pypi/mystery-lib@0.1")
    f = next(f for f in ab.check_aibom(bom).findings if f.element == "Software Dependencies")
    assert f.status == "WEAK" and "mystery-lib" in f.detail


def test_bom_without_a_model_component_fails():
    bom = good(components=[c for c in GOOD["components"] if c["type"] != "machine-learning-model"])
    assert ab.check_aibom(bom).verdict == "FAIL"


def test_every_model_component_is_checked():
    bom = good()
    second = copy.deepcopy(model(bom))
    second.update({"name": "claims-ocr", "bom-ref": "model:claims-ocr@1.0.0", "version": "1.0.0"})
    bom["components"].append(second)
    rep = ab.check_aibom(bom)
    assert {f.model for f in rep.findings} == {"claims-triage", "claims-ocr"}
    # the second model has no dependency entry: one problem, for that model only
    assert {(f.model, f.element) for f in rep.problems()} == {("claims-ocr", "Software Dependencies")}


# ---------- Part 3: MUST vs SHOULD (who the AI solution is supplied to) -----------------------------

@pytest.mark.parametrize("buyer", ["government", "public_sector", "essential_services"])
def test_missing_elements_fail_for_public_sector_buyers(buyer):
    assert ab.check_aibom(VENDOR, supplied_to=buyer).verdict == "FAIL"


def test_missing_elements_only_warn_for_private_buyers():
    rep = ab.check_aibom(VENDOR, supplied_to="private_sector")
    assert rep.verdict == "WARN" and not rep.must


def test_buyer_comes_from_bom_metadata_when_not_given():
    assert ab.check_aibom(VENDOR).supplied_to == "public_sector"


# ---------- Part 4: VEX (CERT-In 9.4.1.6) ----------------------------------------------------------

def test_valid_vex_statement_is_ok():
    assert all(f.status == "OK" for f in ab.check_vex(GOOD, VEX))


@pytest.mark.parametrize("statement,needle", [
    ({"status": "affected"}, "no recommended action"),
    ({"status": "fixed"}, "no fixed version"),
    ({"status": "probably_fine"}, "not one of"),
])
def test_bad_vex_statements_fail(statement, needle):
    s = {"vulnerability": "AIVD-LAB-2026-0001", "component": "claims-triage", **statement}
    f = ab.check_vex(GOOD, [s])[0]
    assert f.status == "FAIL" and needle in f.detail


def test_vulnerability_without_vex_statement_fails():
    findings = ab.check_vex(GOOD, [])
    assert [f.status for f in findings] == ["FAIL"] and "no VEX statement" in findings[0].detail


def test_cert_in_vex_categories():
    assert ab.VEX_STATUSES == {"not_affected", "affected", "fixed", "under_investigation"}


# ---------- Part 5: freshness (CERT-In 9.4.1.13) ---------------------------------------------------

def test_stale_aibom_fails_even_if_complete():
    rep = ab.full_check(GOOD, VEX, {"claims-triage": "2.2.0"})
    assert rep.verdict == "FAIL"
    assert ("Deployed version", "STALE") in problems(rep)


def test_deployed_model_missing_from_aibom_is_stale():
    rep = ab.full_check(GOOD, VEX, {"claims-triage": "2.1.0", "shadow-model": "0.9"})
    f = next(f for f in rep.findings if f.model == "shadow-model")
    assert f.status == "STALE" and "not in the AIBOM" in f.detail


# ---------- Part 6: CLI -----------------------------------------------------------------------------

def test_cli_exit_codes_and_output(capsys):
    assert ab.main([str(FIX / "aibom_hardened_claims_triage.cdx.json"), "--vex", str(FIX / "aibom_vex.json"),
                    "--deployed", "claims-triage=2.1.0"]) == 0
    assert "VERDICT: PASS" in capsys.readouterr().out
    assert ab.main([str(FIX / "aibom_vendor_claims_triage.cdx.json")]) == 1
    assert "VERDICT: FAIL" in capsys.readouterr().out


def test_cli_reads_an_edited_copy():
    bom = good()
    model(bom)["version"] = "*"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bom.json"
        path.write_text(json.dumps(bom), encoding="utf-8")
        assert ab.main([str(path), "--supplied-to", "private_sector"]) == 1
