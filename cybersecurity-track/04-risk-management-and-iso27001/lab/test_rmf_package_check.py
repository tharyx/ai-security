"""Tests for the NIST RMF authorization-package checker.

Run from the repository root:
    .venv/Scripts/python -m pytest cybersecurity-track/04-risk-management-and-iso27001 -p no:cacheprovider
"""

import copy
from datetime import date

from aisec_lab import load_lab_module

rmf = load_lab_module(__file__, "rmf_package_check")


def pkg():
    return rmf.load()


def found(p, as_of=rmf.AS_OF):
    return sorted((f.code, f.ref) for f in rmf.check(p, as_of))


def test_twenty_families_and_id_normalisation():
    assert len(rmf.FAMILIES) == 20 and {"PT", "SR"} <= set(rmf.FAMILIES)
    assert rmf.normalise("si-02(07)") == "SI-2(7)" == rmf.normalise("SI-2(7)")
    assert rmf.normalise("AC-2") == "AC-2"
    for bad in ("AC-2.1", "XY-1", "A.5.15", "PR.DS-11", ""):
        assert rmf.normalise(bad) == "", bad


def test_high_water_mark():
    assert rmf.high_water_mark({"confidentiality": "low", "integrity": "high", "availability": "low"}) == "high"
    assert rmf.high_water_mark({"confidentiality": "moderate", "integrity": "low",
                                "availability": "low"}) == "moderate"


def test_sample_finds_exactly_the_planted_problems():
    assert found(pkg()) == [
        ("RMF-01", "CLAIMS-01"), ("RMF-02", "AC-2.1"), ("RMF-02", "XY-1"), ("RMF-03", "AU-6"),
        ("RMF-04", "SAR-02"), ("RMF-05", "POAM-002"), ("RMF-06", "POAM-003"),
        ("RMF-07", "POAM-004"), ("RMF-08", "SC-28"), ("RMF-09", "CLAIMS-01")]


def test_zero_padded_poam_control_still_tracks_the_ssp_row():
    # SSP says SI-02(07) planned; POA&M says SI-2(7): same control, so no RMF-03 for it.
    assert ("RMF-03", "SI-2(7)") not in found(pkg())


def test_raising_the_baseline_clears_rmf01():
    p = pkg()
    p["baseline"] = "moderate"
    assert "RMF-01" not in [c for c, _ in found(p)]


def test_satisfied_sar_finding_needs_no_poam_item():
    assert ("RMF-04", "SAR-03") not in found(pkg())


def test_ao_acceptance_is_accepted():
    p = pkg()
    p["poam"][3]["accepted_by"] = p["authorizing_official"]
    assert "RMF-07" not in [c for c, _ in found(p)]


def test_overdue_and_expiry_depend_on_as_of():
    early = found(pkg(), as_of=date(2026, 9, 1))
    assert "RMF-06" not in [c for c, _ in early] and "RMF-09" not in [c for c, _ in early]


def test_ongoing_authorization_clears_rmf09():
    p = copy.deepcopy(pkg())
    p["authorization"]["ongoing_authorization"] = True
    assert "RMF-09" not in [c for c, _ in found(p)]


def test_clean_package_passes_and_report_prints():
    p = pkg()
    p["baseline"] = "moderate"
    p["ssp_controls"] = [r for r in p["ssp_controls"] if r["id"] not in ("AC-2.1", "XY-1", "AU-6")]
    p["ssp_controls"][5]["provider"] = "Example Cloud IaaS (fictional)"          # SC-28
    p["sar_findings"] = p["sar_findings"][:1] + p["sar_findings"][2:]
    p["poam"] = p["poam"][:1]
    p["authorization"]["ongoing_authorization"] = True
    p["ssp_controls"] = [r for r in p["ssp_controls"] if r["id"] != "SI-02(07)"]
    assert rmf.check(p) == []
    assert "Findings (0):" in rmf.report(p, [])
