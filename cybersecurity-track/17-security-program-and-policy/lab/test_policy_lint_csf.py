"""Tests for the NIST CSF 2.0 traceability part of policy_lint.py. Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/17-security-program-and-policy -p no:cacheprovider
"""

import tempfile
from datetime import date
from pathlib import Path

from aisec_lab import load_lab_module

pl = load_lab_module(__file__, "policy_lint")


def lib():
    return pl.load_library()


def test_csf_core_has_106_subcategories_in_22_categories():
    subs = pl.CSF2_SUBCATEGORIES
    assert len(subs) == 106
    assert len({s.split("-")[0] for s in subs}) == 22
    assert {s.split(".")[0] for s in subs} == {"GV", "ID", "PR", "DE", "RS", "RC"}


def test_known_ids_and_relocation_gaps():
    for real in ("PR.DS-11", "GV.OC-05", "RC.RP-03", "ID.AM-08", "GV.SC-10"):
        assert pl.csf_id_problem(real) == "", real
    for gone in ("PR.DS-05", "ID.AM-06", "DE.CM-04", "PR.IP-04"):   # moved or 1.1-only
        assert "not in the CSF 2.0 Core" in pl.csf_id_problem(gone), gone


def test_csf_11_numbering_is_named():
    msg = pl.csf_id_problem("ID.AM-5")
    assert "CSF 1.1 numbering" in msg
    assert "not a CSF 2.0 subcategory ID" in pl.csf_id_problem("backups")
    assert "not a CSF 2.0 subcategory ID" in pl.csf_id_problem("PR.DS-011")


def test_fixture_declarations_do_not_change_existing_lint_results():
    r = pl.lint_library(lib())
    assert all(f.code != "PL-09" for fs in r.values() for f in fs)
    assert r["POL-IAM-01"] == [] and [f.code for f in r["STD-NET-03"]] == ["PL-04"]


def test_bad_declaration_raises_pl09():
    with tempfile.TemporaryDirectory() as tmp:
        src = next(pl.FIXTURES.glob("POL-IAM-01*.md")).read_text(encoding="utf-8")
        Path(tmp, "p.md").write_text(
            src.replace("GV.PO-01, PR.AA-01, PR.AA-03", "GV.PO-01, PR.AC-1, PR.IP-04"),
            encoding="utf-8")
        found = pl.lint_library(pl.load_library(Path(tmp)))["POL-IAM-01"]
        assert [f.code for f in found] == ["PL-09", "PL-09"]
        assert "1.1 numbering" in found[0].message and "not in the CSF 2.0 Core" in found[1].message


def test_coverage_of_identity_and_data_profile():
    cov = pl.csf_coverage(lib(), pl.load_profiles()["identity-and-data"])
    assert cov["uncovered"] == ["GV.PO-02", "PR.DS-11", "PR.AT-01"]
    assert sorted(cov["stale_only"]) == ["ID.AM-07", "PR.DS-01", "PR.DS-02"]
    assert cov["covered"]["PR.AA-05"] == ["PRC-HR-04", "STD-IAM-01"]
    assert cov["percent"] == 50.0 and cov["unrequested"] == ["PR.PS-01"]


def test_stale_policy_counts_again_once_in_date():
    cov = pl.csf_coverage(lib(), ["PR.DS-01"], as_of=date(2025, 1, 1))
    assert "PR.DS-01" in cov["covered"] and cov["stale_only"] == {}


def test_bad_profile_entries_are_reported_not_scored():
    cov = pl.csf_coverage(lib(), ["PR.AA-01", "PR.IP-4", "PR.DS-11"])
    assert cov["bad_profile"] == ["PR.IP-4"]
    assert cov["percent"] == 50.0               # 1 of the 2 real targets


def test_cli_coverage_exit_code_and_text(capsys):
    assert pl.main(["--csf", "ransomware-starter"]) == 1
    out = capsys.readouterr().out
    assert "UNCOVERED   RC.RP-03" in out and "covered     PR.AA-05" in out
