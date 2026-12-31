"""Tests for the CIS Controls v8.1 IG1 self-assessment scorer.

Run from the repository root:
    .venv/Scripts/python -m pytest cybersecurity-track/04-risk-management-and-iso27001 -p no:cacheprovider
"""

import copy
from datetime import date

from aisec_lab import load_lab_module

cis = load_lab_module(__file__, "cis_ig1_scorer")


def sample():
    return cis.load()


def codes(result):
    return sorted((f.code, f.safeguard) for f in result.findings)


def full_marks():
    return {"safeguards": [{"id": s, "status": "implemented", "evidence": ["e.md"], "owner": "o",
                            "last_reviewed": "2026-12-01"} for s in cis.IG1]}


def test_ig1_has_56_safeguards_in_15_controls():
    assert len(cis.IG1) == 56
    controls = {cis.control_of(s) for s in cis.IG1}
    assert len(controls) == 15 and controls.isdisjoint({13, 16, 18})
    assert len(cis.CONTROLS) == 18
    assert {f for _, f, _ in cis.IG1.values()} == {"Govern", "Identify", "Protect", "Detect",
                                                   "Respond", "Recover"}


def test_clean_assessment_scores_100_with_no_findings():
    r = cis.score(full_marks())
    assert r.score_pct == 100.0 and r.findings == [] and r.gaps == []


def test_sample_findings_are_exactly_the_planted_ones():
    assert codes(cis.score(sample())) == [
        ("IG-01", "14.7"), ("IG-01", "14.8"), ("IG-02", "6.3"), ("IG-03", "10.3"),
        ("IG-04", "11.4"), ("IG-05", "13.1"), ("IG-05", "5.5"), ("IG-06", "12.1"),
        ("IG-07", "8.3")]


def test_claimed_score_is_higher_than_checked_score():
    data = sample()
    assert cis.claimed_pct(data) == 94.1
    assert cis.score(data).score_pct == 86.4


def test_na_with_reason_leaves_the_denominator():
    r = cis.score(sample())
    assert r.excluded == 1 and r.scored == 55
    assert "4.2" not in [g[0] for g in r.gaps]


def test_never_na_safeguard_scores_zero_even_with_a_reason():
    data = full_marks()
    row = next(x for x in data["safeguards"] if x["id"] == "11.2")
    row.update(status="not_applicable", na_reason="we trust the cloud")
    r = cis.score(data)
    assert ("IG-04", "11.2") in codes(r) and r.excluded == 0 and r.score_pct < 100


def test_evidence_free_claim_counts_half():
    data = full_marks()
    data["safeguards"][0]["evidence"] = []
    r = cis.score(data)
    assert ("IG-02", "1.1") in codes(r)
    assert r.score_pct == round(100 * 55.5 / 56, 1)


def test_ig2_safeguard_does_not_raise_the_ig1_score():
    data = full_marks()
    data["safeguards"] = [x for x in data["safeguards"] if x["id"] != "6.5"]
    with_extra = copy.deepcopy(data)
    with_extra["safeguards"].append({"id": "6.7", "status": "implemented", "evidence": ["x"],
                                     "owner": "o", "last_reviewed": "2026-12-01"})
    assert cis.score(data).score_pct == cis.score(with_extra).score_pct
    assert ("IG-05", "6.7") in codes(cis.score(with_extra))


def test_review_age_depends_on_as_of():
    data = sample()
    assert ("IG-07", "8.3") in codes(cis.score(data, as_of=date(2026, 12, 31)))
    assert ("IG-07", "8.3") not in codes(cis.score(data, as_of=date(2026, 1, 1)))


def test_gaps_are_worst_first_and_report_prints():
    r = cis.score(sample())
    assert [p for _, _, p in r.gaps] == sorted(p for _, _, p in r.gaps)
    assert r.gaps[0][0] == "7.4"
    text = cis.report(r, "X", 94.1)
    assert "Recover   50.0%" in text and "Claimed by the team" in text
