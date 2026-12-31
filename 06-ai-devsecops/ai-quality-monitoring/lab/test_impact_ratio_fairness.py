"""Impact ratio ("four-fifths rule") and predictive parity tests (README section 2.11).

Run from the repository root:
    python -m pytest 06-ai-devsecops/ai-quality-monitoring/lab/test_impact_ratio_fairness.py -v
"""

import pytest

from aisec_lab import load_lab_module

F = load_lab_module(__file__, "fairness")


@pytest.fixture(scope="module")
def bias():
    return F.run()


def ab(test):
    return [ex for ex in test if ex.group in ("A", "B")]


def test_impact_ratio_divides_by_the_highest_group_not_the_majority():
    # Group Y is the minority but has the HIGHER rate, so X is compared with Y.
    r = F.impact_ratios({"X": 30, "Y": 20}, {"X": 100, "Y": 40})
    assert r["Y"] == 1.0 and r["X"] == pytest.approx(0.6)


def test_hand_computed_shortlist_example_is_flagged():
    # 90 of 200 (45%) vs 27 of 90 (30%): 0.30 / 0.45 = 0.667 < 0.8
    out = F.four_fifths_check({"X": 90, "Y": 27}, {"X": 200, "Y": 90})
    assert out["Y"]["impact_ratio"] == pytest.approx(2 / 3, abs=1e-6)
    assert out["Y"]["verdict"] == "ADVERSE_IMPACT_INDICATED"
    assert out["X"]["verdict"] == "NO_ADVERSE_IMPACT_INDICATED"


def test_exactly_four_fifths_is_not_below_the_line():
    out = F.four_fifths_check({"X": 30, "Y": 24}, {"X": 30, "Y": 30})
    assert out["Y"]["impact_ratio"] == 0.8 and out["Y"]["verdict"] == "NO_ADVERSE_IMPACT_INDICATED"


def test_small_samples_are_marked_and_fragile_results_are_called_out():
    out = F.four_fifths_check({"X": 4, "Y": 3}, {"X": 5, "Y": 5})
    assert out["Y"]["verdict"] == "ADVERSE_IMPACT_INDICATED"  # 0.6 / 0.8 = 0.75
    assert out["Y"]["small_sample"] and out["Y"]["one_selection_flips_it"]  # one more hire -> 1.0
    big = F.four_fifths_check({"X": 400, "Y": 300}, {"X": 1000, "Y": 1000})
    assert not big["Y"]["small_sample"] and not big["Y"]["one_selection_flips_it"]


def test_router_before_the_fix_fails_the_four_fifths_check(bias):
    sel, tot = F.router_selection_counts(bias["before"], ab(bias["test"]))
    assert (sel, tot) == ({"A": 376, "B": 38}, {"A": 1200, "B": 200})
    out = F.four_fifths_check(sel, tot)
    assert out["B"]["impact_ratio"] == pytest.approx((38 / 200) / (376 / 1200), abs=1e-6)
    assert out["B"]["verdict"] == "ADVERSE_IMPACT_INDICATED"


def test_after_the_fix_the_highest_group_changes(bias):
    sel, tot = F.router_selection_counts(bias["after"], ab(bias["test"]))
    out = F.four_fifths_check(sel, tot)
    # B needs refunds more often (40% vs 33%), so after the fix B is selected MORE and A is
    # now the group compared against B. The ratio says nothing about who should be selected.
    assert out["B"]["impact_ratio"] == 1.0
    assert out["A"]["impact_ratio"] == pytest.approx(0.8468, abs=1e-3)
    assert all(v["verdict"] == "NO_ADVERSE_IMPACT_INDICATED" for v in out.values())


def test_predictive_parity_gap_closes_with_the_fix(bias):
    before = F.predictive_parity(bias["before"], bias["test"])
    after = F.predictive_parity(bias["after"], bias["test"])
    assert before["B"] == pytest.approx(30 / 38) and before["gap"] > 0.10
    assert after["gap"] < 0.02


def test_nobody_selected_gives_no_ratio_rather_than_a_crash():
    assert F.impact_ratios({"X": 0, "Y": 0}, {"X": 10, "Y": 10}) == {"X": 1.0, "Y": 1.0}
