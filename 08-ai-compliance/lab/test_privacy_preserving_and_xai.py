"""Lesson 07: differential privacy budget, federated poisoning and robust aggregation, explainers.

Each test asserts an IMPACT: does the budget refuse? does one poisoned client break the mean
but not the median? does the explainer give zero weight to features the model ignores? does
the counterfactual flip the decision without touching immutable features?

Run from the repository root:
    python -m pytest 08-ai-compliance/lab/test_privacy_preserving_and_xai.py -v
"""

import random

import pytest

from aisec_lab import load_lab_module

dp = load_lab_module(__file__, "dp_counting")
fl = load_lab_module(__file__, "fedavg_poisoning")
xai = load_lab_module(__file__, "xai_explainer")

PEOPLE = dp.synthetic_patients()
TRUE = sum(r["diabetic"] for r in PEOPLE)


# ---- differential privacy -------------------------------------------------------------------

def test_budget_refuses_when_exhausted_and_charges_nothing_for_the_refusal():
    acct = dp.PrivacyAccountant(total_epsilon=1.0)
    rng = random.Random(0)
    dp.noisy_count(PEOPLE, lambda r: r["diabetic"], 0.6, acct, rng, "q1")
    with pytest.raises(dp.BudgetExhausted):
        dp.noisy_count(PEOPLE, lambda r: r["diabetic"], 0.5, acct, rng, "q2")
    assert acct.spent == 0.6 and acct.remaining == 0.4
    dp.noisy_count(PEOPLE, lambda r: r["diabetic"], 0.4, acct, rng, "q3")     # exactly fits
    assert acct.remaining == 0 and [q for q, _ in acct.ledger] == ["q1", "q3"]


def test_sequential_composition_limits_the_averaging_attack():
    acct = dp.PrivacyAccountant(total_epsilon=1.0)
    got, _ = dp.averaging_attack(PEOPLE, 0.1, 500, acct, random.Random(2))
    assert got == 10 and acct.spent == 1.0


def test_without_a_budget_averaging_recovers_the_truth():
    got, mean = dp.averaging_attack(PEOPLE, 0.1, 500, dp.PrivacyAccountant(1e9), random.Random(2))
    assert got == 500 and abs(mean - TRUE) < 1.5


def test_error_shrinks_as_epsilon_grows_and_matches_one_over_epsilon():
    rows = dp.accuracy_table(TRUE, [0.1, 0.5, 1.0, 5.0])
    maes = [r["mean_abs_error"] for r in rows]
    assert maes == sorted(maes, reverse=True)
    for r in rows:
        assert abs(r["mean_abs_error"] - r["expected_mae"]) <= 0.1 * r["expected_mae"]


def test_exact_differencing_attack_leaks_and_noisy_one_does_not_give_a_clean_answer():
    assert dp.differencing_attack(PEOPLE, "person-042", None, random.Random(1)) == 1.0
    noisy = [dp.differencing_attack(PEOPLE, "person-042", 0.5, random.Random(s)) for s in range(20)]
    assert sum(1 for v in noisy if abs(v - 1.0) < 0.5) < 10      # most answers are not near 1


def test_laplace_is_deterministic_with_a_seed():
    assert dp.laplace(2.0, random.Random(9)) == dp.laplace(2.0, random.Random(9))


# ---- federated learning ------------------------------------------------------------------------

def test_clean_fedavg_learns_the_true_line():
    r = fl.run("mean", poison=False)
    assert abs(r["w"] - fl.TRUE_W) < 0.1 and abs(r["b"] - fl.TRUE_B) < 0.2 and r["test_mse"] < 0.01


def test_one_poisoned_client_breaks_the_mean():
    r = fl.run("mean", poison=True)
    assert r["test_mse"] > 100 and r["w"] < 0


@pytest.mark.parametrize("agg", ["median", "trimmed_mean"])
def test_robust_aggregation_resists_one_of_three(agg):
    r = fl.run(agg, poison=True)
    assert abs(r["w"] - fl.TRUE_W) < 0.1 and r["test_mse"] < 0.01


def test_trimmed_mean_needs_enough_clients():
    with pytest.raises(ValueError):
        fl.trimmed_mean([1.0, 2.0], trim=1)


def test_single_sample_gradient_reveals_the_sample():
    d = fl.inversion_demo()
    assert d["recovered_single"] == pytest.approx(d["secret"], abs=1e-6)
    assert d["recovered_from_batch_of_4"] != pytest.approx(d["secret"], abs=0.1)


# ---- explainability ------------------------------------------------------------------------------

X = xai.APPLICANT


def test_applicant_is_declined():
    assert xai.decide(X) == "DECLINE"


@pytest.mark.parametrize("method", [xai.occlusion, xai.shapley, xai.integrated_gradients])
def test_ignored_features_get_zero_attribution(method):
    a = method(X)
    assert a["age"] == 0 and a["application_hour"] == 0
    assert a["late_payments_12m"] < 0 and a["debt_to_income"] < 0


@pytest.mark.parametrize("method", [xai.shapley, xai.integrated_gradients])
def test_completeness_attributions_sum_to_the_score_gap(method):
    gap = xai.predict_proba(X) - xai.predict_proba(xai.BASELINE)
    assert sum(method(X).values()) == pytest.approx(gap, abs=1e-3)


def test_reason_codes_are_the_two_biggest_negative_contributors():
    assert xai.reason_codes(xai.shapley(X)) == ["late_payments_12m", "debt_to_income"]


def test_permutation_importance_zero_for_unused_features():
    imp = xai.permutation_importance(xai.synthetic_applicants())
    assert imp["age"] == 0 and imp["application_hour"] == 0
    assert min(imp[f] for f in ("income_lpa", "debt_to_income", "late_payments_12m")) > 0.1


def test_counterfactual_flips_the_decision_without_touching_immutables():
    cf = xai.counterfactual(X)
    new = {**X, **{f: v[1] for f, v in cf["changes"].items()}}
    assert xai.decide(new) == "APPROVE"
    assert not set(cf["changes"]) & xai.IMMUTABLE
    assert cf["changes"] == {"income_lpa": (12.0, 16.0), "late_payments_12m": (2.0, 0.0)}


def test_counterfactual_is_minimal_one_step_less_does_not_flip():
    cf = xai.counterfactual(X)
    for f, (old, new) in cf["changes"].items():
        spec = xai.ACTIONABLE[f]
        less = {**X, **{g: v[1] for g, v in cf["changes"].items()},
                f: round(new - spec["direction"] * spec["step"], 4)}
        assert xai.decide(less) == "DECLINE"


def test_no_counterfactual_needed_for_approved_applicant():
    good = {**X, "income_lpa": 35.0, "late_payments_12m": 0.0}
    assert xai.decide(good) == "APPROVE" and xai.counterfactual(good) is None
