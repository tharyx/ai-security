"""Privacy-preserving ML and explainability, in three small experiments (Lesson 07).

From the repository root:
    python 08-ai-compliance/lab/ppml_xai_demo.py

Synthetic data, fixed seeds: the output is the same on every run.
"""

from __future__ import annotations

import random

import dp_counting as dp
import fedavg_poisoning as fl
import xai_explainer as xai


def section_dp() -> None:
    print("=== 1. Differential privacy: Laplace counting query with a budget ===")
    people = dp.synthetic_patients()
    true = sum(r["diabetic"] for r in people)
    print(f"True count of diabetics in the fake clinic: {true}")
    print(f"\n  {'epsilon':>7} {'expected MAE':>13} {'measured MAE':>13} {'95% of errors <=':>17} {'rel. error':>11}")
    for row in dp.accuracy_table(true, [0.05, 0.1, 0.5, 1.0, 2.0, 5.0]):
        print(f"  {row['epsilon']:>7} {row['expected_mae']:>13} {row['mean_abs_error']:>13} "
              f"{row['p95_abs_error']:>17} {row['relative_error_pct']:>10}%")

    rng = random.Random(1)
    print("\nDifferencing attack on person-042 (count with them minus count without them):")
    print(f"  exact answers  -> {dp.differencing_attack(people, 'person-042', None, rng):+.2f}  (1 = diabetic: leaked)")
    for i in range(3):
        print(f"  eps=0.5 each   -> {dp.differencing_attack(people, 'person-042', 0.5, rng):+.2f}")

    print("\nAveraging attack: ask the same query 500 times (eps=0.1 each)")
    acct = dp.PrivacyAccountant(total_epsilon=1.0)
    got, mean = dp.averaging_attack(people, 0.1, 500, acct, random.Random(2))
    print(f"  budget 1.0   -> answered {got}, then REFUSED; mean of answers {mean:.2f}; spent {acct.spent}")
    acct = dp.PrivacyAccountant(total_epsilon=1e9)
    got, mean = dp.averaging_attack(people, 0.1, 500, acct, random.Random(2))
    print(f"  no real cap  -> answered {got}; mean of answers {mean:.2f} (noise averaged away)")


def section_fl() -> None:
    print("\n=== 2. Federated averaging: 3 clients, client 3 poisoned ===")
    print(f"  true model: w={fl.TRUE_W}, b={fl.TRUE_B}")
    for agg, poison in [("mean", False), ("mean", True), ("median", True), ("trimmed_mean", True)]:
        r = fl.run(agg, poison)
        print(f"  {agg:<13} poisoned={str(poison):<5} -> w={r['w']:>8} b={r['b']:>8}  test MSE={r['test_mse']}")
    d = fl.inversion_demo()
    print("\n  Gradient inversion (server sees one client's single-sample gradient):")
    print(f"    secret sample       {d['secret']}")
    print(f"    recovered exactly   {d['recovered_single']}")
    print(f"    from a batch of 4   {d['recovered_from_batch_of_4']}  (a blend, not any one record)")


def section_xai() -> None:
    print("\n=== 3. Explaining a declined loan (fake model and applicant) ===")
    x = xai.APPLICANT
    print(f"  applicant: {x}")
    print(f"  decision: {xai.decide(x)} (p_approve={xai.predict_proba(x):.3f}, threshold {xai.THRESHOLD})")
    occ, shap, ig = xai.occlusion(x), xai.shapley(x), xai.integrated_gradients(x)
    print(f"\n  {'feature':<20} {'occlusion':>10} {'Shapley':>9} {'IntGrad':>9}")
    for f in xai.FEATURES:
        print(f"  {f:<20} {occ[f]:>10} {shap[f]:>9} {ig[f]:>9}")
    gap = xai.predict_proba(x) - xai.predict_proba(xai.BASELINE)
    print(f"  {'sum':<20} {'':>10} {round(sum(shap.values()), 4):>9} {round(sum(ig.values()), 4):>9}"
          f"   (f(x) - f(baseline) = {gap:.4f})")
    print(f"  principal reasons for decline: {xai.reason_codes(shap)}")

    rows = xai.synthetic_applicants()
    print(f"\n  Permutation importance on 300 fake applicants (base accuracy {xai.accuracy(rows):.3f}):")
    for f, v in sorted(xai.permutation_importance(rows).items(), key=lambda kv: -kv[1]):
        print(f"    {f:<20} accuracy drop {v:.4f}")

    cf = xai.counterfactual(x)
    print("\n  Counterfactual: smallest actionable change that flips the decision")
    for f, (old, new) in cf["changes"].items():
        print(f"    {f}: {old} -> {new}")
    print(f"    cost {cf['cost']} (normalised), new p_approve {cf['new_probability']}; age and "
          f"application_hour never changed")


if __name__ == "__main__":
    section_dp()
    section_fl()
    section_xai()
