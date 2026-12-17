"""Explain a tiny credit model: attributions, permutation importance, counterfactuals.

The model is a fixed logistic regression for a FAKE loan product (amounts in lakh rupees
per year). It is deliberately simple so every number can be checked by hand. The methods
are model-agnostic: they only CALL predict(), so they work the same on a black box.

    occlusion            replace one feature with the baseline; how much does the score move?
    exact Shapley        average of a feature's contribution over every subset of the other
                         features (brute force over 2^n subsets; SHAP approximates this)
    integrated gradients sum of gradients along the straight path baseline -> input
    permutation          shuffle one column in a dataset; how much does accuracy drop?
    counterfactual       the smallest change to ACTIONABLE features that flips the decision

Two features are present but must have zero influence: ``age`` (legally sensitive and
immutable) and ``application_hour`` (noise). The tests check that every method shows that.
"""

from __future__ import annotations

import itertools
import math
import random

FEATURES = ["income_lpa", "debt_to_income", "years_employed", "late_payments_12m",
            "age", "application_hour"]
WEIGHTS = {"income_lpa": 0.12, "debt_to_income": -4.0, "years_employed": 0.08,
           "late_payments_12m": -0.6, "age": 0.0, "application_hour": 0.0}
INTERCEPT = -0.25
THRESHOLD = 0.5

# Population averages used as the "typical applicant" baseline.
BASELINE = {"income_lpa": 14.0, "debt_to_income": 0.30, "years_employed": 6.0,
            "late_payments_12m": 0.5, "age": 36.0, "application_hour": 13.0}

# Counterfactual search space: only features a person can actually change, in the direction
# they can change them, with a step and a range used to normalise the cost.
ACTIONABLE = {
    "income_lpa": {"step": 1.0, "direction": +1, "max": 40.0, "range": 38.0},
    "debt_to_income": {"step": 0.05, "direction": -1, "min": 0.0, "range": 1.0},
    "late_payments_12m": {"step": 1.0, "direction": -1, "min": 0.0, "range": 10.0},
    "years_employed": {"step": 1.0, "direction": +1, "max": 30.0, "range": 30.0},
}
IMMUTABLE = {"age", "application_hour"}


def logit(x: dict) -> float:
    return INTERCEPT + sum(WEIGHTS[f] * x[f] for f in FEATURES)


def predict_proba(x: dict) -> float:
    return 1 / (1 + math.exp(-logit(x)))


def decide(x: dict) -> str:
    return "APPROVE" if predict_proba(x) >= THRESHOLD else "DECLINE"


# ---------- local explanations ---------------------------------------------------------------

def occlusion(x: dict, baseline: dict = BASELINE) -> dict[str, float]:
    p = predict_proba(x)
    return {f: round(p - predict_proba({**x, f: baseline[f]}), 4) for f in FEATURES}


def shapley(x: dict, baseline: dict = BASELINE) -> dict[str, float]:
    """Exact Shapley values of predict_proba (features outside the coalition = baseline)."""
    n = len(FEATURES)

    def v(coalition: set[str]) -> float:
        return predict_proba({f: (x[f] if f in coalition else baseline[f]) for f in FEATURES})

    phi = {}
    for f in FEATURES:
        others = [g for g in FEATURES if g != f]
        total = 0.0
        for k in range(n):
            for s in itertools.combinations(others, k):
                weight = math.factorial(k) * math.factorial(n - k - 1) / math.factorial(n)
                total += weight * (v(set(s) | {f}) - v(set(s)))
        phi[f] = round(total, 4)
    return phi


def integrated_gradients(x: dict, baseline: dict = BASELINE, steps: int = 200) -> dict[str, float]:
    """IG for predict_proba with the analytic gradient p(1-p)w; midpoint Riemann sum."""
    ig = {}
    for f in FEATURES:
        acc = 0.0
        for k in range(steps):
            a = (k + 0.5) / steps
            point = {g: baseline[g] + a * (x[g] - baseline[g]) for g in FEATURES}
            p = predict_proba(point)
            acc += p * (1 - p) * WEIGHTS[f]
        ig[f] = round((x[f] - baseline[f]) * acc / steps, 4) + 0.0   # + 0.0 turns -0.0 into 0.0
    return ig


def reason_codes(attributions: dict[str, float], k: int = 2) -> list[str]:
    """Top-k features pushing towards DECLINE (most negative first): adverse-action style reasons."""
    neg = sorted((v, f) for f, v in attributions.items() if v < 0)
    return [f for _, f in neg[:k]]


# ---------- global explanation -----------------------------------------------------------------

def synthetic_applicants(n: int = 300, seed: int = 3) -> list[tuple[dict, str]]:
    """Fake applicants with labels from the model plus 5% label noise (seeded)."""
    rng = random.Random(seed)
    rows = []
    for _ in range(n):
        x = {"income_lpa": round(rng.uniform(3, 40), 1),
             "debt_to_income": round(rng.uniform(0, 0.9), 2),
             "years_employed": rng.randint(0, 25),
             "late_payments_12m": rng.choice([0, 0, 0, 1, 1, 2, 3, 5]),
             "age": rng.randint(21, 65),
             "application_hour": rng.randint(0, 23)}
        label = decide(x)
        if rng.random() < 0.05:
            label = "APPROVE" if label == "DECLINE" else "DECLINE"
        rows.append((x, label))
    return rows


def accuracy(rows: list[tuple[dict, str]]) -> float:
    return sum(decide(x) == y for x, y in rows) / len(rows)


def permutation_importance(rows: list[tuple[dict, str]], repeats: int = 5, seed: int = 5) -> dict[str, float]:
    rng = random.Random(seed)
    base = accuracy(rows)
    out = {}
    for f in FEATURES:
        drops = []
        for _ in range(repeats):
            col = [x[f] for x, _ in rows]
            rng.shuffle(col)
            shuffled = [({**x, f: c}, y) for (x, y), c in zip(rows, col)]
            drops.append(base - accuracy(shuffled))
        out[f] = round(sum(drops) / repeats, 4)
    return out


# ---------- counterfactual ---------------------------------------------------------------------

def _values(f: str, x: dict) -> list[float]:
    spec = ACTIONABLE[f]
    vals, v = [], x[f]
    for _ in range(200):
        v = round(v + spec["direction"] * spec["step"], 4)
        if ("max" in spec and v > spec["max"]) or ("min" in spec and v < spec["min"]):
            break
        vals.append(v)
    return vals


def counterfactual(x: dict, max_features: int = 2) -> dict | None:
    """Cheapest change (sum of |change| / range) to at most ``max_features`` actionable
    features that turns DECLINE into APPROVE. Immutable features are never touched."""
    if decide(x) == "APPROVE":
        return None
    best = None
    for k in range(1, max_features + 1):
        for feats in itertools.combinations(ACTIONABLE, k):
            for combo in itertools.product(*(_values(f, x) for f in feats)):
                cand = {**x, **dict(zip(feats, combo))}
                if decide(cand) != "APPROVE":
                    continue
                cost = sum(abs(cand[f] - x[f]) / ACTIONABLE[f]["range"] for f in feats)
                if best is None or cost < best["cost"] - 1e-12:
                    best = {"changes": {f: (x[f], cand[f]) for f in feats},
                            "cost": round(cost, 4), "new_probability": round(predict_proba(cand), 3)}
    return best


APPLICANT = {"income_lpa": 12.0, "debt_to_income": 0.45, "years_employed": 2.0,
             "late_payments_12m": 2.0, "age": 29.0, "application_hour": 23.0}
