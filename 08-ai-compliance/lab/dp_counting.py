"""Differential privacy for counting queries: the Laplace mechanism with a privacy budget.

Idea in one line: add random noise, scaled to how much ONE person can change the answer,
so the answer looks almost the same whether or not any single person is in the data.

    noisy_count = true_count + Laplace(scale = sensitivity / epsilon)
    sensitivity of a COUNT = 1 (adding or removing one person changes it by at most 1)

    smaller epsilon -> more noise -> more privacy, less accuracy
    expected absolute error of one answer = 1 / epsilon

Budget (sequential composition): every answer spends its epsilon; the spends add up. When
the budget is gone, the system must REFUSE further queries. Without that, an analyst can
ask the same question 1,000 times and average the noise away.

Synthetic data only. Deterministic: every random draw comes from a seeded random.Random.
This is a teaching implementation; production systems use reviewed libraries (OpenDP,
Google's differential-privacy library, Tumult Analytics) and handle floating-point attacks.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Callable


class BudgetExhausted(Exception):
    """Raised instead of answering when a query would exceed the privacy budget."""


@dataclass
class PrivacyAccountant:
    total_epsilon: float
    spent: float = 0.0
    ledger: list[tuple[str, float]] = field(default_factory=list)

    @property
    def remaining(self) -> float:
        return round(self.total_epsilon - self.spent, 10)

    def charge(self, epsilon: float, query: str) -> None:
        if epsilon <= 0:
            raise ValueError("epsilon must be positive")
        if self.spent + epsilon > self.total_epsilon + 1e-12:
            raise BudgetExhausted(f"refused {query!r}: needs eps={epsilon}, remaining {self.remaining}")
        self.spent = round(self.spent + epsilon, 10)
        self.ledger.append((query, epsilon))


def laplace(scale: float, rng: random.Random) -> float:
    """One draw from Laplace(0, scale) by inverse-CDF sampling."""
    u = rng.random() - 0.5
    while u == -0.5:                     # avoid log(0)
        u = rng.random() - 0.5
    return -scale * math.copysign(1.0, u) * math.log(1 - 2 * abs(u))


def noisy_count(records: list[dict], predicate: Callable[[dict], bool], epsilon: float,
                accountant: PrivacyAccountant, rng: random.Random, query: str = "count") -> float:
    accountant.charge(epsilon, query)    # charge BEFORE answering, so a refusal leaks nothing
    true = sum(1 for r in records if predicate(r))
    return true + laplace(1.0 / epsilon, rng)


def accuracy_table(true_count: int, epsilons: list[float], trials: int = 2000,
                   seed: int = 7) -> list[dict]:
    """Mean and 95th-percentile absolute error per epsilon (fresh, unlimited budget per row)."""
    rows = []
    for eps in epsilons:
        rng = random.Random(seed)
        errs = sorted(abs(laplace(1.0 / eps, rng)) for _ in range(trials))
        rows.append({"epsilon": eps, "expected_mae": round(1 / eps, 2),
                     "mean_abs_error": round(sum(errs) / trials, 2),
                     "p95_abs_error": round(errs[int(0.95 * trials) - 1], 2),
                     "relative_error_pct": round(100 * sum(errs) / trials / true_count, 1)})
    return rows


def synthetic_patients(n: int = 200) -> list[dict]:
    """Fake clinic records. Every 7th person has the condition (person-042 does)."""
    return [{"id": f"person-{i:03d}", "diabetic": i % 7 == 0, "age": 20 + (i * 13) % 60}
            for i in range(n)]


def differencing_attack(records: list[dict], target: str, epsilon: float | None,
                        rng: random.Random) -> float:
    """count(all diabetics) - count(diabetics except target). Exact answers reveal the target."""
    big = PrivacyAccountant(1e9)
    with_t = [r for r in records]
    without_t = [r for r in records if r["id"] != target]
    if epsilon is None:
        return float(sum(r["diabetic"] for r in with_t) - sum(r["diabetic"] for r in without_t))
    a = noisy_count(with_t, lambda r: r["diabetic"], epsilon, big, rng)
    b = noisy_count(without_t, lambda r: r["diabetic"], epsilon, big, rng)
    return a - b


def averaging_attack(records: list[dict], epsilon: float, repeats: int, accountant: PrivacyAccountant,
                     rng: random.Random) -> tuple[int, float | None]:
    """Ask the same query ``repeats`` times and average. Returns (answers obtained, mean)."""
    answers = []
    for i in range(repeats):
        try:
            answers.append(noisy_count(records, lambda r: r["diabetic"], epsilon, accountant, rng,
                                       f"repeat-{i + 1}"))
        except BudgetExhausted:
            break
    return len(answers), (sum(answers) / len(answers) if answers else None)
