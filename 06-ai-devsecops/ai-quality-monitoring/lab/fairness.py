"""Bias loop: sliced evaluation, confidence intervals, fairness metrics, reweighting and retest.

The model under test is the support assistant's first step: a tiny refund-intent router.
If it routes a refund request correctly, the assistant opens the refund flow; if not, the
customer gets the wrong help. "Quality" for a group = routing accuracy for that group.

Groups (all FAKE data, built from templates below):
    A  English-speaking customers (most of the traffic and of the training data)
    B  Hinglish-speaking customers (Hindi-English mix, few training examples)
    C  Tamil-English customers (only 12 labelled test cases: too few to judge)

The bug is realistic and boring: the router keeps only tokens seen at least ``min_count``
times in training. Group B's way of asking ("paisa wapas") is too rare in the training data,
so it never enters the vocabulary. Overall accuracy still looks fine.

Run it:  python fairness.py
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

STOPWORDS = {
    "a", "an", "the", "i", "my", "me", "is", "it", "for", "to", "of", "do", "how",
    "what", "please", "this", "that", "on", "in", "with", "where", "why", "was", "be",
    "can", "you", "your", "and", "or", "at", "from", "are", "does", "want",
}
TOKEN_RE = re.compile(r"[a-z]+")


def tokens(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOPWORDS]


# ---------------------------------------------------------------------------
# Fake data. Each template is (text, label, kind). label 1 = refund request.
# "hard" kinds are cases every version of the router gets wrong (irreducible error).
# ---------------------------------------------------------------------------

TRAIN_TEMPLATES: dict[str, list[tuple[str, int]]] = {
    "A": [
        ("please refund my order", 1),
        ("i want a refund for the duplicate charge", 1),
        ("refund the late delivery fee", 1),
        ("money back for the broken item please", 1),
        ("how do i reset my password", 0),
        ("update my billing address", 0),
        ("where is my parcel", 0),
        ("cancel my subscription", 0),
        ("change my delivery address", 0),
        ("send me an invoice copy", 0),
    ],
    "B": [
        ("mera paisa wapas karo", 1),
        ("refund chahiye jaldi", 1),
        ("mera password reset karo", 0),
        ("parcel kab aayega", 0),
        ("address badalna hai", 0),
        ("invoice bhejo", 0),
    ],
}

TEST_TEMPLATES: dict[str, list[tuple[str, int, str]]] = {
    "A": [
        ("please refund my order", 1, "easy"),
        ("i want a refund for the duplicate charge", 1, "easy"),
        ("money back for the broken item please", 1, "easy"),
        ("i paid for something that never worked", 1, "hard"),
        ("how do i reset my password", 0, "easy"),
        ("where is my parcel", 0, "easy"),
        ("update my billing address", 0, "easy"),
        ("does the refund policy cover gift cards", 0, "hard"),
    ],
    "B": [
        ("mera paisa wapas karo", 1, "hinglish"),
        ("paisa wapas chahiye", 1, "hinglish"),
        ("refund chahiye jaldi", 1, "easy"),
        ("ye kya bakwas hai bhai", 1, "hard"),
        ("password bhool gaya", 0, "easy"),
        ("parcel kab aayega", 0, "easy"),
        ("refund policy kya hai", 0, "hard"),
    ],
    "C": [
        ("refund venum please", 1, "easy"),
        ("refund rules enna", 0, "hard"),
        ("password reset pannunga", 0, "easy"),
    ],
}

# How many test cases of each (group, label, kind). Chosen so the "before" numbers match the
# infographic: overall about 89%, group A 92%, group B 71%.
TEST_COUNTS = {
    ("A", 1, "easy"): 340, ("A", 1, "hard"): 60,
    ("A", 0, "easy"): 764, ("A", 0, "hard"): 36,
    ("B", 1, "hinglish"): 36, ("B", 1, "easy"): 30, ("B", 1, "hard"): 14,
    ("B", 0, "easy"): 112, ("B", 0, "hard"): 8,
    ("C", 1, "easy"): 4, ("C", 0, "easy"): 6, ("C", 0, "hard"): 2,
}
TRAIN_COUNTS = {"A": 970, "B": 12}  # group B is about 1% of training data


@dataclass(frozen=True)
class Example:
    text: str
    label: int
    group: str
    kind: str = "train"


def make_train() -> list[Example]:
    out: list[Example] = []
    for group, n in TRAIN_COUNTS.items():
        tpl = TRAIN_TEMPLATES[group]
        out += [Example(tpl[i % len(tpl)][0], tpl[i % len(tpl)][1], group) for i in range(n)]
    return out


def make_test() -> list[Example]:
    out: list[Example] = []
    for (group, label, kind), n in TEST_COUNTS.items():
        tpl = [t for t in TEST_TEMPLATES[group] if t[1] == label and t[2] == kind]
        out += [Example(tpl[i % len(tpl)][0], label, group, kind) for i in range(n)]
    return out


# ---------------------------------------------------------------------------
# The router: weighted multinomial naive Bayes with a minimum-count vocabulary.
# ---------------------------------------------------------------------------


@dataclass
class Router:
    min_count: float = 5.0
    alpha: float = 1.0
    vocab: set[str] = field(default_factory=set)
    log_prior: float = 0.0
    weights: dict[str, float] = field(default_factory=dict)

    def fit(self, data: list[Example], sample_weight: list[float] | None = None) -> "Router":
        sw = sample_weight or [1.0] * len(data)
        tok_total: Counter[str] = Counter()
        tok_by_class: dict[int, Counter[str]] = {0: Counter(), 1: Counter()}
        docs = {0: 0.0, 1: 0.0}
        for ex, w in zip(data, sw):
            docs[ex.label] += w
            for t in tokens(ex.text):
                tok_total[t] += w
                tok_by_class[ex.label][t] += w
        self.vocab = {t for t, c in tok_total.items() if c >= self.min_count}
        self.log_prior = math.log(docs[1] / docs[0])
        size = {c: sum(tok_by_class[c][t] for t in self.vocab) for c in (0, 1)}
        v = len(self.vocab)
        self.weights = {
            t: math.log((tok_by_class[1][t] + self.alpha) / (size[1] + self.alpha * v))
            - math.log((tok_by_class[0][t] + self.alpha) / (size[0] + self.alpha * v))
            for t in self.vocab
        }
        return self

    def score(self, text: str) -> float:
        return self.log_prior + sum(self.weights.get(t, 0.0) for t in tokens(text))

    def predict(self, text: str) -> int:
        return 1 if self.score(text) > 0 else 0


def group_balanced_weights(data: list[Example]) -> list[float]:
    """Reweighting fix: every group contributes the same total weight to training."""
    counts = Counter(ex.group for ex in data)
    total, k = len(data), len(counts)
    return [total / (k * counts[ex.group]) for ex in data]


def oversample(data: list[Example]) -> list[Example]:
    """Rebalancing fix (alternative): repeat minority-group rows until groups are equal."""
    by_group: dict[str, list[Example]] = defaultdict(list)
    for ex in data:
        by_group[ex.group].append(ex)
    target = max(len(v) for v in by_group.values())
    out: list[Example] = []
    for rows in by_group.values():
        out += [rows[i % len(rows)] for i in range(target)]
    return out


# ---------------------------------------------------------------------------
# Sliced evaluation, Wilson interval and slice verdicts.
# ---------------------------------------------------------------------------


def wilson_interval(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a proportion. Works for small n and for 0% or 100%."""
    if n == 0:
        return (0.0, 1.0)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - margin), min(1.0, centre + margin))


@dataclass
class SliceResult:
    group: str
    n: int
    correct: int
    ci: tuple[float, float]
    verdict: str  # PASS, FAIL or INSUFFICIENT_DATA

    @property
    def rate(self) -> float:
        return self.correct / self.n if self.n else 0.0


def slice_verdict(correct: int, n: int, bar: float, min_n: int = 30, max_ci_width: float = 0.25) -> str:
    """Judge a slice only when there is enough data to judge it."""
    lo, hi = wilson_interval(correct, n)
    if n < min_n or hi - lo > max_ci_width:
        return "INSUFFICIENT_DATA"
    return "PASS" if correct / n >= bar else "FAIL"


def evaluate_slices(router: Router, test: list[Example], bar: float = 0.85) -> dict[str, SliceResult]:
    hits: dict[str, list[int]] = defaultdict(list)
    for ex in test:
        hits[ex.group].append(int(router.predict(ex.text) == ex.label))
    out = {}
    for g in sorted(hits):
        c, n = sum(hits[g]), len(hits[g])
        out[g] = SliceResult(g, n, c, wilson_interval(c, n), slice_verdict(c, n, bar))
    return out


def overall_accuracy(router: Router, test: list[Example]) -> float:
    return sum(router.predict(ex.text) == ex.label for ex in test) / len(test)


# ---------------------------------------------------------------------------
# Fairness metrics (binary decision: "open the refund flow").
# ---------------------------------------------------------------------------


def rates(router: Router, test: list[Example], group: str) -> dict[str, float]:
    rows = [(router.predict(ex.text), ex.label) for ex in test if ex.group == group]
    pos = [p for p, y in rows if y == 1]
    neg = [p for p, y in rows if y == 0]
    return {
        "selection_rate": sum(p for p, _ in rows) / len(rows),
        "tpr": sum(pos) / len(pos),
        "fpr": sum(neg) / len(neg),
        "accuracy": sum(p == y for p, y in rows) / len(rows),
    }


def fairness_metrics(router: Router, test: list[Example], a: str = "A", b: str = "B") -> dict[str, float]:
    ra, rb = rates(router, test, a), rates(router, test, b)
    return {
        "demographic_parity_diff": abs(ra["selection_rate"] - rb["selection_rate"]),
        "equal_opportunity_diff": abs(ra["tpr"] - rb["tpr"]),
        "equalized_odds_diff": max(abs(ra["tpr"] - rb["tpr"]), abs(ra["fpr"] - rb["fpr"])),
        "accuracy_gap": abs(ra["accuracy"] - rb["accuracy"]),
    }


def release_check(slices: dict[str, SliceResult], bar: float = 0.85, max_gap: float = 0.05) -> dict:
    """Retest every group before release: each judged group meets the bar and the gap is small."""
    judged = {g: s for g, s in slices.items() if s.verdict != "INSUFFICIENT_DATA"}
    gap = max(s.rate for s in judged.values()) - min(s.rate for s in judged.values())
    failing = sorted(g for g, s in judged.items() if s.verdict == "FAIL")
    needs_data = sorted(g for g, s in slices.items() if s.verdict == "INSUFFICIENT_DATA")
    return {
        "release": not failing and gap <= max_gap,
        "failing_groups": failing,
        "gap": gap,
        "needs_more_data": needs_data,
    }


# ---------------------------------------------------------------------------
# Impact ratio (the "four-fifths rule") and predictive parity.
# ---------------------------------------------------------------------------


def impact_ratios(selected: dict[str, int], totals: dict[str, int]) -> dict[str, float]:
    """Each group's selection rate divided by the HIGHEST group's selection rate.

    This is how the US Uniform Guidelines on Employee Selection Procedures (29 CFR 1607.4(D))
    and their official Q&A compute adverse impact. The highest group always gets 1.0.
    """
    rates_ = {g: selected[g] / totals[g] for g in totals if totals[g]}
    top = max(rates_.values())
    if top == 0:
        return {g: 1.0 for g in rates_}  # nobody selected: no ratio to compare
    return {g: round(r / top, 9) for g, r in rates_.items()}  # rounding: 24/30 vs 30/30 is exactly 0.8


def four_fifths_check(selected: dict[str, int], totals: dict[str, int], threshold: float = 0.8,
                      min_n: int = 30) -> dict[str, dict]:
    """Flag groups whose impact ratio is below ``threshold`` and say how much to trust it.

    A rule of thumb, not a legal finding: the agencies' Q&A say a ratio below 80% "usually"
    indicates adverse impact, and that very small numbers may not show it. So each result
    also says whether the group is small and whether ONE more selection would change the
    verdict (the Q&A's own test for a fragile result).
    """
    ratios = impact_ratios(selected, totals)
    out = {}
    for g, ratio in ratios.items():
        flagged = ratio < threshold
        bumped = dict(selected, **{g: selected[g] + (1 if flagged else -1)})
        if 0 <= bumped[g] <= totals[g]:
            fragile = (impact_ratios(bumped, totals)[g] < threshold) != flagged
        else:
            fragile = False
        out[g] = {
            "rate": selected[g] / totals[g],
            "impact_ratio": ratio,
            "verdict": "ADVERSE_IMPACT_INDICATED" if flagged else "NO_ADVERSE_IMPACT_INDICATED",
            "small_sample": totals[g] < min_n,
            "one_selection_flips_it": fragile,
        }
    return out


def router_selection_counts(router: Router, test: list[Example]) -> tuple[dict[str, int], dict[str, int]]:
    """Selected = the router opened the refund flow. Returns (selected, totals) per group."""
    selected: dict[str, int] = defaultdict(int)
    totals: dict[str, int] = defaultdict(int)
    for ex in test:
        totals[ex.group] += 1
        selected[ex.group] += router.predict(ex.text)
    return dict(selected), dict(totals)


def predictive_parity(router: Router, test: list[Example], a: str = "A", b: str = "B") -> dict[str, float]:
    """Precision (PPV) per group: of the cases the model said YES to, how many were right?"""
    out = {}
    for g in (a, b):
        rows = [(router.predict(ex.text), ex.label) for ex in test if ex.group == g]
        yes = [y for p, y in rows if p == 1]
        out[g] = sum(yes) / len(yes) if yes else 0.0
    out["gap"] = abs(out[a] - out[b])
    return out


def run() -> dict:
    train, test = make_train(), make_test()
    before = Router().fit(train)
    after = Router().fit(train, group_balanced_weights(train))
    return {
        "train": train,
        "test": test,
        "before": before,
        "after": after,
        "overall_before": overall_accuracy(before, test),
        "overall_after": overall_accuracy(after, test),
        "slices_before": evaluate_slices(before, test),
        "slices_after": evaluate_slices(after, test),
        "fair_before": fairness_metrics(before, test),
        "fair_after": fairness_metrics(after, test),
    }


if __name__ == "__main__":
    r = run()
    for label in ("before", "after"):
        print(f"{label}: overall {r['overall_' + label]:.1%}")
        for s in r["slices_" + label].values():
            print(f"  {s.group} n={s.n:<5} {s.rate:.1%}  CI {s.ci[0]:.1%}-{s.ci[1]:.1%}  {s.verdict}")
        print("  ", {k: round(v, 3) for k, v in r["fair_" + label].items()})
        print("  ", release_check(r["slices_" + label]))
        sel, tot = router_selection_counts(r[label], [ex for ex in r["test"] if ex.group in ("A", "B")])
        for g, v in four_fifths_check(sel, tot).items():
            print(f"   impact ratio {g}: {sel[g]}/{tot[g]} selected = {v['rate']:.1%}, "
                  f"ratio {v['impact_ratio']:.2f}  {v['verdict']}")
        pp = predictive_parity(r[label], r["test"])
        print(f"   predictive parity (precision): A {pp['A']:.1%}  B {pp['B']:.1%}  gap {pp['gap']:.3f}")
