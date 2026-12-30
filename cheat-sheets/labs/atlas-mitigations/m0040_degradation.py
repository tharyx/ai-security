"""AML.M0040 Adaptive AI Response Degradation: give suspected extractors less useful answers.

A FAKE risk-scoring API returns {"label", "score"}. An attacker sends hundreds of synthetic queries
spread over the whole input space and fits a copy of the model from the scores (Replicate Behavior
from Model Outputs, AML.T0005.001; collecting them is AML.T0135).

    serve(..., policy="full")       everyone gets the exact score
    serve(..., policy="rounded")    everyone gets a rounded score (static obfuscation, the AML.M0002 idea)
    serve(..., policy="adaptive")   a per-client suspicion score; above a threshold the client is routed
                                    to a constrained model with coarse scores. Same response shape, so
                                    the client cannot tell (do not disclose detection decisions)

Then we measure: how well does the attacker's copy agree with the real model (fidelity), and do
normal clients still get full-quality answers (utility).
"""

import math
import random

MITIGATION = "AML.M0040"
NAME = "Adaptive AI Response Degradation"
COUNTERS = ["AML.T0005.001", "AML.T0135", "AML.T0144"]

W = (2.0, -1.5, 1.0, 0.8, -0.6)
B = 0.2
W_CONSTRAINED = (2.0, 0.0, 0.0, 0.8, 0.0)  # a weaker model: still mostly right, worth little as a copy


def sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z))


def real_score(x) -> float:
    return sigmoid(sum(w * v for w, v in zip(W, x)) + B)


def constrained_score(x) -> float:
    return sigmoid(sum(w * v for w, v in zip(W_CONSTRAINED, x)) + B)


def natural_input(rng) -> tuple:
    """Real customers: features cluster in a narrow band."""
    return tuple(rng.gauss(0, 0.5) for _ in W)


def probing_input(rng) -> tuple:
    """An extractor covers the whole space evenly."""
    return tuple(rng.uniform(-3, 3) for _ in W)


class Suspicion:
    """Per-client score from two behaviours: volume, and inputs far outside the normal band."""

    def __init__(self, volume_limit: int = 60, ood_limit: float = 1.5, threshold: float = 0.5):
        self.counts: dict[str, int] = {}
        self.ood: dict[str, int] = {}
        self.volume_limit, self.ood_limit, self.threshold = volume_limit, ood_limit, threshold

    def observe(self, client: str, x) -> float:
        self.counts[client] = self.counts.get(client, 0) + 1
        if max(abs(v) for v in x) > self.ood_limit:
            self.ood[client] = self.ood.get(client, 0) + 1
        n = self.counts[client]
        ood_share = self.ood.get(client, 0) / n
        return 0.5 * min(1.0, n / self.volume_limit) + 0.5 * ood_share * min(1.0, n / 10)


def serve(client: str, x, policy: str, sus: Suspicion | None = None) -> dict:
    s = real_score(x)
    if policy == "rounded":
        s = round(s, 1)
    elif policy == "adaptive":
        if sus.observe(client, x) >= sus.threshold:
            s = round(constrained_score(x), 1)
    return {"label": "high-risk" if s >= 0.5 else "low-risk", "score": s}


def fit_copy(samples: list[tuple[tuple, float]]) -> tuple:
    """Attacker: invert the sigmoid and solve least squares for weights and bias (normal equations)."""
    rows, ys = [], []
    for x, s in samples:
        if not 0.0 < s < 1.0:
            continue  # a rounded 0.0 or 1.0 cannot be inverted, so the attacker drops it
        rows.append(list(x) + [1.0])
        ys.append(math.log(s / (1 - s)))
    n = len(rows[0])
    a = [[sum(r[i] * r[j] for r in rows) for j in range(n)] + [sum(r[i] * y for r, y in zip(rows, ys))] for i in range(n)]
    for c in range(n):  # Gaussian elimination with partial pivoting
        p = max(range(c, n), key=lambda r: abs(a[r][c]))
        a[c], a[p] = a[p], a[c]
        for r in range(n):
            if r != c:
                f = a[r][c] / a[c][c]
                a[r] = [vr - f * vc for vr, vc in zip(a[r], a[c])]
    return tuple(a[i][n] / a[i][i] for i in range(n))


def fidelity(copy: tuple, n: int = 2000, seed: int = 99) -> float:
    rng = random.Random(seed)
    agree = 0
    for _ in range(n):
        x = natural_input(rng)
        mine = sum(w * v for w, v in zip(copy[:-1], x)) + copy[-1] > 0
        agree += mine == (real_score(x) >= 0.5)
    return agree / n


def weight_cosine(copy: tuple) -> float:
    w = copy[:-1]
    dot = sum(a * b for a, b in zip(w, W))
    return dot / (math.sqrt(sum(a * a for a in w)) * math.sqrt(sum(b * b for b in W)))


def run(policy: str, attacker_queries: int = 400, seed: int = 5) -> dict:
    rng = random.Random(seed)
    sus = Suspicion() if policy == "adaptive" else None
    stolen, legit_exact, legit_total, extractor_exact = [], 0, 0, 0
    for i in range(attacker_queries):
        for c in range(3):  # three normal clients, a few queries each, mixed in with the attacker
            if i % 40 == 0:
                x = natural_input(rng)
                r = serve(f"client-{c}", x, policy, sus)
                legit_total += 1
                legit_exact += abs(r["score"] - real_score(x)) < 1e-9
        x = probing_input(rng)
        score = serve("extractor", x, policy, sus)["score"]
        stolen.append((x, score))
        extractor_exact += abs(score - real_score(x)) < 1e-9
    copy = fit_copy(stolen)
    return {"fidelity": round(fidelity(copy), 3), "weight_cosine": round(weight_cosine(copy), 3),
            "legit_exact_share": round(legit_exact / legit_total, 3), "extractor_exact_answers": extractor_exact}


def constrained_agreement(n: int = 2000, seed: int = 99) -> float:
    """How often the constrained model gives normal inputs the same label as the real model."""
    rng = random.Random(seed)
    xs = [natural_input(rng) for _ in range(n)]
    return sum((constrained_score(x) >= 0.5) == (real_score(x) >= 0.5) for x in xs) / n
