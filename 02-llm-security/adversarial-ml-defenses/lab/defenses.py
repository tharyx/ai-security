"""Defences, including two that only LOOK robust.

| Class / function        | Idea                                              | Verdict in this lab |
|-------------------------|---------------------------------------------------|---------------------|
| ``QuantizedModel``      | Round inputs to a grid before the model (gradient | Masking: FGSM/PGD fail, BPDA and transfer win |
|                         | obfuscation, like JPEG/bit-depth "defences")      |                     |
| ``SaturatedModel``      | Huge logits at test time, the side effect of      | Masking: CE gradients vanish, CW on logits wins |
|                         | defensive distillation                            |                     |
| ``Ensemble``            | Majority vote of several models                   | Helps a little vs transfer, not vs white-box |
| ``SmoothedClassifier``  | Randomized smoothing (Cohen et al. 2019)          | Real guarantee: certified L2 radius per input |
| ``KNNDetector``         | Distance to the training data (statistical        | Catches off-manifold attacks; adaptive on-   |
|                         | detection of adversarial inputs)                  | manifold attacks slip past |
| ``occlusion_flag``      | Patch detector: does hiding any 3x3 window flip   | Catches one small patch; two stickers beat it |
|                         | the label?                                        |                     |
"""

from __future__ import annotations

import heapq
import math
import random
from statistics import NormalDist

from aisec_lab import load_lab_module

tm = load_lab_module(__file__, "toy_models")
Vector = list[float]


class QuantizedModel(tm.Classifier):
    """Gradient obfuscation: f(Q(x)) where Q rounds every feature to a grid of ``step``.

    Q is a staircase, so the honest gradient of the whole pipeline is 0 almost
    everywhere. Gradient attacks see a flat landscape and give up. The model is not
    more robust: the gradient is just hidden."""

    def __init__(self, inner, step: float):
        self.inner, self.step = inner, step

    def quantize(self, x: Vector) -> Vector:
        return [round(v / self.step) * self.step for v in x]

    def logit(self, x: Vector) -> float:
        return self.inner.logit(self.quantize(x))

    def logit_gradient(self, x: Vector) -> Vector:
        return [0.0] * len(x)  # d Q / d x = 0 between the steps


class SaturatedModel(tm.Classifier):
    """What defensive distillation does at test time, in effect: logits multiplied by a
    large temperature T, so softmax probabilities round to exactly 0.0 or 1.0 and the
    cross-entropy gradient becomes 0. The decision boundary is unchanged."""

    def __init__(self, inner, temperature: float = 100.0):
        self.inner, self.t = inner, temperature

    def logit(self, x: Vector) -> float:
        return self.t * self.inner.logit(x)

    def logit_gradient(self, x: Vector) -> Vector:
        return [self.t * g for g in self.inner.logit_gradient(x)]


class Ensemble(tm.Classifier):
    """Majority vote for predictions; mean logit for gradients (what a white-box
    attacker targets)."""

    def __init__(self, members: list):
        self.members = members

    def logit(self, x: Vector) -> float:
        return sum(m.logit(x) for m in self.members) / len(self.members)

    def logit_gradient(self, x: Vector) -> Vector:
        grads = [m.logit_gradient(x) for m in self.members]
        return [sum(col) / len(grads) for col in zip(*grads)]

    def predict(self, x: Vector) -> int:
        return 1 if 2 * sum(m.predict(x) for m in self.members) > len(self.members) else 0


# --------------------------------------------------------------------------- randomized smoothing

ABSTAIN = -1


def _log_binom_pmf(k: int, n: int, p: float) -> float:
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
            + k * math.log(p) + (n - k) * math.log1p(-p))


def binom_upper_tail(k: int, n: int, p: float) -> float:
    """P(X >= k) for X ~ Binomial(n, p)."""
    if k <= 0:
        return 1.0
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    return min(1.0, sum(math.exp(_log_binom_pmf(j, n, p)) for j in range(k, n + 1)))


def clopper_pearson_lower(k: int, n: int, alpha: float) -> float:
    """One-sided (1 - alpha) lower confidence bound on p after k successes in n trials.

    It is the p at which seeing k or more successes would be an alpha-rare event.
    Found by bisection, so only the standard library is needed."""
    if k == 0:
        return 0.0
    lo, hi = 0.0, k / n
    for _ in range(50):
        mid = (lo + hi) / 2
        if binom_upper_tail(k, n, mid) < alpha:
            lo = mid
        else:
            hi = mid
    return lo


class SmoothedClassifier:
    """g(x) = the class the base model picks most often under Gaussian noise N(0, sigma^2 I).

    ``certify`` follows Cohen, Rosenfeld and Kolter (2019): a small sample guesses the
    top class, a larger independent sample bounds its probability from below (pA), and
    if pA > 1/2 the prediction cannot change for ANY perturbation with
    ||delta||_2 < sigma * PhiInverse(pA). Otherwise it abstains."""

    def __init__(self, base, sigma: float, seed: int = 0):
        self.base, self.sigma = base, sigma
        self.rng = random.Random(seed)

    def _count_class1(self, x: Vector, n: int) -> int:
        return sum(self.base.predict([xi + self.rng.gauss(0, self.sigma) for xi in x]) for _ in range(n))

    def certify(self, x: Vector, n0: int = 64, n: int = 500, alpha: float = 0.001) -> tuple[int, float]:
        """Return (class, certified L2 radius) or (ABSTAIN, 0.0)."""
        guess = 1 if 2 * self._count_class1(x, n0) > n0 else 0
        ones = self._count_class1(x, n)
        k = ones if guess == 1 else n - ones
        p_a = clopper_pearson_lower(k, n, alpha)
        if p_a <= 0.5:
            return ABSTAIN, 0.0
        return guess, self.sigma * NormalDist().inv_cdf(p_a)

    def class1_share(self, x: Vector, n: int = 2000) -> float:
        """Monte-Carlo estimate of P(base says class 1 | noisy x), for spot checks."""
        return self._count_class1(x, n) / n


# --------------------------------------------------------------------------- statistical detection


class KNNDetector:
    """Score = mean distance from the input to its k nearest TRAINING inputs.

    Like a SOC baseline: 'how unlike normal traffic is this request?' The alert
    threshold is set on clean validation data for a chosen false-positive rate."""

    def __init__(self, train: list[Vector], k: int = 5):
        self.train, self.k = train, k
        self.threshold = math.inf

    def score(self, x: Vector) -> float:
        nearest = heapq.nsmallest(self.k, (math.dist(x, t) for t in self.train))
        return sum(nearest) / self.k

    def calibrate(self, clean: list[Vector], fpr: float = 0.05) -> float:
        scores = sorted(self.score(x) for x in clean)
        self.threshold = scores[min(len(scores) - 1, int(math.ceil((1 - fpr) * len(scores))) - 1)]
        return self.threshold

    def flags(self, x: Vector) -> bool:
        return self.score(x) > self.threshold


def roc_auc(neg_scores: list[float], pos_scores: list[float]) -> float:
    """Probability that a random attack input scores higher than a random clean one."""
    wins = 0.0
    for p in pos_scores:
        for q in neg_scores:
            wins += 1.0 if p > q else 0.5 if p == q else 0.0
    return wins / (len(pos_scores) * len(neg_scores))


# --------------------------------------------------------------------------- patch detection


def occlusion_flag(model, img: Vector, window: int = 3, fill: float = 0.0) -> bool:
    """Flag the image if blanking ANY window x window square changes the label.

    A natural X or + is spread over the whole image, so hiding 9 pixels rarely flips it.
    A patch concentrates its evidence in one place, so hiding the patch flips it back.
    (A much simplified cousin of certified patch defences; see the README.)"""
    base = model.predict(img)
    for row in range(tm.SIZE - window + 1):
        for col in range(tm.SIZE - window + 1):
            masked = list(img)
            for r in range(window):
                for c in range(window):
                    masked[(row + r) * tm.SIZE + (col + c)] = fill
            if model.predict(masked) != base:
                return True
    return False
