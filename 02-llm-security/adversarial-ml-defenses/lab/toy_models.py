"""Tiny pure-Python models and FAKE datasets for the adversarial ML defenses lab.

Everything here is deliberately small so you can read every line:

- ``make_rings``: a FAKE 2-D dataset. Class 0 sits in an inner disk, class 1 in a ring
  around it, so the decision boundary is a curve (a straight line cannot separate it).
- ``MLP``: one hidden layer of tanh units, one logit out, trained with plain SGD.
- ``LogisticModel``: a linear model for any number of features.
- ``make_groups``: FAKE 10-feature data with a nonlinear (XOR-style) label.
- ``make_manifold``: FAKE 12-D data that really lives on a 2-D plane (for the detector).
- ``make_signs``: FAKE 8x8 "road sign" images (an X pattern vs a + pattern).

No numpy: lists of floats, ``math`` and ``random`` with fixed seeds.
"""

from __future__ import annotations

import math
import random

Vector = list[float]


def sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def sign(v: float) -> float:
    return 1.0 if v > 0 else (-1.0 if v < 0 else 0.0)


def l2(v: Vector) -> float:
    return math.sqrt(sum(a * a for a in v))


def linf(v: Vector) -> float:
    return max(abs(a) for a in v)


# --------------------------------------------------------------------------- datasets


def make_rings(n: int, seed: int) -> tuple[list[Vector], list[int]]:
    """FAKE 2-D data: class 0 = disk of radius 1.0, class 1 = ring from 1.5 to 2.3."""
    rng = random.Random(seed)
    X, y = [], []
    for i in range(n):
        label = i % 2
        r = rng.uniform(0.0, 1.0) if label == 0 else rng.uniform(1.5, 2.3)
        t = rng.uniform(0.0, 2 * math.pi)
        X.append([r * math.cos(t), r * math.sin(t)])
        y.append(label)
    return X, y


def make_groups(n: int, seed: int, d: int = 10) -> tuple[list[Vector], list[int]]:
    """FAKE 10-feature data with a nonlinear label: class 1 when the sums of the first
    five and the last five features have the same sign (an XOR of two feature groups).
    Points too close to either boundary are skipped, so every class has a margin."""
    rng = random.Random(seed)
    X, y = [], []
    while len(X) < n:
        x = [rng.uniform(-1.0, 1.0) for _ in range(d)]
        a, b = sum(x[:d // 2]), sum(x[d // 2:])
        if min(abs(a), abs(b)) < 0.3:
            continue
        X.append(x)
        y.append(1 if a * b > 0 else 0)
    return X, y


def _plane(d: int, seed: int) -> tuple[Vector, Vector]:
    """Two fixed orthonormal directions in d-D space (Gram-Schmidt on random vectors)."""
    rng = random.Random(seed)
    u = [rng.gauss(0, 1) for _ in range(d)]
    u = [a / l2(u) for a in u]
    v = [rng.gauss(0, 1) for _ in range(d)]
    dot = sum(a * b for a, b in zip(u, v))
    v = [b - dot * a for a, b in zip(u, v)]
    v = [b / l2(v) for b in v]
    return u, v


MANIFOLD_D = 12
PLANE_U, PLANE_V = _plane(MANIFOLD_D, seed=42)


def make_manifold(n: int, seed: int, noise: float = 0.02) -> tuple[list[Vector], list[int]]:
    """FAKE 12-D data that really lives on a 2-D plane: x = a*U + b*V + tiny noise.

    Label = 1 when a > 0 (no gap at the boundary). Real data is often like this: many raw features, few real
    degrees of freedom. Adversarial perturbations usually leave the plane."""
    rng = random.Random(seed)
    X, y = [], []
    for i in range(n):
        a = rng.uniform(-1.5, 1.5)
        b = rng.uniform(-1.5, 1.5)
        X.append([a * u + b * v + rng.gauss(0, noise) for u, v in zip(PLANE_U, PLANE_V)])
        y.append(1 if a > 0 else 0)
    return X, y


def project_to_plane(v: Vector) -> Vector:
    """The part of v that lies inside the data plane."""
    cu = sum(a * b for a, b in zip(v, PLANE_U))
    cv = sum(a * b for a, b in zip(v, PLANE_V))
    return [cu * u + cv * w for u, w in zip(PLANE_U, PLANE_V)]


SIZE = 8


def _sign_template(label: int) -> list[float]:
    """Class 1 'stop' = an X (both diagonals); class 0 'yield' = a + (row 3 and column 3)."""
    img = [0.0] * (SIZE * SIZE)
    for r in range(SIZE):
        for c in range(SIZE):
            if label == 1 and (r == c or r + c == SIZE - 1):
                img[r * SIZE + c] = 1.0
            if label == 0 and (r == 3 or c == 3):
                img[r * SIZE + c] = 1.0
    return img


def make_signs(n: int, seed: int) -> tuple[list[Vector], list[int]]:
    """FAKE 8x8 grey images in [0, 1]: a template, dimmed at random, plus pixel noise."""
    rng = random.Random(seed)
    X, y = [], []
    for i in range(n):
        label = i % 2
        bright = rng.uniform(0.55, 0.9)
        img = [min(1.0, max(0.0, p * bright + rng.uniform(0.0, 0.3))) for p in _sign_template(label)]
        X.append(img)
        y.append(label)
    return X, y


def show(img: Vector) -> str:
    """ASCII art for an 8x8 image: '#' bright, '+' medium, '.' dark."""
    rows = []
    for r in range(SIZE):
        rows.append("".join("#" if p > 0.6 else "+" if p > 0.35 else "." for p in img[r * SIZE:(r + 1) * SIZE]))
    return "\n".join(rows)


# --------------------------------------------------------------------------- models


class Classifier:
    """Binary classifier interface used by every attack and defense in the lab.

    ``logit(x)`` > 0 means class 1. ``logit_gradient(x)`` is d logit / d x.
    """

    def logit(self, x: Vector) -> float:
        raise NotImplementedError

    def logit_gradient(self, x: Vector) -> Vector:
        raise NotImplementedError

    def prob(self, x: Vector) -> float:
        return sigmoid(self.logit(x))

    def predict(self, x: Vector) -> int:
        return 1 if self.logit(x) > 0 else 0

    def loss_gradient(self, x: Vector, y: int) -> Vector:
        """Gradient of the cross-entropy loss -log p(y|x), computed the way a naive
        autograd does it: from the probability of the true class. If that probability
        has rounded to exactly 1.0, the gradient is exactly zero."""
        p1 = self.prob(x)
        p_true = p1 if y == 1 else 1.0 - p1
        g = self.logit_gradient(x)
        s = 1.0 if y == 1 else -1.0  # d z_true / d z
        return [-(1.0 - p_true) * s * gi for gi in g]

    def accuracy(self, X: list[Vector], y: list[int]) -> float:
        return sum(self.predict(x) == t for x, t in zip(X, y)) / len(y)


class MLP(Classifier):
    """d inputs -> h tanh units -> 1 logit."""

    def __init__(self, d: int, h: int, seed: int):
        rng = random.Random(seed)
        self.d, self.h = d, h
        self.W1 = [[rng.gauss(0, 1.0) for _ in range(d)] for _ in range(h)]
        self.b1 = [rng.gauss(0, 0.5) for _ in range(h)]
        self.w2 = [rng.gauss(0, 0.5) for _ in range(h)]
        self.b2 = 0.0

    def hidden(self, x: Vector) -> Vector:
        return [math.tanh(sum(w * xi for w, xi in zip(row, x)) + b) for row, b in zip(self.W1, self.b1)]

    def logit(self, x: Vector) -> float:
        return sum(w * a for w, a in zip(self.w2, self.hidden(x))) + self.b2

    def logit_gradient(self, x: Vector) -> Vector:
        a = self.hidden(x)
        g = [0.0] * self.d
        for j in range(self.h):
            k = self.w2[j] * (1.0 - a[j] * a[j])
            for i in range(self.d):
                g[i] += k * self.W1[j][i]
        return g

    def fit(self, X: list[Vector], y: list[int], epochs: int, lr: float, seed: int,
            augment_sigma: float = 0.0) -> "MLP":
        """Plain SGD on cross-entropy. ``augment_sigma`` adds Gaussian noise to each
        training input (what Cohen et al. recommend for a smoothing base model)."""
        rng = random.Random(seed)
        idx = list(range(len(X)))
        for _ in range(epochs):
            rng.shuffle(idx)
            for i in idx:
                x = X[i]
                if augment_sigma:
                    x = [xi + rng.gauss(0, augment_sigma) for xi in x]
                a = self.hidden(x)
                z = sum(w * aj for w, aj in zip(self.w2, a)) + self.b2
                err = sigmoid(z) - y[i]  # d loss / d z
                for j in range(self.h):
                    step = lr * err * self.w2[j] * (1.0 - a[j] * a[j])  # lr * d loss / d pre-activation
                    self.w2[j] -= lr * err * a[j]
                    self.W1[j] = [w - step * xk for w, xk in zip(self.W1[j], x)]
                    self.b1[j] -= step
                self.b2 -= lr * err
        return self


class LogisticModel(Classifier):
    def __init__(self, d: int):
        self.w = [0.0] * d
        self.b = 0.0

    def logit(self, x: Vector) -> float:
        return sum(w * xi for w, xi in zip(self.w, x)) + self.b

    def logit_gradient(self, x: Vector) -> Vector:
        return list(self.w)

    def fit(self, X: list[Vector], y: list[int], epochs: int, lr: float, seed: int,
            l2_reg: float = 0.0) -> "LogisticModel":
        rng = random.Random(seed)
        idx = list(range(len(X)))
        for _ in range(epochs):
            rng.shuffle(idx)
            for i in idx:
                err = sigmoid(self.logit(X[i])) - y[i]
                self.w = [w - lr * (err * xi + l2_reg * w) for w, xi in zip(self.w, X[i])]
                self.b -= lr * err
        return self


# 3x3 line detectors, like the first layer of a CNN (fixed here, so only the head trains).
_DIAG = [1.0, -0.5, -0.5, -0.5, 1.0, -0.5, -0.5, -0.5, 1.0]
_ANTI = [-0.5, -0.5, 1.0, -0.5, 1.0, -0.5, 1.0, -0.5, -0.5]
_VERT = [-0.5, 1.0, -0.5, -0.5, 1.0, -0.5, -0.5, 1.0, -0.5]
_HORZ = [-0.5, -0.5, -0.5, 1.0, 1.0, 1.0, -0.5, -0.5, -0.5]
KERNELS = {"diagonal": (_DIAG, _ANTI), "bar": (_VERT, _HORZ)}


class TinyCNN(Classifier):
    """8x8 image -> 3x3 line detectors at every position -> ReLU -> GLOBAL MAX POOL ->
    two features (strongest diagonal, strongest bar) -> logistic head.

    Global max pooling is the realistic weakness: the strongest local evidence ANYWHERE
    in the picture wins, so one small, very clean sticker can outvote the whole sign."""

    def __init__(self):
        self.head = LogisticModel(2)

    @staticmethod
    def _best(img: Vector, kernels) -> tuple[float, list[float], int, int]:
        best = (0.0, kernels[0], 0, 0)  # ReLU: a response below 0 counts as 0
        for kern in kernels:
            for row in range(SIZE - 2):
                for col in range(SIZE - 2):
                    v = sum(kern[r * 3 + c] * img[(row + r) * SIZE + col + c] for r in range(3) for c in range(3))
                    if v > best[0]:
                        best = (v, kern, row, col)
        return best

    def features(self, img: Vector) -> Vector:
        return [self._best(img, KERNELS["diagonal"])[0], self._best(img, KERNELS["bar"])[0]]

    def logit(self, x: Vector) -> float:
        return self.head.logit(self.features(x))

    def logit_gradient(self, x: Vector) -> Vector:
        g = [0.0] * (SIZE * SIZE)
        for w, name in zip(self.head.w, ("diagonal", "bar")):
            v, kern, row, col = self._best(x, KERNELS[name])
            if v <= 0:
                continue  # ReLU off: no gradient
            for r in range(3):
                for c in range(3):
                    g[(row + r) * SIZE + col + c] += w * kern[r * 3 + c]
        return g

    def fit(self, X: list[Vector], y: list[int], epochs: int, lr: float, seed: int) -> "TinyCNN":
        self.head.fit([self.features(x) for x in X], y, epochs, lr, seed)
        return self
