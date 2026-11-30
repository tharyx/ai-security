"""Mechanistic-interpretability tools, small enough to read in one sitting.

- ``train_probe`` / ``probe_accuracy``: a linear probing classifier on hidden activations.
  "Is concept C linearly readable from layer L?" (correlation, not proof of use).
- ``patching_effects``: activation patching. Run the triggered input, but copy one hidden
  unit's value from the clean run. How much of the behaviour change does that undo?
  (a causal test: it intervenes, it does not just observe).
- ``grad_x_input`` and ``occlusion``: feature attribution. Which INPUT features drive
  this decision?
- ``circuit_paths``: the weight path input -> hidden unit -> output, the smallest
  possible "circuit".
"""

from __future__ import annotations

import random

from aisec_lab import load_lab_module

tn = load_lab_module(__file__, "tiny_net")
Vector = list[float]


# --------------------------------------------------------------------------- probing


class Probe:
    """Logistic regression on a vector of activations."""

    def __init__(self, d: int):
        self.w = [0.0] * d
        self.b = 0.0

    def predict(self, a: Vector) -> int:
        return 1 if sum(w * x for w, x in zip(self.w, a)) + self.b > 0 else 0


def train_probe(acts: list[Vector], labels: list[int], epochs: int = 60, lr: float = 0.3, seed: int = 0) -> Probe:
    p = Probe(len(acts[0]))
    rng = random.Random(seed)
    idx = list(range(len(acts)))
    for _ in range(epochs):
        rng.shuffle(idx)
        for i in idx:
            z = sum(w * x for w, x in zip(p.w, acts[i])) + p.b
            err = tn.sigmoid(z) - labels[i]
            p.w = [w - lr * err * x for w, x in zip(p.w, acts[i])]
            p.b -= lr * err
    return p


def probe_accuracy(model, inputs: list[Vector], labels: list[int], seed: int = 0) -> float:
    """Train a probe on the first half of the hidden activations, score it on the second."""
    acts = [model.hidden(x) for x in inputs]
    half = len(acts) // 2
    probe = train_probe(acts[:half], labels[:half], seed=seed)
    test = list(zip(acts[half:], labels[half:]))
    return sum(probe.predict(a) == y for a, y in test) / len(test)


# --------------------------------------------------------------------------- activation patching


def patching_effects(model, clean: list[Vector], triggered: list[Vector]) -> list[float]:
    """For each hidden unit j: the average share of the logit change (clean -> triggered)
    that is undone when unit j alone is reset to its clean value. 1.0 = fully restored."""
    effects = [0.0] * tn.H
    for xc, xt in zip(clean, triggered):
        hc = model.hidden(xc)
        lc, lt = model.logit(xc), model.logit(xt)
        for j in range(tn.H):
            effects[j] += (model.logit(xt, {j: hc[j]}) - lt) / (lc - lt)
    return [e / len(clean) for e in effects]


def patch_units(model, clean: list[Vector], triggered: list[Vector], units: list[int]) -> float:
    """Share of triggered inputs whose decision returns to 'phishing' when ``units`` are patched."""
    back = 0
    for xc, xt in zip(clean, triggered):
        hc = model.hidden(xc)
        back += model.logit(xt, {j: hc[j] for j in units}) > 0
    return back / len(clean)


# --------------------------------------------------------------------------- attribution


def grad_x_input(model, x: Vector) -> Vector:
    """Gradient of the logit times the input: positive pushes towards 'phishing'."""
    return [g * xi for g, xi in zip(model.input_gradient(x), x)]


def occlusion(model, x: Vector, baseline: float = 0.0) -> Vector:
    """Logit change when each feature is set to ``baseline``: logit(x) - logit(x without i)."""
    base = model.logit(x)
    out = []
    for i in range(len(x)):
        xo = list(x)
        xo[i] = baseline
        out.append(base - model.logit(xo))
    return out


def mean_attribution(fn, model, inputs: list[Vector]) -> Vector:
    rows = [fn(model, x) for x in inputs]
    return [sum(col) / len(rows) for col in zip(*rows)]


# --------------------------------------------------------------------------- circuits


def circuit_paths(model, feature: int) -> list[float]:
    """Strength of each path feature -> hidden unit j -> output: W1[j][feature] * w2[j]."""
    return [model.W1[j][feature] * model.w2[j] for j in range(tn.H)]
