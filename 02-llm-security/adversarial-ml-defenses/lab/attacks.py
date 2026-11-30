"""Attacks beyond FGSM, run ONLY against the lab's own toy models.

- ``fgsm``: one step of size eps in the direction of the loss gradient's sign (the
  baseline you met in cheat-sheets/labs/evasion-and-adversarial-training).
- ``pgd``: many small FGSM-style steps, each projected back into the eps-ball
  (Madry et al. 2018). The standard "strong first-order" attack.
- ``cw_l2``: a Carlini-Wagner-style attack: optimise for the SMALLEST L2 change that
  crosses the boundary with a margin, working on logits, not probabilities.
- ``train_surrogate`` + ``transfer``: black-box: copy the model through label queries,
  attack the copy, send the result to the real model.
- ``BPDAView``: Backward Pass Differentiable Approximation (Athalye et al. 2018): use
  the real model forwards, but pretend a non-differentiable step is the identity
  backwards.
- ``universal_patch``: one small "sticker" that flips many images, optimised over
  several positions (a simple form of Expectation Over Transformation).
"""

from __future__ import annotations

import random

from aisec_lab import load_lab_module

tm = load_lab_module(__file__, "toy_models")
Vector = list[float]


def _clip(v: float, lo: float, hi: float) -> float:
    return lo if v < lo else hi if v > hi else v


def fgsm(model, x: Vector, y: int, eps: float) -> Vector:
    """x' = x + eps * sign(d loss / d x). One step, one linear guess."""
    g = model.loss_gradient(x, y)
    return [xi + eps * tm.sign(gi) for xi, gi in zip(x, g)]


def pgd(model, x: Vector, y: int, eps: float, steps: int = 20, loss: str = "ce",
        stop_early: bool = True) -> Vector:
    """L-infinity PGD.

    ``loss="ce"`` follows the cross-entropy gradient (what most tools do by default);
    ``loss="margin"`` follows the logit directly (the Carlini-Wagner lesson: attack the
    logits, not the saturated probabilities). ``stop_early`` returns the first iterate
    that fools the model; transfer attacks set it to False on purpose to overshoot.
    """
    alpha = 2.5 * eps / steps
    xa = list(x)
    for _ in range(steps):
        if loss == "ce":
            g = model.loss_gradient(xa, y)
        else:
            s = -1.0 if y == 1 else 1.0  # push the logit towards the other class
            g = [s * gi for gi in model.logit_gradient(xa)]
        xa = [_clip(xi + alpha * tm.sign(gi), x0 - eps, x0 + eps) for xi, gi, x0 in zip(xa, g, x)]
        if stop_early and model.predict(xa) != y:
            return xa
    return xa


def cw_l2(model, x: Vector, y: int, kappa: float = 0.1, steps: int = 60, lr: float = 0.02,
          c_values: tuple[float, ...] = (0.5, 2.0, 8.0, 32.0)) -> Vector | None:
    """Minimise ||delta||^2 + c * max(margin + kappa, 0) by gradient descent.

    ``margin`` is the logit pushed towards the true class (z for class 1, -z for class 0),
    so the attack wants it below -kappa. For each c we keep the smallest successful delta,
    and we stop at the first (smallest) c that succeeds: the real CW attack binary-
    searches c the same way. Returns None if no c succeeds.
    """
    s = 1.0 if y == 1 else -1.0
    for c in c_values:
        delta = [0.0] * len(x)
        best = None
        for _ in range(steps):
            xa = [a + d for a, d in zip(x, delta)]
            margin = s * model.logit(xa)
            if margin < -kappa:
                if best is None or tm.l2(delta) < tm.l2(best):
                    best = list(delta)
            gz = model.logit_gradient(xa) if margin + kappa > 0 else [0.0] * len(x)
            delta = [d - lr * (2 * d + c * s * g) for d, g in zip(delta, gz)]
        if best is not None:
            return [a + d for a, d in zip(x, best)]
    return None


def attack_success(model, points: list[tuple[Vector, int]], attack) -> float:
    """Share of correctly classified points that the attack flips."""
    hits = 0
    for x, y in points:
        adv = attack(model, x, y)
        hits += adv is not None and model.predict(adv) != y
    return hits / len(points)


# --------------------------------------------------------------------------- black-box


def train_surrogate(oracle, d: int, n_queries: int, seed: int, low: float = -1.0,
                    high: float = 1.0, hidden: int = 12):
    """Ask the deployed model for LABELS on random inputs, then train our own copy."""
    rng = random.Random(seed)
    Q = [[rng.uniform(low, high) for _ in range(d)] for _ in range(n_queries)]
    labels = [oracle.predict(q) for q in Q]
    return tm.MLP(d, hidden, seed=seed + 1).fit(Q, labels, epochs=50, lr=0.05, seed=seed + 2)


def transfer(surrogate, victim, points: list[tuple[Vector, int]], eps: float) -> float:
    """Craft full-strength PGD on the surrogate (no early stop, so it overshoots), then
    count how often the victim is fooled. The victim's gradients are never used."""
    hits = 0
    for x, y in points:
        adv = pgd(surrogate, x, y, eps, steps=20, loss="margin", stop_early=False)
        hits += victim.predict(adv) != y
    return hits / len(points)


class BPDAView(tm.Classifier):
    """Forward: the real defended model. Backward: skip the non-differentiable step.

    For an input-quantisation defence f(Q(x)), the true gradient is zero almost
    everywhere. BPDA uses grad f evaluated at Q(x) instead, treating dQ/dx as 1."""

    def __init__(self, defended):
        self.defended = defended

    def logit(self, x: Vector) -> float:
        return self.defended.logit(x)

    def logit_gradient(self, x: Vector) -> Vector:
        return self.defended.inner.logit_gradient(self.defended.quantize(x))


def detector_aware_pgd(model, detector, x: Vector, y: int, eps: float, steps: int = 20) -> Vector:
    """An ADAPTIVE attacker who knows the kNN detector (Carlini and Wagner 2017 showed
    this beats most published detectors). After every PGD step, it shrinks the part of
    the change that leaves the data plane until the detector score is back under the
    alert threshold. It gives up some attack strength to stay quiet."""
    alpha = 2.5 * eps / steps
    s = -1.0 if y == 1 else 1.0
    xa = list(x)
    for _ in range(steps):
        g = model.logit_gradient(xa)
        xa = [_clip(xi + alpha * s * tm.sign(gi), x0 - eps, x0 + eps) for xi, gi, x0 in zip(xa, g, x)]
        delta = [a - b for a, b in zip(xa, x)]
        on = tm.project_to_plane(delta)
        off = [d - o for d, o in zip(delta, on)]
        scale = 1.0
        while scale > 0.01 and detector.score([b + o + scale * f for b, o, f in zip(x, on, off)]) > 0.9 * detector.threshold:
            scale *= 0.7
        xa = [_clip(b + o + scale * f, b - eps, b + eps) for b, o, f in zip(x, on, off)]
        if model.predict(xa) != y:
            return xa
    return xa


# --------------------------------------------------------------------------- adversarial patch

PATCH = 3  # a 3x3 sticker: 9 of 64 pixels


def apply_patch(img: Vector, patch: Vector, row: int, col: int) -> Vector:
    out = list(img)
    for r in range(PATCH):
        for c in range(PATCH):
            out[(row + r) * tm.SIZE + (col + c)] = patch[r * PATCH + c]
    return out


def universal_patch(model, images: list[Vector], target: int, positions: list[tuple[int, int]],
                    steps: int = 30, lr: float = 0.2) -> Vector:
    """Optimise ONE patch that pushes every image towards ``target`` at every position.

    Unlike FGSM/PGD, the change is not small: inside the patch any pixel value in [0, 1]
    is allowed. What is limited is WHERE it can go. Averaging over positions (and over
    many images) is what lets a printed sticker work in the physical world."""
    s = 1.0 if target == 1 else -1.0
    patch = [0.5] * (PATCH * PATCH)
    for _ in range(steps):
        grad = [0.0] * len(patch)
        for img in images:
            for row, col in positions:
                g = model.logit_gradient(apply_patch(img, patch, row, col))
                for r in range(PATCH):
                    for c in range(PATCH):
                        grad[r * PATCH + c] += g[(row + r) * tm.SIZE + (col + c)]
        patch = [_clip(p + lr * s * tm.sign(gp), 0.0, 1.0) for p, gp in zip(patch, grad)]
    return patch
