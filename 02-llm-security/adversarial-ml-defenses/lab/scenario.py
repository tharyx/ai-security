"""Builds (and caches once per process) every FAKE dataset and toy model the lab uses.

Seeds are fixed, so the demo and the tests see exactly the same numbers.
"""

from __future__ import annotations

from functools import lru_cache

from aisec_lab import load_lab_module

tm = load_lab_module(__file__, "toy_models")
at = load_lab_module(__file__, "attacks")
df = load_lab_module(__file__, "defenses")

EPS = 0.2          # L-infinity budget for the 10-feature parts (features live in [-1, 1])
QUANT_STEP = 0.25  # grid of the gradient-masking "defence"


def correct(model, X, y):
    return [(x, t) for x, t in zip(X, y) if model.predict(x) == t]


@lru_cache(maxsize=None)
def groups():
    """Part A-B data: 10 FAKE features, nonlinear label; the deployed target model."""
    X, y = tm.make_groups(300, seed=1)
    Xt, yt = tm.make_groups(200, seed=2)
    target = tm.MLP(10, 12, seed=3).fit(X, y, epochs=50, lr=0.05, seed=4)
    return X, y, Xt, yt, target


@lru_cache(maxsize=None)
def ensemble():
    """Part D: the target plus four models trained on fresh samples with other sizes."""
    _, _, _, _, target = groups()
    members = [target]
    for k, h in ((1, 8), (2, 16), (3, 10), (4, 14)):
        Xk, yk = tm.make_groups(300, seed=100 + k)
        members.append(tm.MLP(10, h, seed=k).fit(Xk, yk, epochs=50, lr=0.05, seed=k + 1))
    return df.Ensemble(members)


@lru_cache(maxsize=None)
def surrogates():
    """The attacker's copies: 400 label-only queries to each deployed system."""
    _, _, _, _, target = groups()
    masked = df.QuantizedModel(target, QUANT_STEP)
    return {
        "single": at.train_surrogate(target, 10, 400, seed=77),
        "ensemble": at.train_surrogate(ensemble(), 10, 400, seed=77),
        "masked": at.train_surrogate(masked, 10, 400, seed=77),
    }


@lru_cache(maxsize=None)
def rings():
    """Part C: 2-D rings and a base model trained with Gaussian noise augmentation."""
    X, y = tm.make_rings(240, seed=1)
    Xt, yt = tm.make_rings(60, seed=2)
    bases = {
        sigma: tm.MLP(2, 8, seed=3).fit(X, y, epochs=60, lr=0.05, seed=4, augment_sigma=sigma)
        for sigma in (0.25, 0.5)
    }
    return X, y, Xt, yt, bases


@lru_cache(maxsize=None)
def manifold():
    """Part E: 12-D data on a 2-D plane, a linear model and a kNN detector."""
    X, y = tm.make_manifold(300, seed=1)
    Xv, _ = tm.make_manifold(100, seed=2)   # clean validation: sets the alert threshold
    Xt, yt = tm.make_manifold(100, seed=3)  # clean test: measures false positives
    model = tm.LogisticModel(tm.MANIFOLD_D).fit(X, y, epochs=40, lr=0.1, seed=4)
    det = df.KNNDetector(X, k=5)
    det.calibrate(Xv, fpr=0.05)
    return X, y, Xt, yt, model, det


@lru_cache(maxsize=None)
def signs():
    """Part F: FAKE 8x8 'stop' (X) and 'yield' (+) images and a tiny CNN-style classifier."""
    X, y = tm.make_signs(200, seed=1)
    Xt, yt = tm.make_signs(100, seed=2)
    model = tm.TinyCNN().fit(X, y, epochs=40, lr=0.1, seed=3)
    return X, y, Xt, yt, model
