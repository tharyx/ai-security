"""The six experiments of the lab, as functions that return numbers.

``demo.py`` prints them; ``test_adv_ml_defenses.py`` asserts them. Each result is
cached, so a test run trains and attacks everything only once.
"""

from __future__ import annotations

import math
import statistics
from functools import lru_cache

from aisec_lab import load_lab_module

sc = load_lab_module(__file__, "scenario")
tm, at, df = sc.tm, sc.at, sc.df


def _l2_change(a, b) -> float:
    return math.dist(a, b)


@lru_cache(maxsize=None)
def part_a_attacks() -> dict:
    """FGSM vs PGD at the same L-infinity budget, and CW's minimal L2 change."""
    X, y, Xt, yt, target = sc.groups()
    pts = sc.correct(target, Xt, yt)
    rows = {}
    for eps in (0.1, 0.2, 0.3):
        rows[eps] = (at.attack_success(target, pts, lambda m, x, t: at.fgsm(m, x, t, eps)),
                     at.attack_success(target, pts, lambda m, x, t: at.pgd(m, x, t, eps)))
    sub = pts[:40]
    cw, pgd_norms, cw_norms, fgsm_norms = [], [], [], []
    for x, t in sub:
        c = at.cw_l2(target, x, t)
        p = at.pgd(target, x, t, 0.3)
        f = at.fgsm(target, x, t, 0.3)
        cw.append(c is not None and target.predict(c) != t)
        if c is not None and target.predict(c) != t and target.predict(p) != t:
            cw_norms.append(_l2_change(c, x))
            pgd_norms.append(_l2_change(p, x))
        if target.predict(f) != t:
            fgsm_norms.append(_l2_change(f, x))
    return {
        "clean_acc": target.accuracy(Xt, yt),
        "rows": rows,
        "cw_success": sum(cw) / len(cw),
        "paired": len(cw_norms),
        "cw_smaller": sum(c < p for c, p in zip(cw_norms, pgd_norms)),
        "cw_median_l2": statistics.median(cw_norms),
        "pgd_median_l2": statistics.median(pgd_norms),
        "fgsm_median_l2": statistics.median(fgsm_norms),
    }


@lru_cache(maxsize=None)
def part_b_masking() -> dict:
    """Two defences that hide the gradient, and the attacks that ignore the hiding."""
    X, y, Xt, yt, target = sc.groups()
    eps = sc.EPS
    q = df.QuantizedModel(target, sc.QUANT_STEP)
    qp = sc.correct(q, Xt, yt)
    sat = df.SaturatedModel(target, temperature=100.0)
    sp = sc.correct(sat, Xt, yt)
    zero_grads = sum(all(g == 0.0 for g in sat.loss_gradient(x, t)) for x, t in sp) / len(sp)
    return {
        "quant": {
            "clean_acc": q.accuracy(Xt, yt),
            "fgsm": at.attack_success(q, qp, lambda m, x, t: at.fgsm(m, x, t, eps)),
            "pgd": at.attack_success(q, qp, lambda m, x, t: at.pgd(m, x, t, eps)),
            "bpda": at.attack_success(q, qp, lambda m, x, t: at.pgd(at.BPDAView(m), x, t, eps)),
            "transfer": at.transfer(sc.surrogates()["masked"], q, qp, eps),
        },
        "saturated": {
            "clean_acc": sat.accuracy(Xt, yt),
            "zero_gradient_share": zero_grads,
            "fgsm": at.attack_success(sat, sp, lambda m, x, t: at.fgsm(m, x, t, eps)),
            "pgd_ce": at.attack_success(sat, sp, lambda m, x, t: at.pgd(m, x, t, eps)),
            "pgd_margin": at.attack_success(sat, sp, lambda m, x, t: at.pgd(m, x, t, eps, loss="margin")),
            "cw": at.attack_success(sat, sp[:40], lambda m, x, t: at.cw_l2(m, x, t)),
        },
        "plain_pgd": at.attack_success(target, sc.correct(target, Xt, yt), lambda m, x, t: at.pgd(m, x, t, eps)),
    }


RADII = (0.0, 0.25, 0.5, 0.75, 1.0)


@lru_cache(maxsize=None)
def part_c_smoothing() -> dict:
    """Randomized smoothing on the 2-D rings: certified accuracy at each radius."""
    X, y, Xt, yt, bases = sc.rings()
    out = {}
    for sigma, base in bases.items():
        g = df.SmoothedClassifier(base, sigma, seed=5)
        res = [(g.certify(x), x, t) for x, t in zip(Xt, yt)]
        certified = {r: sum(c == t and rad >= r for (c, rad), _, t in res) / len(res) for r in RADII}
        # Soundness checks: (1) never certify more room than there is to the other class;
        # (2) move 90% of the radius straight towards the other class and re-estimate.
        overclaims, spot, flips = 0, 0, 0
        for (c, rad), x, t in res:
            if c != t:
                continue
            nearest_other = min(_l2_change(x, o) for o, lo in zip(X, y) if lo != t)
            overclaims += rad >= nearest_other
            if rad > 0.05:
                r0 = tm.l2(x) or 1e-9
                direction = [a / r0 for a in x] if t == 0 else [-a / r0 for a in x]
                moved = [a + 0.9 * rad * d for a, d in zip(x, direction)]
                spot += 1
                flips += (g.class1_share(moved, 500) > 0.5) != (t == 1)
        out[sigma] = {
            "base_acc": base.accuracy(Xt, yt),
            "certified": certified,
            "abstain": sum(c == df.ABSTAIN for (c, _), _, _ in res),
            "wrong": sum(c not in (df.ABSTAIN, t) for (c, _), _, t in res),
            "max_radius": max(rad for (_, rad), _, _ in res),
            "overclaims": overclaims,
            "spot_checks": spot,
            "spot_flips": flips,
        }
    return out


@lru_cache(maxsize=None)
def part_d_ensemble() -> dict:
    """Single model vs a 5-model majority vote, each attacked through its own stolen copy."""
    X, y, Xt, yt, target = sc.groups()
    ens = sc.ensemble()
    sur = sc.surrogates()
    both = [(x, t) for x, t in zip(Xt, yt) if target.predict(x) == t and ens.predict(x) == t]
    rows = {}
    for eps in (0.1, 0.2):
        rows[eps] = {
            "single_transfer": at.transfer(sur["single"], target, both, eps),
            "ensemble_transfer": at.transfer(sur["ensemble"], ens, both, eps),
            "ensemble_whitebox": at.attack_success(ens, both, lambda m, x, t: at.pgd(m, x, t, eps, loss="margin")),
        }
    return {
        "single_acc": target.accuracy(Xt, yt),
        "ensemble_acc": ens.accuracy(Xt, yt),
        "member_accs": [m.accuracy(Xt, yt) for m in ens.members],
        "rows": rows,
    }


@lru_cache(maxsize=None)
def part_e_detector(eps: float = 0.3) -> dict:
    """kNN distance-to-training-data detector vs a naive and an adaptive attacker."""
    X, y, Xt, yt, model, det = sc.manifold()
    pts = sc.correct(model, Xt, yt)
    clean_scores = [det.score(x) for x in Xt]

    def measure(attack) -> dict:
        adv = [attack(x, t) for x, t in pts]
        hits = [a for a, (_, t) in zip(adv, pts) if model.predict(a) != t]
        scores = [det.score(a) for a in hits]
        return {
            "success": len(hits) / len(pts),
            "tpr": sum(s > det.threshold for s in scores) / max(1, len(hits)),
            "auc": df.roc_auc(clean_scores, scores) if scores else 0.5,
        }

    return {
        "clean_acc": model.accuracy(Xt, yt),
        "threshold": det.threshold,
        "fpr": sum(s > det.threshold for s in clean_scores) / len(clean_scores),
        "naive": measure(lambda x, t: at.pgd(model, x, t, eps, loss="margin")),
        "adaptive": measure(lambda x, t: at.detector_aware_pgd(model, det, x, t, eps)),
    }


PATCH_POSITIONS = [(0, 0), (0, 1), (1, 0), (1, 1)]  # top-left corner, small shifts
UNSEEN_POSITION = (0, 2)


@lru_cache(maxsize=None)
def part_f_patch() -> dict:
    """A universal 3x3 sticker that turns 'stop' into 'yield', and an occlusion check."""
    X, y, Xt, yt, model = sc.signs()
    train_stops = [x for x, t in zip(X, y) if t == 1][:20]
    test_stops = [x for x, t in zip(Xt, yt) if t == 1 and model.predict(x) == 1]
    patch = at.universal_patch(model, train_stops, target=0, positions=PATCH_POSITIONS, steps=15)
    noise_patch = [((i * 37) % 11) / 10 for i in range(at.PATCH * at.PATCH)]  # a "random sticker"

    def flip_rate(p, pos):
        return sum(model.predict(at.apply_patch(x, p, *pos)) == 0 for x in test_stops) / len(test_stops)

    per_position = {pos: flip_rate(patch, pos) for pos in PATCH_POSITIONS + [UNSEEN_POSITION]}
    patched = [at.apply_patch(x, patch, 0, 0) for x in test_stops[:25]]
    fooled = [p for p in patched if model.predict(p) == 0]
    return {
        "clean_acc": model.accuracy(Xt, yt),
        "patch": patch,
        "example_before": test_stops[0],
        "example_after": at.apply_patch(test_stops[0], patch, 0, 0),
        "per_position": per_position,
        "noise_flip": flip_rate(noise_patch, (0, 0)),
        "clean_flagged": sum(df.occlusion_flag(model, x) for x in Xt[:40]) / 40,
        "patched_flagged": sum(df.occlusion_flag(model, p) for p in fooled) / max(1, len(fooled)),
    }
