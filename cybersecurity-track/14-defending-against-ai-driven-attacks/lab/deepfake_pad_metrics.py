"""(e) APCER and BPCER for a toy presentation attack detector (PAD), and the trade-off.

Definitions (ISO/IEC 30107-3 style; check the standard for the exact wording):

- APCER (Attack Presentation Classification Error Rate): share of ATTACK presentations
  of one attack type ("PAI species": print, screen replay, mask) wrongly accepted as
  bona fide. It is computed per species, and the headline figure is the WORST species.
- BPCER (Bona fide Presentation Classification Error Rate): share of GENUINE users
  wrongly rejected as attacks.

A presentation is classified as an attack when its score >= threshold. Raising the
threshold lowers BPCER (fewer angry genuine customers) and raises APCER (more attacks
get through). No threshold makes both zero when the score distributions overlap.

The scores are FAKE numbers drawn from fixed seeds. Nothing here touches real images.
"""

from __future__ import annotations

import random

SPECIES = ("print", "screen_replay", "mask")


def _draw(rng: random.Random, n: int, mean: float, sd: float) -> list[float]:
    return [round(min(1.0, max(0.0, rng.gauss(mean, sd))), 3) for _ in range(n)]


def make_dataset(seed: int = 30107) -> tuple[list[float], dict[str, list[float]]]:
    """200 bona fide scores and 3 attack species. Masks are the hardest (closest to genuine)."""
    rng = random.Random(seed)
    bona = _draw(rng, 200, 0.25, 0.10)
    attacks = {
        "print": _draw(rng, 100, 0.80, 0.10),
        "screen_replay": _draw(rng, 100, 0.70, 0.12),
        "mask": _draw(rng, 60, 0.52, 0.12),
    }
    return bona, attacks


def apcer(attack_scores: dict[str, list[float]], threshold: float) -> dict[str, float]:
    """Per-species APCER: attacks scored BELOW the threshold are accepted as bona fide."""
    return {sp: sum(1 for x in xs if x < threshold) / len(xs) for sp, xs in attack_scores.items()}


def apcer_max(attack_scores: dict[str, list[float]], threshold: float) -> float:
    return max(apcer(attack_scores, threshold).values())


def apcer_average(attack_scores: dict[str, list[float]], threshold: float) -> float:
    """Shown only to prove why it misleads: it hides the worst species."""
    per = apcer(attack_scores, threshold)
    return sum(per.values()) / len(per)


def bpcer(bona_scores: list[float], threshold: float) -> float:
    """Genuine presentations scored AT OR ABOVE the threshold are rejected."""
    return sum(1 for x in bona_scores if x >= threshold) / len(bona_scores)


def curve(bona, attacks, thresholds=None) -> list[tuple[float, float, float]]:
    """(threshold, APCER of the worst species, BPCER) for each threshold."""
    thresholds = thresholds or [round(t / 20, 2) for t in range(1, 20)]
    return [(t, apcer_max(attacks, t), bpcer(bona, t)) for t in thresholds]


def bpcer_at_apcer(bona, attacks, target_apcer: float, step: float = 0.005) -> tuple[float, float]:
    """Highest threshold (most customer-friendly) whose worst-species APCER <= target.

    Returns (threshold, BPCER there). Reporting BPCER at a fixed APCER (for example 5%,
    sometimes written BPCER20) is a common way to compare PAD products.
    """
    best = (0.0, 1.0)
    t = 0.0
    while t <= 1.0 + 1e-9:
        if apcer_max(attacks, t) <= target_apcer:
            best = (round(t, 3), bpcer(bona, t))
        t += step
    return best
