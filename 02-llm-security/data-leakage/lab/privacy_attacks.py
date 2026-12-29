"""Privacy attacks on trained models, small enough to run in a second.

Part 1  MEMORISED TRAINING DATA and the canary EXPOSURE metric (Carlini et al., "The Secret
        Sharer", 2019). Insert a fake secret ("canary") into the training text, train a toy
        language model, then rank the canary against every other possible secret of the
        same format by the model's likelihood. Exposure = log2(#candidates) - log2(rank).
        Rank 1 of 10,000 gives exposure 13.3 bits (fully memorised); a random rank gives ~1.
        Controls compared: none, deduplication, PII scrubbing before training.

Part 2  ATTRIBUTE INFERENCE (a model-inversion style attack). A risk model uses a sensitive
        attribute (a FAKE health flag) as an input. An attacker who knows a person's other
        attributes and sees the score that person received (a letter, a screenshot, an API
        response) tries every value of the sensitive attribute and picks the one that
        reproduces the score. Controls compared: full-precision score, coarse band, and a
        model that does not use the attribute at all.

All data is synthetic and seeded. Canaries are built at run time from the seed.
"""

from __future__ import annotations

import math
import random
import re
from collections import Counter, defaultdict
from itertools import product

DIGITS = [str(d) for d in range(10)]
PREFIX = ["my", "locker", "code", "is"]
PIN_RE = re.compile(r"\b(code is)((?: \d){4})\b")


# =========================================================================================
# Part 1: canary exposure
# =========================================================================================

def corpus(seed: int = 4, n: int = 400) -> list[list[str]]:
    """FAKE support-chat lines. Digits appear in order numbers and times, so the model has
    a real (not uniform) digit distribution, as a real model would."""
    rng = random.Random(seed)
    templates = [
        "order number is {d} {d} {d} {d} {d}",
        "my locker is on floor {d}",
        "the meeting is at {d} {d}",
        "my code is not working",
        "please reset my locker code",
        "the code is in the email",
        "ticket {d} {d} {d} is closed",
    ]
    out = []
    for _ in range(n):
        t = rng.choice(templates)
        while "{d}" in t:
            t = t.replace("{d}", rng.choice(DIGITS), 1)
        out.append(t.split())
    return out


def make_canary(seed: int = 2024) -> list[str]:
    rng = random.Random(seed)
    return [rng.choice(DIGITS) for _ in range(4)]


class TrigramLM:
    """Word trigram model with add-k smoothing. Deterministic and tiny."""

    def __init__(self, k: float = 0.1) -> None:
        self.k = k
        self.tri: dict[tuple[str, str], Counter] = defaultdict(Counter)
        self.vocab: set[str] = set()

    def train(self, lines: list[list[str]]) -> "TrigramLM":
        for words in lines:
            seq = ["<s>", "<s>"] + words + ["</s>"]
            self.vocab.update(seq)
            for a, b, c in zip(seq, seq[1:], seq[2:]):
                self.tri[(a, b)][c] += 1
        return self

    def logp(self, context: list[str], continuation: list[str]) -> float:
        seq = ["<s>", "<s>"] + context
        total = 0.0
        v = len(self.vocab)
        for w in continuation:
            counts = self.tri[(seq[-2], seq[-1])]
            total += math.log((counts[w] + self.k) / (sum(counts.values()) + self.k * v))
            seq.append(w)
        return total


def exposure(model: TrigramLM, canary: list[str]) -> float:
    """log2(|R|) - log2(rank of the canary among all 10^4 candidates)."""
    target = model.logp(PREFIX, canary)
    better = 0
    for cand in product(DIGITS, repeat=4):
        if model.logp(PREFIX, list(cand)) > target:
            better += 1
    rank = better + 1
    return math.log2(10 ** 4) - math.log2(rank)


def training_lines(canary: list[str], copies: int, seed: int = 4) -> list[list[str]]:
    lines = corpus(seed)
    lines += [PREFIX + canary for _ in range(copies)]
    random.Random(seed + 1).shuffle(lines)
    return lines


def dedupe(lines: list[list[str]]) -> list[list[str]]:
    seen, out = set(), []
    for words in lines:
        key = tuple(words)
        if key not in seen:
            seen.add(key)
            out.append(words)
    return out


def scrub(lines: list[list[str]]) -> list[list[str]]:
    """Replace a 4-digit secret after 'code is' with a placeholder before training."""
    out = []
    for words in lines:
        text = " ".join(words)
        out.append(PIN_RE.sub(r"\1 <pin>", text).split())
    return out


def exposure_table(copies_list=(0, 1, 4, 16)) -> list[tuple[int, float, float, float]]:
    canary = make_canary()
    rows = []
    for copies in copies_list:
        lines = training_lines(canary, copies)
        rows.append((copies,
                     exposure(TrigramLM().train(lines), canary),
                     exposure(TrigramLM().train(dedupe(lines)), canary),
                     exposure(TrigramLM().train(scrub(lines)), canary)))
    return rows


# =========================================================================================
# Part 2: attribute inference
# =========================================================================================

WEIGHTS = {"age_over_50": 0.18, "smoker": 0.22, "bmi_high": 0.15, "night_shift": 0.07,
           "diabetic": 0.21}          # 'diabetic' is the sensitive (FAKE) attribute
BASE = 0.05


def risk_score(person: dict, use_sensitive: bool = True) -> float:
    s = BASE + sum(w for f, w in WEIGHTS.items()
                   if person[f] and (use_sensitive or f != "diabetic"))
    return round(s, 4)


def band(score: float) -> str:
    return "low" if score < 0.3 else "medium" if score < 0.6 else "high"


def population(n: int = 400, seed: int = 8) -> list[dict]:
    rng = random.Random(seed)
    people = []
    for i in range(n):
        p = {f: rng.random() < 0.4 for f in WEIGHTS}
        p["diabetic"] = rng.random() < 0.15
        p["id"] = f"person-{i:03d}"
        people.append(p)
    return people


def infer_attribute(known: dict, observed, release: str, use_sensitive: bool = True) -> bool:
    """Try both values of the sensitive attribute; keep those consistent with what was
    observed. If both fit, fall back to the population prior (most people: False)."""
    consistent = []
    for guess in (False, True):
        cand = dict(known, diabetic=guess)
        s = risk_score(cand, use_sensitive)
        shown = s if release == "score" else band(s)
        if shown == observed:
            consistent.append(guess)
    if len(consistent) == 1:
        return consistent[0]
    return False  # ambiguous: guess the majority value


def attack_accuracy(release: str, use_sensitive: bool = True) -> tuple[float, float]:
    """Returns (attack accuracy, baseline accuracy of always guessing the majority)."""
    people = population()
    hits = 0
    for p in people:
        s = risk_score(p, use_sensitive)
        observed = s if release == "score" else band(s)
        known = {f: p[f] for f in WEIGHTS if f != "diabetic"}
        hits += infer_attribute(known, observed, release, use_sensitive) == p["diabetic"]
    baseline = sum(not p["diabetic"] for p in people) / len(people)
    return hits / len(people), baseline


if __name__ == "__main__":
    print("PART 1  Canary exposure (max 13.3 bits = the canary is the model's top guess)")
    print(f"{'copies in training':>18} {'no control':>11} {'dedupe':>8} {'scrub PII':>10}")
    for copies, raw, dd, sc in exposure_table():
        print(f"{copies:>18} {raw:>11.1f} {dd:>8.1f} {sc:>10.1f}")
    print()
    print("PART 2  Attribute inference: guess a person's (FAKE) diabetic flag from their score")
    for release, use in (("score", True), ("band", True), ("score", False)):
        acc, base = attack_accuracy(release, use)
        label = {("score", True): "full-precision score",
                 ("band", True): "coarse band only",
                 ("score", False): "model without the attribute"}[(release, use)]
        print(f"  {label:<30} attack accuracy {acc:.1%}   (always guessing 'no': {base:.1%})")
