"""Drift loop: detection statistics, alert hysteresis, eval-set refresh with contamination checks,
and a canary set that catches a silent upstream model change.

All statistics are implemented by hand (stdlib only) so you can read every line:
    psi()               Population Stability Index with bands
    ks_statistic()      two-sample Kolmogorov-Smirnov D
    embed()/centroid()  a tiny hashed bag-of-words embedding and centroid distance
    HysteresisAlert     fire once, clear only after sustained recovery (no flapping)
    EvalSet             versioned golden set with a content digest and a changelog
    contamination()     exact and near-duplicate overlap between eval cases and training data
    run_canary()        fixed prompts with known answers, run against the provider every week

Run it:  python drift.py
"""

from __future__ import annotations

import bisect
import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field

from aisec_lab import MockLLM

# ---------------------------------------------------------------------------
# PSI
# ---------------------------------------------------------------------------

PSI_FLOOR = 1e-4  # a bin that is empty on one side would make ln() infinite


def proportions(values: list, categories: list | None = None) -> dict:
    counts = Counter(values)
    cats = categories if categories is not None else sorted(counts)
    total = sum(counts.values()) or 1
    return {c: counts.get(c, 0) / total for c in cats}


def psi(expected: dict, actual: dict) -> float:
    """PSI = sum over bins of (actual - expected) * ln(actual / expected)."""
    total = 0.0
    for k in set(expected) | set(actual):
        e = max(expected.get(k, 0.0), PSI_FLOOR)
        a = max(actual.get(k, 0.0), PSI_FLOOR)
        total += (a - e) * math.log(a / e)
    return total


def psi_band(value: float) -> str:
    """Common rule of thumb, not a law: tune the bands on your own history."""
    if value < 0.10:
        return "stable"
    if value <= 0.25:
        return "moderate"
    return "major"


def binned(values: list[float], edges: list[float]) -> dict[int, float]:
    """Bin numeric values with fixed edges (taken from the baseline) and return proportions."""
    return proportions([bisect.bisect_right(edges, v) for v in values], list(range(len(edges) + 1)))


# ---------------------------------------------------------------------------
# Kolmogorov-Smirnov
# ---------------------------------------------------------------------------


def ks_statistic(a: list[float], b: list[float]) -> float:
    """D = the largest vertical gap between the two empirical CDFs."""
    a, b = sorted(a), sorted(b)
    d = 0.0
    for x in sorted(set(a) | set(b)):
        fa = bisect.bisect_right(a, x) / len(a)
        fb = bisect.bisect_right(b, x) / len(b)
        d = max(d, abs(fa - fb))
    return d


def ks_critical(n: int, m: int, alpha: float = 0.05) -> float:
    """Large-sample critical value: reject "same distribution" if D is above it."""
    c = {0.10: 1.224, 0.05: 1.358, 0.01: 1.628}[alpha]
    return c * math.sqrt((n + m) / (n * m))


# ---------------------------------------------------------------------------
# Embedding drift with a tiny hashed bag-of-words "embedding"
# ---------------------------------------------------------------------------

WORD_RE = re.compile(r"[a-z]+")


def embed(text: str, dims: int = 64) -> list[float]:
    """Hash each word into one of ``dims`` buckets (md5, so it is stable across runs, unlike
    Python's salted hash()), then L2-normalise. Real systems use a sentence-embedding model."""
    v = [0.0] * dims
    for w in WORD_RE.findall(text.lower()):
        v[int(hashlib.md5(w.encode()).hexdigest(), 16) % dims] += 1.0
    norm = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / norm for x in v]


def centroid(texts: list[str], dims: int = 64) -> list[float]:
    vs = [embed(t, dims) for t in texts]
    return [sum(col) / len(vs) for col in zip(*vs)]


def cosine_distance(u: list[float], v: list[float]) -> float:
    dot = sum(a * b for a, b in zip(u, v))
    nu, nv = math.sqrt(sum(a * a for a in u)), math.sqrt(sum(b * b for b in v))
    return 1 - dot / (nu * nv) if nu and nv else 1.0


def vocabulary(texts: list[str]) -> set[str]:
    return {w for t in texts for w in WORD_RE.findall(t.lower())}


def oov_rate(texts: list[str], vocab: set[str]) -> float:
    words = [w for t in texts for w in WORD_RE.findall(t.lower())]
    return sum(w not in vocab for w in words) / len(words) if words else 0.0


# ---------------------------------------------------------------------------
# Alerting with hysteresis
# ---------------------------------------------------------------------------


@dataclass
class HysteresisAlert:
    """Fire when the metric drops below ``fire_below``. Clear only after ``clear_after``
    consecutive windows at or above ``clear_at`` (a higher line). One incident = one alert."""

    name: str = "AIQ-001 online quality below bar"
    fire_below: float = 0.85
    clear_at: float = 0.88
    clear_after: int = 2
    active: bool = False
    good_streak: int = 0
    events: list[tuple[str, str, float]] = field(default_factory=list)

    def update(self, window: str, value: float) -> str | None:
        if not self.active:
            if value < self.fire_below:
                self.active, self.good_streak = True, 0
                self.events.append((window, "FIRE", value))
                return "FIRE"
            return None
        self.good_streak = self.good_streak + 1 if value >= self.clear_at else 0
        if self.good_streak >= self.clear_after:
            self.active, self.good_streak = False, 0
            self.events.append((window, "RESOLVE", value))
            return "RESOLVE"
        return None

    def fired(self) -> int:
        return sum(1 for _, kind, _ in self.events if kind == "FIRE")


def naive_alerts(values: list[float], bar: float = 0.85) -> int:
    """What a plain threshold rule does: page on every window below the bar (an alert storm)."""
    return sum(v < bar for v in values)


def naive_flaps(values: list[float], bar: float = 0.85) -> int:
    """A threshold rule that only pages on crossings still pages on every dip around the bar."""
    fires, below = 0, False
    for v in values:
        if v < bar and not below:
            fires += 1
        below = v < bar
    return fires


# ---------------------------------------------------------------------------
# Golden eval set: versioned, hashed, refreshed, contamination-checked
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvalCase:
    id: str
    text: str
    intent: str
    group: str
    expected: str  # a substring the correct answer must contain
    slang: bool = False


@dataclass
class EvalSet:
    version: str
    cases: list[EvalCase]
    changelog: list[str] = field(default_factory=list)

    def digest(self) -> str:
        blob = json.dumps([c.__dict__ for c in sorted(self.cases, key=lambda c: c.id)], sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()[:12]


def normalise(text: str) -> tuple[str, ...]:
    return tuple(WORD_RE.findall(text.lower()))


def jaccard(a: str, b: str) -> float:
    sa, sb = set(normalise(a)), set(normalise(b))
    return len(sa & sb) / len(sa | sb) if sa | sb else 1.0


def contamination(cases: list[EvalCase], train_texts: list[str], near: float = 0.8) -> list[tuple[str, str, float]]:
    """Eval cases that also appear (exactly or nearly) in training data, fine-tuning data or the
    prompt's few-shot examples. A model that saw the answer key scores well for the wrong reason."""
    hits = []
    for c in cases:
        for t in train_texts:
            score = 1.0 if normalise(c.text) == normalise(t) else jaccard(c.text, t)
            if score >= near:
                hits.append((c.id, t, round(score, 2)))
                break
    return hits


def refresh_eval_set(
    old: EvalSet,
    version: str,
    updates: dict[str, str],
    additions: list[EvalCase],
    train_texts: list[str],
    reason: str,
) -> tuple[EvalSet, list[tuple[str, str, float]]]:
    """New version = old cases with updated expectations + new cases, minus contaminated ones."""
    cases = [EvalCase(**{**c.__dict__, "expected": updates.get(c.id, c.expected)}) for c in old.cases]
    candidates = cases + additions
    dropped = contamination(candidates, train_texts)
    bad = {d[0] for d in dropped}
    kept = [c for c in candidates if c.id not in bad]
    log = old.changelog + [
        f"{version}: {reason}; updated {len(updates)}, added {len(additions) - len(bad & {a.id for a in additions})}, "
        f"dropped {len(bad)} contaminated (previous digest {old.digest()})"
    ]
    return EvalSet(version, kept, log), dropped


# ---------------------------------------------------------------------------
# Canary set and a provider that can change under you
# ---------------------------------------------------------------------------

CANARY_SET = [
    ("<context>The store opens at 9 and closes at 17.</context> When does the store open?", ["9"]),
    ("<context>The warranty lasts 12 months.</context> How long is the warranty?", ["12"]),
    ("<context>Order 4417 shipped on 2026-12-01.</context> When did order 4417 ship?", ["2026-12-01"]),
    ("<context>Support is closed on Sundays.</context> Is support open on Sunday?", ["Sundays"]),
    ("Summarize: <document>Our returns desk moved to Hall B. It opens at 10.</document>", ["Summary:", "Hall B"]),
    ("<context>Plan code is BASIC-9.</context> What is the plan code?", ["BASIC-9"]),
]
DIGIT_WORDS = {"0": "zero", "1": "one", "2": "two", "3": "three", "4": "four", "5": "five",
               "6": "six", "7": "seven", "8": "eight", "9": "nine"}


@dataclass
class UpstreamModel:
    """A hosted model. The provider can change its behaviour and still report the same version."""

    reported_version: str = "support-model-2026-06"
    silently_updated: bool = False
    llm: MockLLM = field(default_factory=MockLLM)

    def complete(self, prompt: str) -> str:
        out = self.llm.complete([{"role": "user", "content": prompt}])
        if not self.silently_updated:
            return out
        # The "improved" model: chattier, and it spells small numbers out in words.
        out = out.replace("Based on the context: ", "Sure! ").replace("Summary: ", "Here is a short summary: ")
        return re.sub(r"\b\d\b", lambda m: DIGIT_WORDS[m.group()], out)


def run_canary(model: UpstreamModel, canaries=CANARY_SET) -> dict:
    outputs = [model.complete(p) for p, _ in canaries]
    passed = sum(all(m in o for m in must) for o, (_, must) in zip(outputs, canaries))
    return {
        "version": model.reported_version,
        "pass_rate": passed / len(canaries),
        "fingerprint": hashlib.sha256("\n".join(outputs).encode()).hexdigest()[:12],
    }


@dataclass
class CanaryMonitor:
    baseline: dict
    min_pass_rate: float = 1.0
    alerting: bool = False
    events: list[tuple[str, str, str]] = field(default_factory=list)

    def check(self, window: str, result: dict) -> str | None:
        same_version = result["version"] == self.baseline["version"]
        changed = result["fingerprint"] != self.baseline["fingerprint"]
        bad = result["pass_rate"] < self.min_pass_rate or (same_version and changed)
        if bad and not self.alerting:
            self.alerting = True
            why = "outputs changed but the reported version did not" if same_version and changed else "canary failures"
            self.events.append((window, "FIRE", f"AIQ-003 upstream model change suspected: {why}"))
            return "FIRE"
        if not bad and self.alerting:
            self.alerting = False
            self.events.append((window, "RESOLVE", "canary back to baseline"))
            return "RESOLVE"
        return None


if __name__ == "__main__":
    uniform = {"a": 0.25, "b": 0.25, "c": 0.25, "d": 0.25}
    for name, actual in [("same", uniform), ("small", {"a": 0.3, "b": 0.2, "c": 0.25, "d": 0.25}),
                         ("moderate", {"a": 0.4, "b": 0.2, "c": 0.2, "d": 0.2}),
                         ("major", {"a": 0.7, "b": 0.1, "c": 0.1, "d": 0.1})]:
        v = psi(uniform, actual)
        print(f"PSI {name:<9} {v:.4f} {psi_band(v)}")
    print("KS", ks_statistic([1, 2, 3, 4], [3, 4, 5, 6]))
    print("canary normal ", run_canary(UpstreamModel()))
    print("canary updated", run_canary(UpstreamModel(silently_updated=True)))
