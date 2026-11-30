"""Quantitative AI risk: FAIR-style Monte Carlo, loss exceedance, Bayesian updates, rapid audits.

Pure standard library (random + statistics + math). Every simulation takes a seed, so the
same input always gives the same output.

    annual loss = sum over N loss events of (primary loss + maybe secondary loss)
    N           ~ Poisson(TEF x vulnerability)          loss event frequency (FAIR "LEF")
    TEF         ~ PERT(low, mode, high)                 threat event frequency per year
    vuln        ~ PERT(...) or Beta(a, b)               P(a threat event becomes a loss event)
    loss        ~ PERT(low, mode, high)                 primary loss magnitude per event, $
    secondary   with probability p per event, ~ PERT    fines, notification, reputation

The heat-map score (likelihood x impact, 1..25) is computed next to the money numbers so you
can see where the two rankings disagree.

These are teaching models, not the official FAIR standard (Open FAIR, The Open Group).
Ranges in fixtures/ai_portfolio_quant.json are invented.

    python 07-ai-governance/lab/quant_risk.py                 # portfolio table
    python 07-ai-governance/lab/demo_quant_risk.py            # the full walk-through
"""

from __future__ import annotations

import json
import math
import random
import statistics
from dataclasses import dataclass, field
from pathlib import Path

FIX = Path(__file__).with_name("fixtures")
DEFAULT_TRIALS = 10_000
DEFAULT_SEED = 2026


# --------------------------------------------------------------------------- sampling
def pert(rng: random.Random, low: float, mode: float, high: float, lamb: float = 4.0) -> float:
    """One sample from a (modified) PERT distribution: a beta stretched over [low, high].

    Mean = (low + lamb*mode + high) / (lamb + 2). With lamb = 4 that is the classic
    (low + 4*mode + high) / 6. PERT puts less weight on the tails than a triangle does.
    """
    if not low <= mode <= high:
        raise ValueError(f"need low <= mode <= high, got {low}, {mode}, {high}")
    if high == low:
        return float(low)
    span = high - low
    alpha = 1 + lamb * (mode - low) / span
    beta = 1 + lamb * (high - mode) / span
    return low + rng.betavariate(alpha, beta) * span


def pert_mean(low: float, mode: float, high: float, lamb: float = 4.0) -> float:
    return (low + lamb * mode + high) / (lamb + 2)


def triangular(rng: random.Random, low: float, mode: float, high: float) -> float:
    """One sample from a triangular distribution (mean = (low + mode + high) / 3)."""
    return rng.triangular(low, high, mode)


def poisson(rng: random.Random, lam: float) -> int:
    """Number of events in a year with average rate lam (Knuth's method, in chunks)."""
    if lam < 0:
        raise ValueError("rate must be >= 0")
    total = 0
    while lam > 20:  # Knuth's method underflows for big rates; Poisson rates add up
        total += poisson(rng, 20)
        lam -= 20
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return total + k
        k += 1


def lognormal_from_ci(rng: random.Random, low: float, high: float) -> float:
    """Sample a lognormal whose 90% interval is [low, high] (Hubbard-style ranges)."""
    mu = (math.log(low) + math.log(high)) / 2
    sigma = (math.log(high) - math.log(low)) / 3.29  # 3.29 = 2 x 1.645 standard deviations
    return rng.lognormvariate(mu, sigma)


# --------------------------------------------------------------------------- Bayesian (beta-binomial)
@dataclass(frozen=True)
class Beta:
    """Belief about a probability, e.g. 'P(a red-team attack bypasses the guardrail)'."""

    a: float  # pseudo-count of bypasses (successes)
    b: float  # pseudo-count of blocks (failures)

    @property
    def mean(self) -> float:
        return self.a / (self.a + self.b)

    def update(self, bypasses: int, attempts: int) -> "Beta":
        """Conjugate update: add the new successes to a, the new failures to b."""
        if not 0 <= bypasses <= attempts:
            raise ValueError("need 0 <= bypasses <= attempts")
        return Beta(self.a + bypasses, self.b + attempts - bypasses)

    def cdf(self, x: float) -> float:
        return beta_cdf(x, self.a, self.b)

    def quantile(self, q: float) -> float:
        return beta_quantile(q, self.a, self.b)

    def interval(self, level: float = 0.90) -> tuple[float, float]:
        tail = (1 - level) / 2
        return self.quantile(tail), self.quantile(1 - tail)

    def sample(self, rng: random.Random) -> float:
        return rng.betavariate(self.a, self.b)


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction for the regularized incomplete beta function (Lentz's method)."""
    tiny, eps = 1e-300, 3e-14
    qab, qap, qam = a + b, a + 1, a - 1
    c, d = 1.0, 1 - qab * x / qap
    d = 1 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1 + aa * d
        d = 1 / (d if abs(d) > tiny else tiny)
        c = 1 + aa / c if abs(1 + aa / c) > tiny else tiny
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1 + aa * d
        d = 1 / (d if abs(d) > tiny else tiny)
        c = 1 + aa / c if abs(1 + aa / c) > tiny else tiny
        delta = d * c
        h *= delta
        if abs(delta - 1) < eps:
            break
    return h


def beta_cdf(x: float, a: float, b: float) -> float:
    """P(X <= x) for X ~ Beta(a, b)."""
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    log_front = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x)
    if x < (a + 1) / (a + b + 2):
        return math.exp(log_front) * _betacf(a, b, x) / a
    return 1 - math.exp(log_front) * _betacf(b, a, 1 - x) / b


def beta_quantile(q: float, a: float, b: float) -> float:
    """Inverse CDF by bisection (60 halvings is far below any useful precision)."""
    lo, hi = 0.0, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2
        if beta_cdf(mid, a, b) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def update_history(prior: Beta, observations: list[tuple[str, int, int]]) -> list[tuple[str, Beta]]:
    """Apply (label, bypasses, attempts) observations in order; return the belief after each."""
    out, belief = [("prior", prior)], prior
    for label, bypasses, attempts in observations:
        belief = belief.update(bypasses, attempts)
        out.append((label, belief))
    return out


# --------------------------------------------------------------------------- calibration
def calibration_hit_rate(intervals: list[tuple[float, float, float]]) -> float:
    """Share of (low, high, actual) 90% intervals that contain the actual value.

    A calibrated estimator scores about 0.9. Most people start near 0.5: their ranges are
    too narrow (overconfidence).
    """
    if not intervals:
        raise ValueError("no intervals")
    return sum(low <= actual <= high for low, high, actual in intervals) / len(intervals)


# --------------------------------------------------------------------------- the FAIR model
def vulnerability_belief(spec: dict) -> Beta | tuple[float, float, float]:
    """A vulnerability spec is either {'pert': [l, m, h]}, {'beta': [a, b]} or
    {'redteam': {'prior': [a, b], 'bypasses': k, 'attempts': n}} (prior updated with red-team data)."""
    if "pert" in spec:
        low, mode, high = spec["pert"]
        return (low, mode, high)
    if "beta" in spec:
        return Beta(*spec["beta"])
    if "redteam" in spec:
        rt = spec["redteam"]
        return Beta(*rt["prior"]).update(rt["bypasses"], rt["attempts"])
    raise ValueError(f"unknown vulnerability spec: {spec}")


def simulate(fair: dict, trials: int = DEFAULT_TRIALS, seed: int | str = DEFAULT_SEED) -> list[float]:
    """Simulate `trials` years. Returns one annual loss per trial, in trial order (not sorted)."""
    rng = random.Random(seed)
    vuln = vulnerability_belief(fair["vuln"])
    tef, loss = fair["tef"], fair["loss"]
    secondary = fair.get("secondary")
    years = []
    for _ in range(trials):
        v = vuln.sample(rng) if isinstance(vuln, Beta) else pert(rng, *vuln)
        events = poisson(rng, pert(rng, *tef) * v)
        total = 0.0
        for _ in range(events):
            total += pert(rng, *loss)
            if secondary and rng.random() < secondary["p"]:
                total += pert(rng, *secondary["loss"])
        years.append(total)
    return years


def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile on an already sorted list (q in 0..100)."""
    if not sorted_values:
        raise ValueError("empty")
    k = max(0, min(len(sorted_values) - 1, math.ceil(q / 100 * len(sorted_values)) - 1))
    return sorted_values[k]


@dataclass
class LossSummary:
    mean: float      # expected annual loss (EAL / ALE)
    p50: float
    p90: float
    p95: float
    p99: float
    p_any: float     # probability of at least one loss event in the year
    trials: int


def summarize(years: list[float]) -> LossSummary:
    s = sorted(years)
    return LossSummary(
        mean=statistics.fmean(s), p50=percentile(s, 50), p90=percentile(s, 90), p95=percentile(s, 95),
        p99=percentile(s, 99), p_any=sum(1 for x in s if x > 0) / len(s), trials=len(s),
    )


def exceedance(years: list[float], thresholds: list[float]) -> list[tuple[float, float]]:
    """Loss exceedance curve: for each threshold t, P(annual loss > t)."""
    n = len(years)
    return [(t, sum(1 for x in years if x > t) / n) for t in thresholds]


def appetite_breaches(years: list[float], appetite: list[list[float]]) -> list[tuple[float, float, float]]:
    """Points where the curve sits above the appetite line: (threshold, P(loss > t), allowed)."""
    curve = dict(exceedance(years, [t for t, _ in appetite]))
    return [(t, curve[t], allowed) for t, allowed in appetite if curve[t] > allowed]


# --------------------------------------------------------------------------- heat map vs money
def heat_score(system: dict) -> int:
    w = system["workshop"]
    return w["likelihood"] * w["impact"]


def heat_rating(score: float) -> str:
    """Same bands as risk_register.rating() in Lesson 03."""
    if score >= 15:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


RAPID_WEIGHTS = {
    "external_users": 2,
    "untrusted_input": 2,
    "write_tools": 3,
    "personal_data": 2,
    "vendor_model": 1,
}


def rapid_audit(system: dict) -> tuple[int, str, list[str]]:
    """30-minute triage: a few yes/no facts give a score, a band and the reasons.

    Bands: >= 9 'deep: full quantitative (FAIR) assessment', 5..8 'standard review',
    < 5 'light: register entry and standard controls'.
    """
    f = system["rapid_audit"]
    score, why = 0, []
    for key, weight in RAPID_WEIGHTS.items():
        if f.get(key):
            score += weight
            why.append(f"{key}+{weight}")
    autonomy_points = {1: 0, 2: 2, 3: 4}[f.get("autonomy", 1)]
    if autonomy_points:
        score += autonomy_points
        why.append(f"autonomy{f['autonomy']}+{autonomy_points}")
    if not f.get("logging"):
        score += 2
        why.append("no_logging+2")
    if not f.get("owner"):
        score += 2
        why.append("no_owner+2")
    days = f.get("red_team_days")
    if days is None or days > 180:
        score += 1
        why.append("red_team_stale+1")
    band = "deep" if score >= 9 else "standard" if score >= 5 else "light"
    return score, band, why


@dataclass
class SystemResult:
    id: str
    name: str
    heat: int
    heat_rating: str
    rapid_score: int
    rapid_band: str
    summary: LossSummary
    years: list[float] = field(repr=False)


def load_portfolio(path: str | Path = FIX / "ai_portfolio_quant.json") -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def assess_portfolio(portfolio: dict, trials: int = DEFAULT_TRIALS, seed: int = DEFAULT_SEED) -> list[SystemResult]:
    out = []
    for s in portfolio["systems"]:
        years = simulate(s["fair"], trials, seed=f"{seed}-{s['id']}")  # a stable stream per system
        score, band, _ = rapid_audit(s)
        out.append(SystemResult(s["id"], s["name"], heat_score(s), heat_rating(heat_score(s)),
                                score, band, summarize(years), years))
    return out


def portfolio_years(results: list[SystemResult]) -> list[float]:
    """Total loss per simulated year across all systems (trial i of each system = same year)."""
    return [sum(vals) for vals in zip(*(r.years for r in results))]


def heat_ranking(results: list[SystemResult]) -> list[str]:
    return [r.id for r in sorted(results, key=lambda r: (-r.heat, r.id))]


def money_ranking(results: list[SystemResult], metric: str = "mean") -> list[str]:
    return [r.id for r in sorted(results, key=lambda r: (-getattr(r.summary, metric), r.id))]


def disagreements(results: list[SystemResult], metric: str = "mean", ratio: float = 2.5) -> list[tuple[str, str, str]]:
    """Pairs the heat map gets wrong.

    ('inverted', a, b):   the heat map puts a above b, but b's money number is larger.
    ('same_cell', a, b):  same heat score, but a's money number is at least `ratio` times b's.
    """
    found = []
    for a in results:
        for b in results:
            ma, mb = getattr(a.summary, metric), getattr(b.summary, metric)
            if a.heat > b.heat and ma < mb:
                found.append(("inverted", a.id, b.id))
            elif a.heat == b.heat and a.id != b.id and mb > 0 and ma >= ratio * mb:
                found.append(("same_cell", a.id, b.id))
    return sorted(found)


def money(x: float) -> str:
    if x >= 1_000_000:
        return f"${x / 1_000_000:.1f}M"
    if x >= 1_000:
        return f"${x / 1_000:.0f}k"
    return f"${x:.0f}"


def main() -> None:
    portfolio = load_portfolio()
    results = assess_portfolio(portfolio)
    print(f"{'id':5} {'system':28} {'heat':>4} {'rating':8} {'rapid':>5} {'band':8} "
          f"{'EAL':>8} {'P90':>8} {'P95':>8} {'P(any)':>6}")
    for r in sorted(results, key=lambda r: -r.summary.mean):
        s = r.summary
        print(f"{r.id:5} {r.name[:28]:28} {r.heat:>4} {r.heat_rating:8} {r.rapid_score:>5} {r.rapid_band:8} "
              f"{money(s.mean):>8} {money(s.p90):>8} {money(s.p95):>8} {s.p_any:>6.0%}")


if __name__ == "__main__":
    main()
