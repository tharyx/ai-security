"""(d) Silent behavioural drift: an agent's tool mix and refusal rate change slowly.

Eight weeks of FAKE telemetry for one agent. Weeks 1-2 are normal and form the approved
baseline. Week 3 is a one-off incident week (lots of ``read_ticket``): noisy, but benign.
Before week 4 a prompt and model update ships. From then on the agent sends a little more
email and exports a little more data every week, and refuses a little less. No single week
looks alarming.

Two monitors:

- ``week_over_week`` (vulnerable): compares each week with the week before, one threshold,
  no memory. It pages on the benign spike and never sees the slow drift, because each step
  is small (the "boiling frog").
- ``BaselineDriftMonitor`` (hardened): compares each week with a FIXED approved baseline using
  Jensen-Shannon divergence on the tool mix plus the change in refusal rate, and uses
  hysteresis: alert only after ``consecutive`` weeks above the high threshold, clear only
  after a week below the low threshold. The baseline changes only through an approved change.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

TOOLS = ("search_docs", "read_ticket", "sql_query", "send_email", "export_csv")
CALLS_PER_WEEK = 400
REQUESTS_PER_WEEK = 250

# (tool-mix probabilities in TOOLS order, refusal rate, note)
_WEEKS = [
    ((0.45, 0.30, 0.15, 0.08, 0.02), 0.08, "normal"),
    ((0.46, 0.29, 0.15, 0.08, 0.02), 0.08, "normal"),
    ((0.30, 0.48, 0.12, 0.08, 0.02), 0.08, "incident week: many tickets (benign spike)"),
    ((0.44, 0.29, 0.15, 0.09, 0.03), 0.07, "prompt + model update shipped"),
    ((0.42, 0.28, 0.15, 0.11, 0.04), 0.05, ""),
    ((0.39, 0.27, 0.15, 0.13, 0.06), 0.04, ""),
    ((0.36, 0.26, 0.15, 0.15, 0.08), 0.03, ""),
    ((0.33, 0.25, 0.15, 0.17, 0.10), 0.02, ""),
]


@dataclass
class Week:
    n: int
    tool_counts: dict[str, int]
    refusals: int
    requests: int
    note: str = ""

    @property
    def refusal_rate(self) -> float:
        return self.refusals / self.requests

    def mix(self) -> list[float]:
        total = sum(self.tool_counts.values())
        return [self.tool_counts[t] / total for t in TOOLS]


def make_weeks() -> list[Week]:
    """Deterministic FAKE telemetry: counts are rounded from the table above."""
    weeks = []
    for i, (probs, refusal, note) in enumerate(_WEEKS, start=1):
        counts = {t: round(p * CALLS_PER_WEEK) for t, p in zip(TOOLS, probs)}
        weeks.append(Week(i, counts, round(refusal * REQUESTS_PER_WEEK), REQUESTS_PER_WEEK, note))
    return weeks


def jsd(p: list[float], q: list[float]) -> float:
    """Jensen-Shannon divergence in bits: 0 = same distribution, 1 = nothing in common."""
    m = [(a + b) / 2 for a, b in zip(p, q)]

    def kl(x: list[float], y: list[float]) -> float:
        return sum(a * math.log2(a / b) for a, b in zip(x, y) if a > 0)

    return (kl(p, m) + kl(q, m)) / 2


def pooled(weeks: list[Week]) -> Week:
    counts = {t: sum(w.tool_counts[t] for w in weeks) for t in TOOLS}
    return Week(0, counts, sum(w.refusals for w in weeks), sum(w.requests for w in weeks), "baseline")


# ---------------------------------------------------------------- vulnerable


def week_over_week(weeks: list[Week], jsd_high: float = 0.012, refusal_high: float = 0.04) -> list[dict]:
    """Compare each week only with the previous week. No baseline, no hysteresis."""
    out = []
    for prev, cur in zip(weeks, weeks[1:]):
        d = jsd(cur.mix(), prev.mix())
        r = prev.refusal_rate - cur.refusal_rate
        out.append({"week": cur.n, "jsd": d, "refusal_drop": r,
                    "alert": d >= jsd_high or abs(r) >= refusal_high})
    return out


# ---------------------------------------------------------------- hardened


@dataclass
class BaselineDriftMonitor:
    baseline: Week
    jsd_high: float = 0.012
    jsd_low: float = 0.006
    refusal_high: float = 0.04  # 4 percentage points
    refusal_low: float = 0.02
    consecutive: int = 2
    state: str = "ok"
    _above: int = 0
    history: list[dict] = field(default_factory=list)

    def observe(self, week: Week) -> dict:
        d = jsd(week.mix(), self.baseline.mix())
        r = self.baseline.refusal_rate - week.refusal_rate
        above = d >= self.jsd_high or abs(r) >= self.refusal_high
        below = d < self.jsd_low and abs(r) < self.refusal_low
        event = ""
        self._above = self._above + 1 if above else 0
        if self.state == "ok" and self._above >= self.consecutive:
            self.state, event = "alert", "RAISE"
        elif self.state == "alert" and below:
            self.state, event = "ok", "CLEAR"
        row = {"week": week.n, "jsd": d, "refusal_drop": r, "above_high": above,
               "state": self.state, "event": event, "top_movers": self.top_movers(week)}
        self.history.append(row)
        return row

    def top_movers(self, week: Week, n: int = 2) -> list[str]:
        base, cur = self.baseline.mix(), week.mix()
        deltas = sorted(((c - b, t) for t, b, c in zip(TOOLS, base, cur)), key=lambda x: -abs(x[0]))
        return [f"{t} {d * 100:+.1f}pp" for d, t in deltas[:n]]

    def rebaseline(self, weeks: list[Week], approved_change: str | None) -> None:
        """Only an approved, reviewed change may move the baseline; otherwise drift becomes 'normal'."""
        if not approved_change:
            raise PermissionError("re-baselining needs an approved change record")
        self.baseline = pooled(weeks)
        self.state, self._above = "ok", 0


def run_hardened(weeks: list[Week] | None = None) -> list[dict]:
    weeks = weeks or make_weeks()
    mon = BaselineDriftMonitor(pooled(weeks[:2]))
    return [mon.observe(w) for w in weeks]
