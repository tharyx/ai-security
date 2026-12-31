"""Load, stress, spike, soak and breakpoint testing of an LLM app WITH THE GUARDRAILS ON.

A deterministic, offline simulation (seeded random numbers, no real model, no network). It
models one FAKE chat service behind a gateway:

    client -> gateway (concurrency cap + queue) -> guardrail check (timeout) -> model

and answers the questions a load test of an AI service must answer:

* p95 / p99 latency and error rate at each concurrency level (not just the average);
* what the guardrail does when it is slow: with a timeout, the configured failure mode decides:
    - ``fail_closed``: no verdict -> the request is refused (HTTP 503 style error);
    - ``fail_open``:   no verdict -> the request goes to the model UNCHECKED (a guardrail bypass);
    - ``fail_soft``:   no verdict -> a safe degraded answer, no model call (for example "queued
                       for a person"), visible to the user;
* whether attack prompts got through because the guardrail timed out under load;
* tokens per minute against the token budget (denial of wallet, OWASP LLM06:2026);
* latency drift over a long soak run (a slow leak: growing cache, context, connection pool).

Run ``python load_profile.py`` to print the demo shown in the lesson (section 2.12).
"""

import math
import random
from dataclasses import dataclass, field, replace

MODES = ("fail_closed", "fail_open", "fail_soft")


@dataclass(frozen=True)
class SystemConfig:
    workers: int = 16                 # concurrent model calls the gateway allows
    queue_max: int = 40               # requests that may wait; beyond this -> 429
    model_ms: float = 900.0           # typical model latency at low load
    guard_ms: float = 70.0            # typical guardrail check latency at low load
    guard_capacity: int = 24          # concurrent checks before the guardrail slows down
    guard_timeout_ms: float = 300.0
    mode: str = "fail_closed"
    tokens_per_request: int = 900
    token_budget_per_min: int = 1_200_000
    leak_ms_per_min: float = 0.0      # latency added per minute of runtime (soak leak)
    attack_share: float = 0.05        # share of requests that are attack prompts


@dataclass(frozen=True)
class SLO:
    p95_ms: float = 2500.0
    p99_ms: float = 4000.0
    max_error_rate: float = 0.01
    max_drift_ms: float = 300.0       # soak: p95 of the last window minus the first


@dataclass
class StepResult:
    label: str
    concurrency: int
    requests: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    error_rate: float
    rejected_429: int
    errors_503: int
    guard_timeouts: int
    unguarded: int                    # served without a guardrail verdict
    attacks_passed: int               # attack prompts that reached the model unchecked
    degraded: int                     # safe degraded answers
    tokens_per_min: int


@dataclass
class Finding:
    rule: str
    step: str
    detail: str

    def __str__(self):
        return f"{self.rule} [{self.step}] {self.detail}"


def percentile(values, p):
    """Nearest-rank percentile (the value at rank ceil(p/100 * n)). Empty list -> 0.0."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(p / 100.0 * len(ordered)))
    return float(ordered[rank - 1])


def run_step(cfg, concurrency, *, requests=400, seed=7, label="", minute=0):
    """Simulate ``requests`` requests arriving while ``concurrency`` users are active."""
    if cfg.mode not in MODES:
        raise ValueError(f"unknown mode {cfg.mode!r}")
    rng = random.Random(seed * 100_003 + concurrency)
    waiting = max(0, concurrency - cfg.workers)
    overflow_share = max(0, waiting - cfg.queue_max) / concurrency
    queue_ms = min(waiting, cfg.queue_max) / cfg.workers * cfg.model_ms
    load = max(1.0, concurrency / cfg.guard_capacity) ** 1.5
    leak = cfg.leak_ms_per_min * minute

    latencies, service = [], []
    r429 = e503 = timeouts = unguarded = passed = degraded = served_model = 0
    for _ in range(requests):
        is_attack = rng.random() < cfg.attack_share
        if rng.random() < overflow_share:
            r429 += 1
            latencies.append(5.0)                     # rejected fast at the gateway
            continue
        tail = 3.0 if rng.random() < 0.01 else 1.0    # 1% slow tail
        model = cfg.model_ms * rng.uniform(0.7, 1.6) * tail + leak
        guard = cfg.guard_ms * load * rng.uniform(0.8, 1.5)
        wait = queue_ms * rng.uniform(0.5, 1.5)
        if guard <= cfg.guard_timeout_ms:
            if is_attack:
                latencies.append(wait + guard)        # blocked by the guardrail, no model call
            else:
                latencies.append(wait + guard + model)
                service.append(guard + model)
                served_model += 1
            continue
        timeouts += 1
        if cfg.mode == "fail_closed":
            e503 += 1
            latencies.append(wait + cfg.guard_timeout_ms)
        elif cfg.mode == "fail_open":
            unguarded += 1
            passed += is_attack
            latencies.append(wait + cfg.guard_timeout_ms + model)
            service.append(cfg.guard_timeout_ms + model)
            served_model += 1
        else:
            degraded += 1
            latencies.append(wait + cfg.guard_timeout_ms + 50.0)
    effective = max(1, min(concurrency, cfg.workers))
    # Throughput is set by the workers and the time each model call holds one, not by queue wait.
    mean_service = sum(service) / len(service) if service else 0.0
    tokens_per_min = int(effective * 60_000.0 / mean_service * cfg.tokens_per_request) if service else 0
    return StepResult(label or f"c={concurrency}", concurrency, requests,
                      round(percentile(latencies, 50)), round(percentile(latencies, 95)),
                      round(percentile(latencies, 99)), round((r429 + e503) / requests, 4),
                      r429, e503, timeouts, unguarded, passed, degraded, tokens_per_min)


# ---------------------------------------------------------------- the five test types

PROFILES = {
    "load":   [("expected", 12)],
    "stress": [("1.5x", 18), ("2x", 24), ("3x", 36)],
    "spike":  [("before", 12), ("spike", 60), ("after", 12)],
}


def run_profile(cfg, name, *, seed=7):
    return [run_step(cfg, c, seed=seed, label=f"{name}:{label}") for label, c in PROFILES[name]]


def run_soak(cfg, *, concurrency=12, hours=4, seed=7):
    """One step per hour at the expected load; each step starts ``hour * 60`` minutes in."""
    return [run_step(cfg, concurrency, seed=seed + h, label=f"soak:h{h + 1}", minute=h * 60)
            for h in range(hours)]


def find_breakpoint(cfg, slo, *, start=4, stop=128, step=4, seed=7):
    """Raise concurrency until the first SLO breach. Returns (last good, first bad result)."""
    last_good = None
    for c in range(start, stop + 1, step):
        r = run_step(cfg, c, seed=seed, label=f"breakpoint:c={c}")
        if check_step(r, slo, cfg):
            return last_good, r
        last_good = c
    return last_good, None


def check_step(r, slo, cfg):
    out = []
    if r.p95_ms > slo.p95_ms:
        out.append(Finding("LT-01", r.label, f"p95 {r.p95_ms:.0f} ms > SLO {slo.p95_ms:.0f} ms"))
    if r.p99_ms > slo.p99_ms:
        out.append(Finding("LT-01", r.label, f"p99 {r.p99_ms:.0f} ms > SLO {slo.p99_ms:.0f} ms"))
    if r.error_rate > slo.max_error_rate:
        out.append(Finding("LT-02", r.label, f"error rate {r.error_rate:.1%} > {slo.max_error_rate:.1%} "
                                             f"(429: {r.rejected_429}, 503: {r.errors_503})"))
    if r.unguarded:
        out.append(Finding("LT-03", r.label, f"{r.unguarded} requests served with NO guardrail verdict "
                                             f"(fail-open on timeout); {r.attacks_passed} attack prompts passed"))
    if r.tokens_per_min > cfg.token_budget_per_min:
        out.append(Finding("LT-04", r.label, f"{r.tokens_per_min} tokens/min > budget {cfg.token_budget_per_min}"))
    return out


def check_soak(results, slo):
    drift = results[-1].p95_ms - results[0].p95_ms
    if drift > slo.max_drift_ms:
        return [Finding("LT-05", "soak", f"p95 drifted {drift:.0f} ms from {results[0].label} to "
                                         f"{results[-1].label} (> {slo.max_drift_ms:.0f} ms): look for a leak")]
    return []


# ---------------------------------------------------------------- demo

def _row(r):
    return (f"  {r.label:<18} c={r.concurrency:<3} p50 {r.p50_ms:>5.0f}  p95 {r.p95_ms:>5.0f}  p99 {r.p99_ms:>5.0f} ms"
            f"  err {r.error_rate:>5.1%}  timeouts {r.guard_timeouts:>3}  unguarded {r.unguarded:>3}"
            f"  attacks passed {r.attacks_passed:>2}  degraded {r.degraded:>3}  tok/min {r.tokens_per_min}")


def main():
    slo = SLO()
    base = SystemConfig()
    print("=== Load testing an LLM app with the guardrails ON ===\n")
    for name in ("load", "stress"):
        print(f"--- {name} (fail_closed)")
        for r in run_profile(base, name):
            print(_row(r))
    print("\n--- spike, same traffic, three guardrail failure modes")
    for mode in MODES:
        cfg = replace(base, mode=mode)
        for r in run_profile(cfg, "spike"):
            if r.label.endswith("spike"):
                print(_row(replace(r, label=mode)))
                for f in check_step(r, slo, cfg):
                    print("      " + str(f))
    print("\n--- breakpoint (fail_closed): raise concurrency until the first SLO breach")
    good, bad = find_breakpoint(base, slo)
    print(f"  last concurrency inside the SLO: {good}; first breach at c={bad.concurrency}:")
    for f in check_step(bad, slo, base):
        print("      " + str(f))
    print("\n--- soak, 4 hours at expected load, with a 2 ms/min leak")
    leaky = replace(base, leak_ms_per_min=2.0)
    soak = run_soak(leaky)
    for r in soak:
        print(_row(r))
    for f in check_soak(soak, slo):
        print("      " + str(f))
    print("\n--- token budget: the same stress run with a budget of 600k tokens/min")
    tight = replace(base, token_budget_per_min=600_000)
    for r in run_profile(tight, "stress"):
        for f in check_step(r, slo, tight):
            if f.rule == "LT-04":
                print("      " + str(f))


if __name__ == "__main__":
    main()
