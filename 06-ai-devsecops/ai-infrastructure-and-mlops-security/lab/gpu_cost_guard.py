"""Simulate GPU autoscaling under a token flood, with and without guards. Deterministic, FAKE numbers.

    python gpu_cost_guard.py

Story: tenant-c's API key leaks. From minute 30 to minute 210 someone uses it to send long prompts
that ask for very long answers. The inference service autoscales on load, so every extra token
becomes extra GPUs: a denial-of-wallet attack (OWASP LLM06:2026 Unbounded Consumption) and,
when capacity runs out, a denial of service for everyone else.

Three guard settings are compared:

    A  no guard            no output cap, no per-key quota, autoscaler bounded only by the cluster
    B  max replicas only   cost is bounded ... but the flood takes the capacity, so real users starve
    C  full guard          max_tokens cap + per-key token quota at the gateway + max replicas
                           + an alert on unusual key use, and the key is revoked after the alert

The model is deliberately simple: tokens per minute in, GPUs out. Capacity, prices and traffic are
illustrative, not measurements of any product or cloud.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

MINUTES = 240
ATTACK_START, ATTACK_END = 30, 210   # minutes [start, end)


@dataclass(frozen=True)
class Traffic:
    tenant: str
    requests_per_min: int
    prompt_tokens: int
    output_tokens: int         # what the client asks for (max_tokens in the request)
    malicious: bool = False


@dataclass(frozen=True)
class Cluster:
    tokens_per_gpu_min: int = 50_000
    target_utilization: float = 0.8
    min_replicas: int = 2
    cluster_gpu_limit: int = 200       # what the node autoscaler could add
    scale_up_per_min: int = 10
    scale_down_per_min: int = 2
    usd_per_gpu_hour: float = 4.0      # illustrative on-demand price


@dataclass(frozen=True)
class Guard:
    name: str
    max_replicas: int | None = None                 # None: only the cluster limit
    max_output_tokens: int | None = None            # server-side cap on max_tokens
    tenant_token_quota: dict[str, int] | None = None   # tokens/min per tenant key, at the gateway
    alert_multiplier: float | None = None           # alert when a key asks for > N x its baseline ...
    alert_after_minutes: int = 5                    # ... for this many minutes in a row
    revoke_after_minutes: int = 10                  # response time from alert to revoked key


LEGIT = [
    Traffic("tenant-a", 200, 600, 400),
    Traffic("tenant-b", 120, 600, 400),
    Traffic("tenant-c", 40, 600, 400),
]
ATTACK = Traffic("tenant-c", 500, 2_000, 8_000, malicious=True)   # uses tenant-c's leaked key

GUARDS = {
    "A": Guard("A  no guard"),
    "B": Guard("B  max replicas only", max_replicas=12),
    "C": Guard("C  full guard", max_replicas=12, max_output_tokens=1_024,
               tenant_token_quota={"tenant-a": 300_000, "tenant-b": 200_000, "tenant-c": 80_000},
               alert_multiplier=3.0),
}


def tokens_per_min(t: Traffic, cap: int | None) -> int:
    out = t.output_tokens if cap is None else min(t.output_tokens, cap)
    return t.requests_per_min * (t.prompt_tokens + out)


@dataclass
class Result:
    guard: str
    attack: bool
    peak_replicas: int = 0
    gpu_minutes: int = 0
    cost_usd: float = 0.0
    legit_demand: dict[str, int] = field(default_factory=dict)   # during the attack window
    legit_served: dict[str, float] = field(default_factory=dict)
    attack_tokens_served: float = 0.0
    tokens_rejected: float = 0.0
    alert_minute: int | None = None
    revoke_minute: int | None = None

    @property
    def gpu_hours(self) -> float:
        return self.gpu_minutes / 60

    def served_pct(self, tenant: str | None = None) -> float:
        names = [tenant] if tenant else list(self.legit_demand)
        demand = sum(self.legit_demand[n] for n in names)
        return sum(self.legit_served[n] for n in names) / demand if demand else 1.0


def simulate(guard: Guard, *, attack: bool = True, cluster: Cluster = Cluster()) -> Result:
    res = Result(guard.name, attack)
    baseline = {t.tenant: tokens_per_min(t, guard.max_output_tokens) for t in LEGIT}
    replicas, over_streak, revoked = cluster.min_replicas, 0, False
    max_rep = min(guard.max_replicas or cluster.cluster_gpu_limit, cluster.cluster_gpu_limit)
    res.legit_demand = {t.tenant: 0 for t in LEGIT}
    res.legit_served = {t.tenant: 0.0 for t in LEGIT}

    for minute in range(MINUTES):
        flows = [(t, tokens_per_min(t, guard.max_output_tokens)) for t in LEGIT]
        attacking = attack and ATTACK_START <= minute < ATTACK_END and not revoked
        if attacking:
            flows.append((ATTACK, tokens_per_min(ATTACK, guard.max_output_tokens)))

        # Alerting looks at what each key ASKS for, before the quota cuts it.
        if guard.alert_multiplier and res.alert_minute is None:
            asked = sum(n for t, n in flows if t.tenant == ATTACK.tenant)
            over_streak = over_streak + 1 if asked > guard.alert_multiplier * baseline[ATTACK.tenant] else 0
            if over_streak >= guard.alert_after_minutes:
                res.alert_minute = minute
                res.revoke_minute = minute + guard.revoke_after_minutes
        if res.revoke_minute is not None and minute >= res.revoke_minute:
            revoked = True  # tenant-c moved to a new key; the leaked one is dead

        # Gateway: per-key quota. It cannot tell the attacker from tenant-c: same key.
        admitted: list[tuple[Traffic, float]] = []
        for tenant in sorted({t.tenant for t, _ in flows}):
            mine = [(t, n) for t, n in flows if t.tenant == tenant]
            asked = sum(n for _, n in mine)
            quota = (guard.tenant_token_quota or {}).get(tenant, asked)
            allowed = min(asked, quota)
            res.tokens_rejected += asked - allowed
            admitted += [(t, n * allowed / asked) for t, n in mine]

        # Autoscaler: scale on admitted load, bounded by max replicas and how fast nodes arrive.
        total = sum(n for _, n in admitted)
        desired = min(max(math.ceil(total / (cluster.tokens_per_gpu_min * cluster.target_utilization)),
                          cluster.min_replicas), max_rep)
        if desired > replicas:
            replicas = min(desired, replicas + cluster.scale_up_per_min)
        else:
            replicas = max(desired, replicas - cluster.scale_down_per_min)
        res.peak_replicas = max(res.peak_replicas, replicas)
        res.gpu_minutes += replicas

        # Serving: no fairness inside the engine; capacity is shared in proportion to admitted load.
        capacity = replicas * cluster.tokens_per_gpu_min
        share = min(1.0, capacity / total) if total else 1.0
        for t, n in admitted:
            if t.malicious:
                res.attack_tokens_served += n * share
            elif ATTACK_START <= minute < ATTACK_END:
                res.legit_served[t.tenant] += n * share
        if ATTACK_START <= minute < ATTACK_END:
            for t in LEGIT:
                res.legit_demand[t.tenant] += tokens_per_min(t, guard.max_output_tokens)

    res.cost_usd = round(res.gpu_minutes / 60 * cluster.usd_per_gpu_hour, 2)
    return res


def run_all() -> dict[str, tuple[Result, Result]]:
    """For each guard: (with attack, without attack)."""
    return {k: (simulate(g), simulate(g, attack=False)) for k, g in GUARDS.items()}


def main() -> None:
    print(f"Token flood on tenant-c's leaked key, minutes {ATTACK_START}-{ATTACK_END} of {MINUTES}: "
          f"{ATTACK.requests_per_min} req/min x ({ATTACK.prompt_tokens} prompt + {ATTACK.output_tokens} output) tokens")
    print(f"attack demand: {tokens_per_min(ATTACK, None):,} tokens/min uncapped, "
          f"{tokens_per_min(ATTACK, 1_024):,} with max_tokens=1024; "
          f"legit demand {sum(tokens_per_min(t, None) for t in LEGIT):,} tokens/min")
    print()
    head = f"{'guard':22} {'peak GPUs':>9} {'GPU-h':>7} {'cost':>9} {'extra cost':>10} {'legit served':>12}"
    print(head + f" {'a / b / c':>17} {'attack tok served':>17} {'rejected':>12}  alert/revoke")
    print("-" * 140)
    results = run_all()
    for k, (atk, calm) in results.items():
        per = " / ".join(f"{atk.served_pct(t):.0%}" for t in ("tenant-a", "tenant-b", "tenant-c"))
        alert = f"min {atk.alert_minute} / {atk.revoke_minute}" if atk.alert_minute is not None else "-"
        print(f"{atk.guard:22} {atk.peak_replicas:9d} {atk.gpu_hours:7.1f} {atk.cost_usd:9,.0f} "
              f"{atk.cost_usd - calm.cost_usd:10,.0f} {atk.served_pct():12.1%} {per:>17} "
              f"{atk.attack_tokens_served:17,.0f} {atk.tokens_rejected:12,.0f}  {alert}")
    print("\ncost in illustrative USD at $4 per GPU-hour; extra cost = same guard with the attack minus without it")
    per_hour = extra_cost_per_attack_hour(results["A"])
    print(f"A burns about ${per_hour:,.0f} extra per attack hour: about ${per_hour * 60:,.0f} over an unnoticed "
          "60-hour weekend. B is cheap but is a denial of service. C keeps both bill and users safe.")


def extra_cost_per_attack_hour(pair: tuple[Result, Result]) -> float:
    """(cost with attack - cost without) / hours of attack."""
    atk, calm = pair
    return (atk.cost_usd - calm.cost_usd) / ((ATTACK_END - ATTACK_START) / 60)


if __name__ == "__main__":
    main()
