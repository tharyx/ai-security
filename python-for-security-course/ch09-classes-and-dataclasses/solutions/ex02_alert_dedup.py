"""Chapter 09, exercise 02: deduplicate alerts by key.

A noisy rule can fire 500 times on the same host in an hour. A SOC analyst wants
ONE line: "rule R on host H, 500 times, first at t1, last at t2". That is what a
SIEM's "group by" or "suppression" does. Here we build it with two small classes:

- Alert:       one raw event (mutable is fine, it is input).
- AlertGroup:  the summary for one (rule, host) key. Built from Alerts (composition).
"""

from dataclasses import dataclass, field


@dataclass
class Alert:
    rule: str
    host: str
    ts: int                  # seconds since epoch (fake, small numbers in tests)
    count: int = 1           # some sources pre-aggregate: "this happened 3 times"

    def dedup_key(self) -> tuple[str, str]:
        """Same rule + same host (case-insensitive host) = same group."""
        return (self.rule, self.host.strip().lower())


@dataclass
class AlertGroup:
    rule: str
    host: str
    first_ts: int
    last_ts: int
    count: int = 0
    sample_ts: list[int] = field(default_factory=list)   # never `= []` (shared list bug)

    def add(self, alert: Alert, *, max_samples: int = 3) -> None:
        self.first_ts = min(self.first_ts, alert.ts)
        self.last_ts = max(self.last_ts, alert.ts)
        self.count += alert.count
        if len(self.sample_ts) < max_samples:
            self.sample_ts.append(alert.ts)

    @property
    def duration(self) -> int:
        return self.last_ts - self.first_ts


def dedupe(alerts: list[Alert], *, max_samples: int = 3) -> list[AlertGroup]:
    """Group alerts by Alert.dedup_key(). Return groups ordered by first_ts, then key."""
    groups: dict[tuple[str, str], AlertGroup] = {}
    for alert in alerts:
        key = alert.dedup_key()
        group = groups.get(key)
        if group is None:
            group = AlertGroup(rule=key[0], host=key[1], first_ts=alert.ts, last_ts=alert.ts)
            groups[key] = group
        group.add(alert, max_samples=max_samples)
    return sorted(groups.values(), key=lambda g: (g.first_ts, g.rule, g.host))


def noisiest(groups: list[AlertGroup], n: int = 1) -> list[AlertGroup]:
    """Top-n groups by count (ties: earlier first_ts first)."""
    return sorted(groups, key=lambda g: (-g.count, g.first_ts))[:n]


if __name__ == "__main__":
    raw = [
        Alert("BRUTE_FORCE", "vpn-01", 100),
        Alert("BRUTE_FORCE", "VPN-01", 160, count=4),
        Alert("NEW_ADMIN", "dc-01", 120),
        Alert("BRUTE_FORCE", "vpn-01", 130),
    ]
    for g in dedupe(raw):
        print(g.rule, g.host, "count", g.count, "first", g.first_ts, "last", g.last_ts)
