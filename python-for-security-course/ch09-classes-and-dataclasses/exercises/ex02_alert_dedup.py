"""Chapter 09, exercise 02: deduplicate alerts by key.

A noisy rule can fire 500 times on the same host in an hour. A SOC analyst wants
ONE line: "rule R on host H, 500 times, first at t1, last at t2". That is what a
SIEM's "group by" or "suppression" does. Build it with two small classes:

- Alert:       one raw event.
- AlertGroup:  the summary for one (rule, host) key. Built from Alerts (composition).

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch09-classes-and-dataclasses -k ex02
"""

from dataclasses import dataclass, field


@dataclass
class Alert:
    rule: str
    host: str
    ts: int                  # seconds since epoch (fake, small numbers in tests)
    count: int = 1           # some sources pre-aggregate: "this happened 3 times"

    def dedup_key(self) -> tuple[str, str]:
        """TODO: (rule, host stripped and lower-cased). 'VPN-01' and 'vpn-01' are one host."""
        raise NotImplementedError


@dataclass
class AlertGroup:
    rule: str
    host: str
    first_ts: int
    last_ts: int
    count: int = 0
    # Given: a list default needs field(default_factory=list), never `= []`.
    # Why? Section 3 of the README (the shared-list trap).
    sample_ts: list[int] = field(default_factory=list)

    def add(self, alert: Alert, *, max_samples: int = 3) -> None:
        """TODO: widen first_ts/last_ts, add alert.count to count, and append alert.ts
        to sample_ts while it holds fewer than max_samples items."""
        raise NotImplementedError

    @property
    def duration(self) -> int:
        """TODO: last_ts - first_ts."""
        raise NotImplementedError


def dedupe(alerts: list[Alert], *, max_samples: int = 3) -> list[AlertGroup]:
    """TODO: group alerts by alert.dedup_key() into AlertGroup objects (a dict of
    key -> group helps). New group: first_ts = last_ts = alert.ts, count 0, then .add().
    Return the groups sorted by (first_ts, rule, host)."""
    raise NotImplementedError


def noisiest(groups: list[AlertGroup], n: int = 1) -> list[AlertGroup]:
    """TODO: top-n groups by count, highest first (ties: earlier first_ts first)."""
    raise NotImplementedError


if __name__ == "__main__":
    raw = [
        Alert("BRUTE_FORCE", "vpn-01", 100),
        Alert("BRUTE_FORCE", "VPN-01", 160, count=4),
        Alert("NEW_ADMIN", "dc-01", 120),
        Alert("BRUTE_FORCE", "vpn-01", 130),
    ]
    for g in dedupe(raw):
        print(g.rule, g.host, "count", g.count, "first", g.first_ts, "last", g.last_ts)
