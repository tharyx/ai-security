"""Chapter 03 solution: lists, dicts and sets.

An event is a dict like {"ts": "...", "result": "FAIL", "user": "alice@example.com", "ip": "203.0.113.66"}.
Run it:  python python-for-security-course/ch03-lists-dicts-and-sets/solutions/ex03_collections.py
"""

from __future__ import annotations

SAMPLE_EVENTS = [
    {"result": "FAIL", "user": "alice@example.com", "ip": "203.0.113.66"},
    {"result": "FAIL", "user": "alice@example.com", "ip": "203.0.113.66"},
    {"result": "FAIL", "user": "carol@example.com", "ip": "192.0.2.44"},
    {"result": "FAIL", "user": "dave@example.com", "ip": "192.0.2.44"},
    {"result": "SUCCESS", "user": "bob@example.com", "ip": "198.51.100.7"},
]


def failures_by_ip(events: list[dict]) -> dict[str, int]:
    """Count FAIL events per IP (GROUP BY ip)."""
    counts: dict[str, int] = {}
    for event in events:
        if event.get("result") == "FAIL":
            ip = event.get("ip", "unknown")
            counts[ip] = counts.get(ip, 0) + 1
    return counts


def noisy_ips(counts: dict[str, int], threshold: int) -> list[str]:
    """IPs with at least ``threshold`` failures, sorted (HAVING COUNT(*) >= n ORDER BY ip)."""
    return sorted(ip for ip, n in counts.items() if n >= threshold)


def users_per_ip(events: list[dict]) -> dict[str, set[str]]:
    """Distinct users that FAILED from each IP. Many users from one IP looks like password spraying."""
    seen: dict[str, set[str]] = {}
    for event in events:
        if event.get("result") == "FAIL":
            seen.setdefault(event.get("ip", "unknown"), set()).add(event["user"])
    return seen


def new_privileged(before: set[str], after: set[str]) -> set[str]:
    """Accounts that gained admin since the last snapshot (MINUS between two role snapshots)."""
    return after - before


if __name__ == "__main__":
    counts = failures_by_ip(SAMPLE_EVENTS)
    print(counts)
    print(noisy_ips(counts, 2))
    print({ip: sorted(users) for ip, users in users_per_ip(SAMPLE_EVENTS).items()})
    print(new_privileged({"alice"}, {"alice", "svc_backup"}))
