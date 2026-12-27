"""Lesson 03 exercise: lists, dicts and sets.

An event is a dict like {"result": "FAIL", "user": "alice@example.com", "ip": "203.0.113.66"}.
Check:  $env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex03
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
    """Count FAIL events per IP. Example: {'203.0.113.66': 2, '192.0.2.44': 2}"""
    # TODO: counts = {}; for each FAIL event: counts[ip] = counts.get(ip, 0) + 1
    raise NotImplementedError("TODO ex03: failures_by_ip")


def noisy_ips(counts: dict[str, int], threshold: int) -> list[str]:
    """IPs whose count is >= threshold, as a SORTED list."""
    # TODO: loop over counts.items(), keep the ip if n >= threshold, return sorted(...)
    raise NotImplementedError("TODO ex03: noisy_ips")


def users_per_ip(events: list[dict]) -> dict[str, set[str]]:
    """For FAIL events only: ip -> set of distinct users."""
    # TODO: seen.setdefault(ip, set()).add(user)
    raise NotImplementedError("TODO ex03: users_per_ip")


def new_privileged(before: set[str], after: set[str]) -> set[str]:
    """Names in `after` that were not in `before`."""
    # TODO: one set operator
    raise NotImplementedError("TODO ex03: new_privileged")


if __name__ == "__main__":
    counts = failures_by_ip(SAMPLE_EVENTS)
    print(counts)
    print(noisy_ips(counts, 2))
    print({ip: sorted(users) for ip, users in users_per_ip(SAMPLE_EVENTS).items()})
    print(new_privileged({"alice"}, {"alice", "svc_backup"}))
