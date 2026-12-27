"""Chapter 14, exercise 2: brute force vs password spray, over a sliding time window.

  brute force    : ONE source tries ONE account many times        (many tries, 1 user)
  password spray : ONE source tries MANY accounts a few times each (few tries per user, many users)
  success after failures : the same source then logs in            (the one that should page someone)

Events are any objects with .ts (aware datetime), .user, .src_ip and .success,
for example the AuthEvent from exercise 1.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts -k ex02
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta


def _failures_by(events, key):
    groups = defaultdict(list)
    for e in events:
        if not e.success:
            groups[key(e)].append(e)
    for evs in groups.values():
        evs.sort(key=lambda e: e.ts)
    return groups


def detect_bruteforce(events, threshold: int = 10, window: timedelta = timedelta(minutes=5)) -> list[dict]:
    """One alert per (src_ip, user) whose failures reach `threshold` inside any `window`.

    Alert: {"type": "brute-force", "src_ip", "user", "count", "first", "last"} (count = failures in that window).
    """
    # TODO: for (ip, user), evs in sorted(_failures_by(events, lambda e: (e.src_ip, e.user)).items()):
    #         win = deque(); for e in evs: append e; popleft while e.ts - win[0].ts > window
    #         when len(win) >= threshold: append the alert dict and break (one alert per pair)
    raise NotImplementedError("TODO ch14 ex02: detect_bruteforce")


def detect_spray(events, min_users: int = 5, window: timedelta = timedelta(minutes=10),
                 max_attempts_per_user: int = 3) -> list[dict]:
    """One alert per src_ip that fails against >= min_users DISTINCT users inside a window,
    while no single user in that window got more than max_attempts_per_user tries.

    Alert: {"type": "password-spray", "src_ip", "users" (sorted), "count", "first", "last"}.
    """
    # TODO: group failures by src_ip (sorted); same sliding window as brute force
    #       per_user = Counter(x.user for x in win)
    #       fire when len(per_user) >= min_users and max(per_user.values()) <= max_attempts_per_user
    #       alert keys: type, src_ip, users (sorted), count, first, last
    raise NotImplementedError("TODO ch14 ex02: detect_spray")


def success_after_failures(events, min_failures: int = 5, window: timedelta = timedelta(minutes=15)) -> list[dict]:
    """A success from a src_ip that had >= min_failures failures (any users) in the window before it.

    Alert: {"type": "success-after-failures", "src_ip", "user" (who logged in), "failures", "at"}.
    """
    # TODO: group ALL events by src_ip and sort each group by ts
    #       for each success: failures before it from that ip within `window`
    #       if there are >= min_failures: alert {type, src_ip, user, failures, at}
    raise NotImplementedError("TODO ch14 ex02: success_after_failures")


def classify_attacks(events) -> list[dict]:
    """All three detectors, sorted by the time the alert started."""
    # TODO: the three detectors together, sorted by (a.get('first') or a.get('at'), a['type'])
    raise NotImplementedError("TODO ch14 ex02: classify_attacks")


if __name__ == "__main__":
    import importlib.util
    from pathlib import Path

    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("ex01_for_ex02", here / "ex01_auth_log_parser.py")
    ex01 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ex01)
    events = list(ex01.iter_auth_events(ex01.open_log(here.parent / "data" / "auth.log")))
    for a in classify_attacks(events):
        print({k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in a.items()})
