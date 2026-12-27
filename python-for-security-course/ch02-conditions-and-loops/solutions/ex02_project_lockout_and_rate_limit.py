"""Chapter 02 mini-project solution: account lockout, a rate limiter and back-off delays.

Three small loops that every login service needs. Run it:
    python python-for-security-course/ch02-conditions-and-loops/solutions/ex02_project_lockout_and_rate_limit.py
"""

from __future__ import annotations


def lockout_states(results: list[str], max_failures: int = 5) -> list[str]:
    """The account state after each login attempt, for ONE account.

    "OK"       a SUCCESS before the lock (it resets the failure count)
    "FAILED"   a failure below the limit
    "LOCKED"   the failure that reaches the limit
    "BLOCKED"  every attempt after the lock, even a correct password
    Anything that is not "SUCCESS" counts as a failure (default deny).
    """
    states = []
    failures = 0
    locked = False
    for result in results:
        if locked:
            states.append("BLOCKED")
        elif result == "SUCCESS":
            failures = 0
            states.append("OK")
        else:
            failures += 1
            if failures >= max_failures:
                locked = True
                states.append("LOCKED")
            else:
                states.append("FAILED")
    return states


def allowed_requests(times: list[int], limit: int = 3, window: int = 60) -> list[bool]:
    """Fixed-window rate limit: at most ``limit`` requests per ``window`` seconds.

    ``times`` are whole seconds in order. The window of a request is ``t // window``.
    """
    decisions = []
    current_window = None
    count = 0
    for t in times:
        w = t // window
        if w != current_window:
            current_window = w
            count = 0
        if count < limit:
            count += 1
            decisions.append(True)
        else:
            decisions.append(False)
    return decisions


def retry_delays(failures: int, base: int = 1, cap: int = 60) -> list[int]:
    """Exponential back-off: the delay in seconds after failure 1, 2, 3 ... doubling, never above ``cap``."""
    delays = []
    delay = base
    n = 0
    while n < failures:
        delays.append(min(delay, cap))
        delay *= 2
        n += 1
    return delays


if __name__ == "__main__":
    print(lockout_states(["FAIL"] * 5 + ["SUCCESS"]))
    print(allowed_requests([0, 1, 2, 3, 61, 62]))
    print(retry_delays(8))
