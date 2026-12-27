"""Chapter 02 mini-project: account lockout, a rate limiter and back-off delays.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch02-conditions-and-loops -k project
"""

from __future__ import annotations


def lockout_states(results: list[str], max_failures: int = 5) -> list[str]:
    """Return the account state after each login attempt, for ONE account.

    "OK"       a SUCCESS before the lock (it resets the failure count)
    "FAILED"   a failure below the limit
    "LOCKED"   the failure that reaches the limit
    "BLOCKED"  every attempt after the lock, even a correct password
    Anything that is not "SUCCESS" counts as a failure (default deny).

    ["FAIL"] * 5 + ["SUCCESS"] -> ["FAILED", "FAILED", "FAILED", "FAILED", "LOCKED", "BLOCKED"]
    """
    # TODO: three variables before the loop: states = [], failures = 0, locked = False
    # TODO: inside the loop: if locked ... elif result == "SUCCESS" ... else (a failure) ...
    raise NotImplementedError("TODO ex02 project: lockout_states")


def allowed_requests(times: list[int], limit: int = 3, window: int = 60) -> list[bool]:
    """Fixed-window rate limit: at most `limit` requests per `window` seconds.

    `times` are whole seconds, in order. The window number of a request is t // window.
    [0, 1, 2, 3, 61, 62] with limit=3 -> [True, True, True, False, True, True]
    """
    # TODO: keep current_window and count; reset count when t // window changes
    raise NotImplementedError("TODO ex02 project: allowed_requests")


def retry_delays(failures: int, base: int = 1, cap: int = 60) -> list[int]:
    """Exponential back-off: the delay after failure 1, 2, 3 ... doubling each time, never above `cap`.

    retry_delays(4) -> [1, 2, 4, 8]
    """
    # TODO: a while loop; min(delay, cap); delay *= 2
    raise NotImplementedError("TODO ex02 project: retry_delays")


if __name__ == "__main__":
    print(lockout_states(["FAIL"] * 5 + ["SUCCESS"]))
    print(allowed_requests([0, 1, 2, 3, 61, 62]))
    print(retry_delays(8))
