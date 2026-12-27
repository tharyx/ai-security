"""Chapter 02 solution: conditions and loops.

Run it:  python python-for-security-course/ch02-conditions-and-loops/solutions/ex02_conditions_loops.py
"""

from __future__ import annotations


def decide(role: str, action: str, mfa_passed: bool) -> str:
    """Return "ALLOW", "DENY" or "STEP_UP" (ask for MFA).

    Rules: viewer may read; analyst may read and write; admin may read, write and
    delete. Write and delete need MFA. Anything unknown is denied (default deny).
    """
    if role == "admin":
        allowed = action in ("read", "write", "delete")
    elif role == "analyst":
        allowed = action in ("read", "write")
    elif role == "viewer":
        allowed = action == "read"
    else:
        allowed = False  # unknown role: deny, never "allow by accident"

    if not allowed:
        return "DENY"
    if action in ("write", "delete") and not mfa_passed:
        return "STEP_UP"
    return "ALLOW"


def count_failures(results: list[str]) -> int:
    """Count "FAIL" entries, like SELECT COUNT(*) ... WHERE result = 'FAIL'."""
    total = 0
    for result in results:
        if result == "FAIL":
            total += 1
    return total


def brute_force_then_success(results: list[str], threshold: int = 5) -> bool:
    """True if ``threshold`` or more FAILs in a row are followed by a SUCCESS."""
    streak = 0
    for result in results:
        if result == "FAIL":
            streak += 1
        elif result == "SUCCESS":
            if streak >= threshold:
                return True
            streak = 0
        else:
            streak = 0  # LOCKED or anything else breaks the streak
    return False


if __name__ == "__main__":
    print(decide("analyst", "delete", True), decide("admin", "delete", False), decide("intern", "read", True))
    sample = ["FAIL"] * 6 + ["SUCCESS"]
    print(count_failures(sample), brute_force_then_success(sample))
