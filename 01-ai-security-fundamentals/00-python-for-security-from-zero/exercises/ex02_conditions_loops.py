"""Lesson 02 exercise: conditions and loops.

Check:  $env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex02
"""

from __future__ import annotations


def decide(role: str, action: str, mfa_passed: bool) -> str:
    """Return "ALLOW", "DENY" or "STEP_UP" (ask for MFA).

    viewer: read. analyst: read, write. admin: read, write, delete.
    write and delete need MFA: allowed but no MFA -> "STEP_UP".
    Unknown role or action -> "DENY" (default deny).
    """
    # TODO: an if / elif / else on role that sets allowed = True or False
    # TODO: then: not allowed -> "DENY"; sensitive action without MFA -> "STEP_UP"; else "ALLOW"
    raise NotImplementedError("TODO ex02: decide")


def count_failures(results: list[str]) -> int:
    """How many entries are exactly "FAIL"?"""
    # TODO: total = 0, a for loop, an if, total += 1
    raise NotImplementedError("TODO ex02: count_failures")


def brute_force_then_success(results: list[str], threshold: int = 5) -> bool:
    """True if `threshold` or more "FAIL" in a row are directly followed by "SUCCESS".

    Any other value (for example "LOCKED") resets the streak.
    """
    # TODO: keep a `streak` counter; FAIL adds 1; SUCCESS checks the streak then resets it
    raise NotImplementedError("TODO ex02: brute_force_then_success")


if __name__ == "__main__":
    print(decide("analyst", "delete", True), decide("admin", "delete", False), decide("intern", "read", True))
    sample = ["FAIL"] * 6 + ["SUCCESS"]
    print(count_failures(sample), brute_force_then_success(sample))
