"""Chapter 01 solution: values, types and strings.

All values are FAKE. Run it:  python python-for-security-course/ch01-values-types-and-strings/solutions/ex01_values_strings.py
"""

from __future__ import annotations


def normalise_username(raw: str) -> str:
    """Return the username without surrounding spaces and in lower case.

    ' Alice@Example.COM ' and 'alice@example.com' must be the same user, or an
    allowlist or a lockout counter can be bypassed by changing the case.
    """
    return raw.strip().lower()


def mask_secret(value: str, keep: int = 4) -> str:
    """Hide all but the last ``keep`` characters, so a log line never shows a full secret."""
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]


def login_summary(user: str, failures: int, locked: bool) -> str:
    """Build one log line with an f-string (Python's answer to PL/SQL ``||``)."""
    return f"user={user} failures={failures} locked={locked}"


def is_long_enough(password: str, minimum: int = 12) -> bool:
    """Length check only (a real policy also checks breached-password lists)."""
    return len(password) >= minimum


if __name__ == "__main__":
    print(normalise_username("  Alice@Example.COM "))
    print(mask_secret("sk-test-FAKE-1234abcd"))
    print(login_summary("alice@example.com", 6, True))
    print(is_long_enough("tiger"), is_long_enough("correct-horse-battery"))
