"""Chapter 01 exercise: values, types and strings.

Replace each `raise NotImplementedError` with your code. Check your work with:
    $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch01-values-types-and-strings -k ex01
All values are FAKE. You can also just run:  python python-for-security-course/ch01-values-types-and-strings/exercises/ex01_values_strings.py
"""

from __future__ import annotations


def normalise_username(raw: str) -> str:
    """Return the username without surrounding spaces and in lower case.

    ' Alice@Example.COM ' -> 'alice@example.com'
    """
    # TODO: use two string methods, chained: .strip() then .lower()
    raise NotImplementedError("TODO ex01: normalise_username")


def mask_secret(value: str, keep: int = 4) -> str:
    """Hide all but the last `keep` characters.

    'sk-test-FAKE-1234abcd' -> '*****************abcd'
    'abc' (shorter than keep) -> '***'
    """
    # TODO: len(value) gives the length; "*" * 3 gives "***"; value[-4:] gives the last 4 characters
    raise NotImplementedError("TODO ex01: mask_secret")


def login_summary(user: str, failures: int, locked: bool) -> str:
    """Return exactly: 'user=<user> failures=<failures> locked=<locked>'"""
    # TODO: use an f-string: f"user={user} ..."
    raise NotImplementedError("TODO ex01: login_summary")


def is_long_enough(password: str, minimum: int = 12) -> bool:
    """True if the password has at least `minimum` characters."""
    # TODO: one line with len() and >=
    raise NotImplementedError("TODO ex01: is_long_enough")


if __name__ == "__main__":
    print(normalise_username("  Alice@Example.COM "))
    print(mask_secret("sk-test-FAKE-1234abcd"))
    print(login_summary("alice@example.com", 6, True))
    print(is_long_enough("tiger"), is_long_enough("correct-horse-battery"))
