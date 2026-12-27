"""Chapter 00 exercise: your first script, a tiny environment report.

Replace each `raise NotImplementedError` with your code. Check your work with:
    $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch00-setup-and-how-to-learn
"""

from __future__ import annotations

import platform
import sys


def python_version_ok(version: tuple[int, ...] = tuple(sys.version_info[:3]), minimum: tuple[int, int] = (3, 11)) -> bool:
    """True if `version` is at least `minimum`. Tuples compare item by item: (3, 12, 1) >= (3, 11)."""
    # TODO: one line with >=  (tuple(version) so a list also works)
    raise NotImplementedError("TODO ex00: python_version_ok")


def in_virtualenv() -> bool:
    """True when this Python runs from a virtual environment such as the repo's .venv."""
    # TODO: compare sys.prefix with sys.base_prefix
    raise NotImplementedError("TODO ex00: in_virtualenv")


def environment_report() -> str:
    """One line: 'python=3.12.1 venv=True os=Windows'.

    Use platform.python_version(), in_virtualenv() and platform.system() in an f-string.
    """
    raise NotImplementedError("TODO ex00: environment_report")


if __name__ == "__main__":
    print(environment_report())
    if not python_version_ok():
        print("Python 3.11 or newer is recommended for this course.")
