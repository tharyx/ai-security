"""Chapter 00 solution: your first script, a tiny environment report.

Run it:  python python-for-security-course/ch00-setup-and-how-to-learn/solutions/ex00_first_steps.py
"""

from __future__ import annotations

import platform
import sys


def python_version_ok(version: tuple[int, ...] = tuple(sys.version_info[:3]), minimum: tuple[int, int] = (3, 11)) -> bool:
    """True if ``version`` is at least ``minimum``. Tuples compare item by item: (3, 12, 1) >= (3, 11)."""
    return tuple(version) >= minimum


def in_virtualenv() -> bool:
    """True when this Python runs from a virtual environment such as the repo's .venv."""
    return sys.prefix != sys.base_prefix


def environment_report() -> str:
    """One line: 'python=3.12.1 venv=True os=Windows'."""
    return f"python={platform.python_version()} venv={in_virtualenv()} os={platform.system()}"


if __name__ == "__main__":
    print(environment_report())
    if not python_version_ok():
        print("Python 3.11 or newer is recommended for this course.")
