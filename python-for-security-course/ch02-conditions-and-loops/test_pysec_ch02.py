"""Tests for chapter 02 of the Python for Security course (conditions and loops).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch02-conditions-and-loops -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch02-conditions-and-loops -v

PYSEC_ANSWERS may be "solutions" (default), "exercises", or an absolute path to a folder
that holds files with the same names. It is resolved relative to this chapter folder.
The old name PYZERO_DIR (from the 8-lesson starter path) still works when PYSEC_ANSWERS
is not set.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EXERCISE_NAMES = ["ex02_conditions_loops", "ex02_project_lockout_and_rate_limit"]


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS") or os.environ.get("PYZERO_DIR") or "solutions"
    p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str, folder: Path | None = None):
    folder = folder or answers_dir()
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{folder.name}_{name}", folder / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------- the starter files themselves -------------------------------------------

@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch02_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch02_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


@pytest.fixture
def ex02():
    return load("ex02_conditions_loops")


@pytest.fixture
def project():
    return load("ex02_project_lockout_and_rate_limit")


# ---------- ex02 conditions and loops --------------------------------------------

@pytest.mark.parametrize("role,action,mfa,expected", [
    ("viewer", "read", False, "ALLOW"),
    ("viewer", "write", True, "DENY"),
    ("analyst", "write", True, "ALLOW"),
    ("analyst", "write", False, "STEP_UP"),
    ("analyst", "delete", True, "DENY"),
    ("admin", "delete", True, "ALLOW"),
    ("admin", "delete", False, "STEP_UP"),
    ("intern", "read", True, "DENY"),
    ("admin", "drop_table", True, "DENY"),
    ("Admin", "read", True, "DENY"),
])
def test_ex02_decide_defaults_to_deny(ex02, role, action, mfa, expected):
    assert ex02.decide(role, action, mfa) == expected


def test_ex02_count_failures(ex02):
    assert ex02.count_failures(["FAIL", "SUCCESS", "FAIL", "LOCKED"]) == 2
    assert ex02.count_failures([]) == 0


def test_ex02_brute_force_then_success(ex02):
    assert ex02.brute_force_then_success(["FAIL"] * 5 + ["SUCCESS"]) is True
    assert ex02.brute_force_then_success(["FAIL"] * 4 + ["SUCCESS"]) is False
    assert ex02.brute_force_then_success(["FAIL"] * 3 + ["LOCKED"] + ["FAIL"] * 2 + ["SUCCESS"]) is False
    assert ex02.brute_force_then_success(["FAIL"] * 6) is False
    assert ex02.brute_force_then_success(["FAIL", "FAIL", "SUCCESS"], threshold=2) is True


# ---------- mini-project: lockout, rate limit, back-off ----------------------------

def test_ex02_project_lockout_blocks_even_the_right_password(project):
    assert project.lockout_states(["FAIL"] * 5 + ["SUCCESS"]) == ["FAILED"] * 4 + ["LOCKED", "BLOCKED"]


def test_ex02_project_success_resets_the_count(project):
    assert project.lockout_states(["FAIL", "FAIL", "SUCCESS", "FAIL"]) == ["FAILED", "FAILED", "OK", "FAILED"]
    assert project.lockout_states(["FAIL"] * 4 + ["SUCCESS"] + ["FAIL"] * 4) == ["FAILED"] * 4 + ["OK"] + ["FAILED"] * 4


def test_ex02_project_unknown_results_count_as_failures(project):
    assert project.lockout_states(["ERROR", "TIMEOUT", "FAIL"], max_failures=3) == ["FAILED", "FAILED", "LOCKED"]
    assert project.lockout_states(["FAIL"] * 3, max_failures=2) == ["FAILED", "LOCKED", "BLOCKED"]
    assert project.lockout_states([]) == []


def test_ex02_project_rate_limit_per_window(project):
    assert project.allowed_requests([0, 1, 2, 3, 61, 62]) == [True, True, True, False, True, True]
    assert project.allowed_requests([0, 59, 60, 119, 120], limit=1) == [True, False, True, False, True]
    assert project.allowed_requests([]) == []


def test_ex02_project_rate_limit_burst_is_cut(project):
    assert project.allowed_requests([5] * 10, limit=3).count(True) == 3


def test_ex02_project_backoff_doubles_and_is_capped(project):
    assert project.retry_delays(4) == [1, 2, 4, 8]
    assert project.retry_delays(8, cap=60) == [1, 2, 4, 8, 16, 32, 60, 60]
    assert project.retry_delays(3, base=5, cap=12) == [5, 10, 12]
    assert project.retry_delays(0) == []
