"""Tests for chapter 01 of the Python for Security course (values, types and strings).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch01-values-types-and-strings -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch01-values-types-and-strings -v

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
EXERCISE_NAMES = ["ex01_values_strings", "ex01_project_audit_line"]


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
def test_ch01_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch01_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


@pytest.fixture
def ex01():
    return load("ex01_values_strings")


@pytest.fixture
def project():
    return load("ex01_project_audit_line")


# ---------- ex01 values, types and strings ---------------------------------------

def test_ex01_normalise_username_makes_case_and_spaces_irrelevant(ex01):
    assert ex01.normalise_username("  Alice@Example.COM ") == "alice@example.com"
    assert ex01.normalise_username("bob") == "bob"


def test_ex01_normalise_username_is_idempotent(ex01):
    once = ex01.normalise_username(" Carol@Example.com\t")
    assert ex01.normalise_username(once) == once == "carol@example.com"


def test_ex01_mask_secret_keeps_only_the_tail(ex01):
    assert ex01.mask_secret("sk-test-FAKE-1234abcd") == "*" * 17 + "abcd"
    assert ex01.mask_secret("abc") == "***"
    assert ex01.mask_secret("FAKE-12345678", keep=2) == "*" * 11 + "78"


def test_ex01_mask_secret_of_an_empty_string_is_empty(ex01):
    assert ex01.mask_secret("") == ""


def test_ex01_login_summary_is_an_exact_log_line(ex01):
    assert ex01.login_summary("alice@example.com", 6, True) == "user=alice@example.com failures=6 locked=True"


def test_ex01_is_long_enough(ex01):
    assert ex01.is_long_enough("tiger") is False
    assert ex01.is_long_enough("x" * 12) is True
    assert ex01.is_long_enough("short", minimum=4) is True


# ---------- mini-project: a safe audit-log line ------------------------------------

def test_ex01_project_clean_value_stops_a_forged_log_line(project):
    forged = "bob\n2026-12-01T09:00:00Z SUCCESS user=admin@example.com ip=192.0.2.1"
    out = project.clean_value(forged)
    assert "\n" not in out and "\r" not in out
    assert out.startswith("bob 2026-12-01T09:00:00Z SUCCESS")
    assert out.endswith("...") and len(out) == 43


def test_ex01_project_clean_value_handles_numbers_tabs_and_crlf(project):
    assert project.clean_value(42) == "42"
    assert project.clean_value("  x\t") == "x"
    assert project.clean_value("a\r\nb") == "a  b"
    assert project.clean_value("short", limit=10) == "short"


def test_ex01_project_is_sensitive_ignores_case_and_finds_words_inside_names(project):
    assert project.is_sensitive("API_KEY") is True
    assert project.is_sensitive("db_password") is True
    assert project.is_sensitive("session_token") is True
    assert project.is_sensitive("user") is False
    assert project.is_sensitive("action") is False


def test_ex01_project_field_masks_and_quotes(project):
    assert project.field("password", "FAKE-pass-123") == "password=" + "*" * 9 + "-123"
    assert project.field("action", "export user=admin") == 'action="export user=admin"'
    assert project.field("action", 'say "hi"') == "action=\"say 'hi'\""
    assert project.field("user", "alice") == "user=alice"


def test_ex01_project_audit_line_is_one_safe_line(project):
    line = project.audit_line(" Alice@Example.COM ", "export\nuser=admin", "sk-test-FAKE-1234abcd")
    assert line == 'user=alice@example.com action="export user=admin" api_key=' + "*" * 17 + "abcd"
    assert "\n" not in line and "1234abcd" not in line


def test_ex01_project_audit_line_never_contains_the_full_key(project):
    key = "sk-test-FAKE-" + "0" * 30
    assert key not in project.audit_line("bob", "login", key)
