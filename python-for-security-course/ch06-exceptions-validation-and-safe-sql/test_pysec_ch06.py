"""Tests for chapter 06 of the Python for Security course (exceptions, validation and safe SQL).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch06-exceptions-validation-and-safe-sql -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch06-exceptions-validation-and-safe-sql -v

PYSEC_ANSWERS may be "solutions" (default), "exercises", or an absolute path to a folder
that holds files with the same names. It is resolved relative to this chapter folder.
The old name PYZERO_DIR (from the 8-lesson starter path) still works when PYSEC_ANSWERS
is not set.
"""

from __future__ import annotations

import json
import sqlite3
import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EXERCISE_NAMES = ["ex06_exceptions_sql", "ex06_project_safe_user_api"]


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
def test_ch06_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch06_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


@pytest.fixture
def ex06():
    return load("ex06_exceptions_sql")


@pytest.fixture
def project():
    return load("ex06_project_safe_user_api")


# ---------- ex06 exceptions, validation and SQL ----------------------------------

def test_ex06_parse_port(ex06):
    assert ex06.parse_port(" 443 ") == 443
    for bad in ("abc", "", "0", "70000", "-1"):
        with pytest.raises(ValueError):
            ex06.parse_port(bad)


@pytest.mark.parametrize("name", ["ab", "1alice", "alice smith", "x' OR '1'='1", "al;ce", "a" * 33, "ālice"])
def test_ex06_validate_username_rejects(ex06, name):
    with pytest.raises(ValueError):
        ex06.validate_username(name)


def test_ex06_validate_username_accepts_and_lowercases(ex06):
    assert ex06.validate_username("Alice.Smith_2") == "alice.smith_2"


def test_ex06_string_concatenation_is_injectable(ex06):
    db = ex06.make_demo_db()
    assert len(ex06.find_user_unsafe(db, "x' OR '1'='1")) == 3  # every row comes back


def test_ex06_bind_variable_is_not(ex06):
    db = ex06.make_demo_db()
    assert ex06.find_user_safe(db, "x' OR '1'='1") == []
    assert ex06.find_user_safe(db, "bob") == [("bob", "analyst")]


def test_ex06_safe_function_survives_a_drop_table_attempt(ex06):
    db = ex06.make_demo_db()
    ex06.find_user_safe(db, "bob'; DROP TABLE users; --")
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 3


def test_ex06_lookup_gives_a_short_safe_error(ex06):
    db = ex06.make_demo_db()
    assert ex06.lookup(db, "Alice") == {"ok": True, "rows": [("alice", "admin")]}
    assert ex06.lookup(db, "x' OR '1'='1") == {"ok": False, "error": "invalid username"}
    assert isinstance(db, sqlite3.Connection)


# ---------- mini-project: a safe user API -----------------------------------------

def test_ex06_project_search_binds_the_value_and_sorts_by_an_allowlisted_column(project):
    db = project.make_db()
    assert project.search_users(db, "admin") == [("alice", "admin"), ("zara", "admin")]
    assert project.search_users(db, "admin", "created") == [("zara", "admin"), ("alice", "admin")]


@pytest.mark.parametrize("role,sort", [
    ("admin' OR '1'='1", "name"),
    ("ADMIN", "name"),
    ("admin", "username; DROP TABLE users"),
    ("admin", "api_key"),
    ("admin", "(SELECT api_key FROM users LIMIT 1)"),
])
def test_ex06_project_search_rejects_injection_in_value_and_identifier(project, role, sort):
    db = project.make_db()
    with pytest.raises(ValueError):
        project.search_users(db, role, sort)
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 4


def test_ex06_project_create_user(project):
    db = project.make_db()
    assert project.create_user(db, "Dave", "viewer") == {"ok": True, "username": "dave"}
    assert project.create_user(db, "dave", "viewer") == {"ok": False, "error": "user already exists"}
    assert project.create_user(db, "x'); DROP TABLE users; --", "viewer") == {"ok": False, "error": "invalid input"}
    assert project.create_user(db, "mallory", "superuser") == {"ok": False, "error": "invalid input"}
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 5


def test_ex06_project_handle_never_leaks_sql_errors_or_keys(project):
    db = project.make_db()
    answers = [
        project.handle(db, {"op": "search", "role": "admin", "sort": "username; DROP TABLE users"}),
        project.handle(db, {"op": "search", "role": "admin"}),
        project.handle(db, {"op": "create", "username": "a", "role": "viewer"}),
        project.handle(db, {"op": "drop"}),
        project.handle(db, {}),
    ]
    text = json.dumps(answers)  # every answer must be JSON-safe
    for word in ("SELECT", "Traceback", "sqlite3", "FAKE-KEY", "DROP TABLE"):
        assert word not in text
    assert answers[0] == {"ok": False, "error": "invalid input"}
    assert answers[1] == {"ok": True, "rows": [["alice", "admin"], ["zara", "admin"]]}
    assert answers[3] == answers[4] == {"ok": False, "error": "unknown operation"}
