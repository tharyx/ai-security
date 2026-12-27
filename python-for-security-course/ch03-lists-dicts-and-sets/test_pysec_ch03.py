"""Tests for chapter 03 of the Python for Security course (lists, dicts and sets).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -v

PYSEC_ANSWERS may be "solutions" (default), "exercises", or an absolute path to a folder
that holds files with the same names. It is resolved relative to this chapter folder.
The old name PYZERO_DIR (from the 8-lesson starter path) still works when PYSEC_ANSWERS
is not set.
"""

from __future__ import annotations

import copy
import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EXERCISE_NAMES = ["ex03_collections", "ex03_project_grant_diff"]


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
def test_ch03_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch03_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


@pytest.fixture
def ex03():
    return load("ex03_collections")


@pytest.fixture
def project():
    return load("ex03_project_grant_diff")


# ---------- ex03 lists, dicts and sets -------------------------------------------

def test_ex03_failures_by_ip(ex03):
    assert ex03.failures_by_ip(ex03.SAMPLE_EVENTS) == {"203.0.113.66": 2, "192.0.2.44": 2}
    assert ex03.failures_by_ip([]) == {}


def test_ex03_noisy_ips_is_sorted(ex03):
    assert ex03.noisy_ips({"203.0.113.66": 6, "192.0.2.44": 4, "198.51.100.7": 1}, 4) == ["192.0.2.44", "203.0.113.66"]


def test_ex03_noisy_ips_threshold_is_inclusive(ex03):
    assert ex03.noisy_ips({"192.0.2.44": 4}, 4) == ["192.0.2.44"]
    assert ex03.noisy_ips({"192.0.2.44": 3}, 4) == []


def test_ex03_users_per_ip_finds_the_spray(ex03):
    seen = ex03.users_per_ip(ex03.SAMPLE_EVENTS)
    assert seen["192.0.2.44"] == {"carol@example.com", "dave@example.com"}
    assert seen["203.0.113.66"] == {"alice@example.com"}  # many tries, ONE user: brute force, not spray
    assert "198.51.100.7" not in seen


def test_ex03_new_privileged(ex03):
    assert ex03.new_privileged({"alice"}, {"alice", "svc_backup"}) == {"svc_backup"}
    assert ex03.new_privileged({"alice", "carol"}, {"alice"}) == set()


def test_ex03_new_privileged_does_not_change_its_inputs(ex03):
    before, after = {"alice"}, {"alice", "svc_backup"}
    ex03.new_privileged(before, after)
    assert before == {"alice"} and after == {"alice", "svc_backup"}


# ---------- mini-project: privilege snapshot diff ----------------------------------

def test_ex03_project_diff_grants_on_the_sample(project):
    diff = project.diff_grants(project.BEFORE, project.AFTER)
    assert diff["added"] == {"bob": ["dba"], "carol": ["approve_payment"], "svc_etl": ["create_user", "grant_role", "read"]}
    assert diff["removed"] == {"dave": ["read"]}
    assert diff["new_users"] == ["svc_etl"]
    assert diff["gone_users"] == ["dave"]


def test_ex03_project_no_change_means_empty_diff(project):
    assert project.diff_grants(project.AFTER, project.AFTER) == {"added": {}, "removed": {}, "new_users": [], "gone_users": []}


def test_ex03_project_diff_does_not_change_the_snapshots(project):
    before, after = copy.deepcopy(project.BEFORE), copy.deepcopy(project.AFTER)
    project.diff_grants(before, after)
    assert before == project.BEFORE and after == project.AFTER


def test_ex03_project_separation_of_duties(project):
    assert project.sod_violations(project.AFTER) == [
        ("carol", "create_payment", "approve_payment"),
        ("svc_etl", "create_user", "grant_role"),
    ]
    assert project.sod_violations(project.BEFORE) == []


def test_ex03_project_privileged_users(project):
    assert project.privileged_users(project.AFTER) == ["alice", "bob", "svc_etl"]
    assert project.privileged_users(project.BEFORE) == ["alice"]


def test_ex03_project_top_roles(project):
    assert project.top_roles(project.AFTER) == [("read", 3), ("dba", 2)]
    assert project.top_roles({}) == []
