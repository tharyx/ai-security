"""Tests for chapter 04 of the Python for Security course (functions and modules).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch04-functions-and-modules -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch04-functions-and-modules -v

PYSEC_ANSWERS may be "solutions" (default), "exercises", or an absolute path to a folder
that holds files with the same names. It is resolved relative to this chapter folder.
The old name PYZERO_DIR (from the 8-lesson starter path) still works when PYSEC_ANSWERS
is not set.
"""

from __future__ import annotations

import json
import re
import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EXERCISE_NAMES = ["ex04_functions_modules", "ex04_project_rule_engine"]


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
def test_ch04_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch04_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


DATA = HERE / "data"


@pytest.fixture
def ex04():
    return load("ex04_functions_modules")


@pytest.fixture
def project():
    return load("ex04_project_rule_engine")


def sample_config() -> dict:
    return json.loads((DATA / "app_config.json").read_text(encoding="utf-8"))


def test_ch04_fixture_data_is_fake():
    text = (DATA / "app_config.json").read_text(encoding="utf-8")
    for host in re.findall(r"https?://([\w.-]+)", text):
        assert host.endswith("example.com"), host


# ---------- ex04 functions and modules -------------------------------------------

def test_ex04_checker_finds_all_four_problems_in_the_sample_config(ex04):
    cfg = sample_config()
    assert ex04.check_config(cfg) == ["DEBUG_ENABLED", "DEFAULT_PASSWORD", "TLS_DISABLED", "WILDCARD_CORS"]


def test_ex04_missing_tls_section_is_not_safe(ex04):
    assert "TLS_DISABLED" in ex04.check_config({})


def test_ex04_clean_config_and_keyword_option(ex04):
    clean = {"debug": True, "tls": {"enabled": True}, "admin_password": "FAKE-long-unique", "cors_origins": []}
    assert ex04.check_config(clean, allow_debug=True) == []
    assert ex04.check_config(clean) == ["DEBUG_ENABLED"]


def test_ex04_default_password_check_ignores_case(ex04):
    assert "DEFAULT_PASSWORD" in ex04.check_config({"admin_password": "Tiger", "tls": {"enabled": True}})


def test_ex04_report_orders_by_severity(ex04):
    cfg = sample_config()
    assert ex04.report(cfg) == ["CRITICAL DEFAULT_PASSWORD", "HIGH TLS_DISABLED", "HIGH WILDCARD_CORS", "MEDIUM DEBUG_ENABLED"]
    assert ex04.severity_of("SOMETHING_NEW") == "medium"


# ---------- mini-project: a pluggable rule engine ----------------------------------

def test_ex04_project_versions_compare_as_numbers_not_text(project):
    assert project.version_tuple("1.2") == (1, 2)
    assert project.version_tuple("1.10") > project.version_tuple("1.9")
    assert "1.10" < "1.9"  # the string trap the function avoids


def test_ex04_project_tls_rule(project):
    assert project.rule_tls_version({"tls": {"min_version": "1.0"}}) == [{"code": "TLS_TOO_OLD", "severity": "high"}]
    assert project.rule_tls_version({"tls": {"min_version": "1.3"}}) == []
    assert project.rule_tls_version({}) == [{"code": "TLS_TOO_OLD", "severity": "high"}]
    assert project.rule_tls_version({"tls": {"min_version": "1.2"}}, minimum="1.3") != []


def test_ex04_project_tls_minimum_is_keyword_only(project):
    with pytest.raises(TypeError):
        project.rule_tls_version({"tls": {"min_version": "1.2"}}, "1.3")


def test_ex04_project_admin_and_token_rules(project):
    assert project.rule_admin_user({"admin_user": "SA"}) == [{"code": "DEFAULT_ADMIN_NAME", "severity": "medium"}]
    assert project.rule_admin_user({"admin_user": "ops-owner-7"}) == []
    assert project.rule_token_budget({}) == [{"code": "TOKEN_BUDGET_MISSING", "severity": "low"}]
    assert project.rule_token_budget({"max_tokens": 100000}) == [{"code": "TOKEN_BUDGET_TOO_HIGH", "severity": "medium"}]
    assert project.rule_token_budget({"max_tokens": 4000}) == []


def test_ex04_project_run_rules_on_the_sample_config(project):
    assert project.run_rules(sample_config()) == [
        {"code": "TLS_TOO_OLD", "severity": "high"},
        {"code": "DEFAULT_ADMIN_NAME", "severity": "medium"},
    ]


def test_ex04_project_rules_are_plain_functions_you_can_plug_in(project):
    def rule_debug(config):
        return [{"code": "DEBUG_ENABLED", "severity": "medium"}] if config.get("debug") else []

    def rule_critical(config):
        return [{"code": "ALWAYS", "severity": "critical"}]

    assert project.run_rules({"debug": True}, [rule_debug, rule_critical]) == [
        {"code": "ALWAYS", "severity": "critical"},
        {"code": "DEBUG_ENABLED", "severity": "medium"},
    ]
    assert project.run_rules({}, []) == []


def test_ex04_project_exit_code_gates_ci(project):
    findings = project.run_rules(sample_config())
    assert project.exit_code(findings) == 1
    assert project.exit_code(findings, fail_on="critical") == 0
    assert project.exit_code([]) == 0
    assert project.exit_code([{"code": "X", "severity": "low"}], fail_on="low") == 1
