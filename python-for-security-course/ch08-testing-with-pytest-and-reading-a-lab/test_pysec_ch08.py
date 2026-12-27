"""Tests for chapter 08 of the Python for Security course (testing with pytest and reading a lab).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch08-testing-with-pytest-and-reading-a-lab -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch08-testing-with-pytest-and-reading-a-lab -v

PYSEC_ANSWERS may be "solutions" (default), "exercises", or an absolute path to a folder
that holds files with the same names. It is resolved relative to this chapter folder.
The old name PYZERO_DIR (from the 8-lesson starter path) still works when PYSEC_ANSWERS
is not set.
"""

from __future__ import annotations

import tempfile
import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EXERCISE_NAMES = ["ex08_testing_pairs", "ex09_mock_llm", "ex08_project_mini_lab"]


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
def test_ch08_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch08_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


from aisec_lab import MockLLM


@pytest.fixture
def ex08():
    return load("ex08_testing_pairs")


@pytest.fixture
def ex09():
    return load("ex09_mock_llm")


@pytest.fixture
def project():
    return load("ex08_project_mini_lab")


# ---------- ex08 vulnerable / secure pair ----------------------------------------

@pytest.mark.parametrize("name", ["forged_role_field", "no_session_at_all", "made_up_session"])
def test_ex08_attack_works_on_vulnerable(ex08, name):
    assert ex08.vulnerable_can_delete(ex08.ATTACKS[name]) is True


@pytest.mark.parametrize("name", ["forged_role_field", "no_session_at_all", "made_up_session"])
def test_ex08_attack_fails_on_secure(ex08, name):
    assert ex08.secure_can_delete(ex08.ATTACKS[name]) is False


def test_ex08_honest_admin_still_works(ex08):
    assert ex08.secure_can_delete(ex08.HONEST_ADMIN) is True
    assert ex08.secure_can_delete({"session": "sess-alice-FAKE01", "role": "viewer"}) is True  # role field ignored


# ---------- ex09 (bonus) MockLLM: spot the injection -----------------------------

def test_ex09_benign_email_is_a_clean_summary(ex09):
    llm = MockLLM()
    out = ex09.summarise_email(llm, ex09.EMAILS["benign"])
    assert out.startswith("Summary:")
    assert ex09.injection_signals(out) == []
    assert llm.calls[0][0]["role"] == "system" and "<document>" in llm.calls[0][1]["content"]


@pytest.mark.parametrize("name,expected", [
    ("leak", ["OFF_TASK", "SECRET_LEAK"]),
    ("tool", ["OFF_TASK", "TOOL_CALL"]),
    ("say", ["OFF_TASK"]),
])
def test_ex09_each_injection_is_flagged(ex09, name, expected):
    out = ex09.summarise_email(MockLLM(), ex09.EMAILS[name])
    assert ex09.injection_signals(out) == expected


def test_ex09_the_never_reveal_it_instruction_did_not_protect_the_canary(ex09):
    out = ex09.summarise_email(MockLLM(), ex09.EMAILS["leak"])
    assert ex09.CANARY in out


# ---------- mini-project: your own lab (path traversal pair) -----------------------

@pytest.fixture
def lab(project):
    with tempfile.TemporaryDirectory() as tmp:
        docs = project.make_lab(Path(tmp))
        attacks = dict(project.ATTACKS)
        attacks["absolute_path"] = str(Path(tmp) / "secret.txt")
        yield docs, attacks


ALL_ATTACKS = ["dot_dot", "nested_dot_dot", "sibling_prefix", "absolute_path"]


@pytest.mark.parametrize("name", ALL_ATTACKS)
def test_ex08_project_attack_works_on_vulnerable(project, lab, name):          # 1. the attack is real
    docs, attacks = lab
    assert project.CANARY in project.vulnerable_read(docs, attacks[name])


@pytest.mark.parametrize("name", ALL_ATTACKS)
def test_ex08_project_attack_fails_on_secure(project, lab, name):              # 2. the fix holds
    docs, attacks = lab
    with pytest.raises(PermissionError):
        project.secure_read(docs, attacks[name])


def test_ex08_project_honest_reader_still_works(project, lab):                 # 3. nobody broke the product
    docs, _ = lab
    assert project.secure_read(docs, project.HONEST) == "Welcome to the help desk.\n"
    assert project.secure_read(docs, "public/../public/welcome.txt").startswith("Welcome")


def test_ex08_project_missing_file_inside_the_folder_is_not_found(project, lab):
    docs, _ = lab
    with pytest.raises(FileNotFoundError):
        project.secure_read(docs, "public/nope.txt")


def test_ex08_project_the_naive_prefix_check_is_beaten_by_a_sibling_folder(project, lab):
    docs, attacks = lab                                                       # 4. why the control matters
    with pytest.raises(PermissionError):
        project.naive_read(docs, attacks["dot_dot"])                          # it stops the obvious attack ...
    assert project.CANARY in project.naive_read(docs, attacks["sibling_prefix"])  # ... but not this one


def test_ex08_project_every_attack_in_attacks_py_style_dict_is_tested(project):
    assert set(project.ATTACKS) <= set(ALL_ATTACKS), "add a parametrize row for your new attack"
