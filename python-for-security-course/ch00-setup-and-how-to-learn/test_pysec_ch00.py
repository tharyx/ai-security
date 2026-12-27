"""Tests for chapter 00 of the Python for Security course (setup and how to learn).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch00-setup-and-how-to-learn -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch00-setup-and-how-to-learn -v

PYSEC_ANSWERS may be "solutions" (default), "exercises", or an absolute path to a folder
that holds files with the same names. It is resolved relative to this chapter folder.
The old name PYZERO_DIR (from the 8-lesson starter path) still works when PYSEC_ANSWERS
is not set.
"""

from __future__ import annotations

import importlib
import re
import sys
import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EXERCISE_NAMES = ["ex00_first_steps"]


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
def test_ch00_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch00_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


COURSE = HERE.parent


@pytest.fixture
def ex00():
    return load("ex00_first_steps")


# ---------- your environment -------------------------------------------------------

def test_ch00_python_is_new_enough():
    assert sys.version_info >= (3, 10), "this course needs Python 3.10+ (3.11 or newer recommended)"


def test_ch00_aisec_lab_is_importable():
    lab = importlib.import_module("aisec_lab")
    assert hasattr(lab, "MockLLM") and hasattr(lab, "load_lab_module")


def test_ch00_pytest_is_present():
    assert int(pytest.__version__.split(".")[0]) >= 7


def test_ch00_answers_folder_setting_is_valid():
    raw = os.environ.get("PYSEC_ANSWERS") or os.environ.get("PYZERO_DIR") or "solutions"
    assert Path(raw).is_absolute() or raw in ("solutions", "exercises"), f"unexpected PYSEC_ANSWERS={raw!r}"


def test_ch00_first_eight_chapters_are_in_place():
    for n in range(0, 9):
        folders = list(COURSE.glob(f"ch{n:02d}-*"))
        assert len(folders) == 1 and (folders[0] / "README.md").is_file(), n


# ---------- ex00 first steps --------------------------------------------------------

def test_ex00_python_version_ok(ex00):
    assert ex00.python_version_ok((3, 12, 1)) is True
    assert ex00.python_version_ok((3, 11, 0)) is True
    assert ex00.python_version_ok((3, 9, 18)) is False
    assert ex00.python_version_ok([3, 10, 4], minimum=(3, 10)) is True


def test_ex00_in_virtualenv_matches_sys(ex00):
    assert ex00.in_virtualenv() is (sys.prefix != sys.base_prefix)


def test_ex00_environment_report_format(ex00):
    line = ex00.environment_report()
    assert re.fullmatch(r"python=\d+\.\d+\.\d+\S* venv=(True|False) os=\S+", line), line
