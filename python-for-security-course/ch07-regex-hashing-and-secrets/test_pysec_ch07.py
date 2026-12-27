"""Tests for chapter 07 of the Python for Security course (regex, hashing and secrets).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch07-regex-hashing-and-secrets -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch07-regex-hashing-and-secrets -v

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
EXERCISE_NAMES = ["ex07_regex_hashing", "ex07_project_repo_secret_scanner"]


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
def test_ch07_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch07_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # AWS's published documentation example, built at run time


@pytest.fixture
def ex07():
    return load("ex07_regex_hashing")


@pytest.fixture
def project():
    return load("ex07_project_repo_secret_scanner")


# ---------- ex07 regex, hashing, HMAC, secrets -----------------------------------

def test_ex07_find_secrets(ex07):
    text = "password=FAKE-pass-123 key " + "AKIA" + "IOSFODNN7EXAMPLE" + "\n-----BEGIN RSA " + "PRIVATE KEY-----"
    assert ex07.find_secrets(text) == ["AWS_ACCESS_KEY", "PASSWORD_ASSIGNMENT", "PRIVATE_KEY"]
    assert ex07.find_secrets("PWD: FAKE") == ["PASSWORD_ASSIGNMENT"]
    assert ex07.find_secrets("the password policy is long") == []


def test_ex07_redact_emails(ex07):
    out = ex07.redact_emails("mail ops@example.com or a.b+tag@mail.example.com now")
    assert out == "mail [EMAIL] or [EMAIL] now"


def test_ex07_sha256_detects_any_change(ex07):
    assert ex07.sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert ex07.sha256_hex(b"model v1") != ex07.sha256_hex(b"model v2")


def test_ex07_hmac_sign_and_verify(ex07):
    key = b"FAKE-lab-key"
    tag = ex07.sign(b"model=v1", key)
    assert len(tag) == 64
    assert ex07.verify(b"model=v1", key, tag) is True
    assert ex07.verify(b"model=v2", key, tag) is False
    assert ex07.verify(b"model=v1", b"wrong-key", tag) is False


def test_ex07_verify_uses_compare_digest_not_equals(ex07):
    # co_names lists the global and attribute names the function's code really uses (not its docstring)
    assert "compare_digest" in ex07.verify.__code__.co_names


def test_ex07_tokens_are_long_random_and_from_secrets(ex07):
    tokens = {ex07.new_token() for _ in range(50)}
    assert len(tokens) == 50 and all(len(t) >= 43 for t in tokens)
    names = ex07.new_token.__code__.co_names
    assert "secrets" in names and "random" not in names


# ---------- mini-project: folder secret scanner with a baseline --------------------

def test_ex07_project_finding_id_is_a_stable_short_sha256(project):
    a = project.finding_id("src/a.txt", "AWS_ACCESS_KEY", AWS_KEY)
    assert len(a) == 16 and all(c in "0123456789abcdef" for c in a)
    assert a == project.finding_id("src/a.txt", "AWS_ACCESS_KEY", AWS_KEY)
    assert a != project.finding_id("src/b.txt", "AWS_ACCESS_KEY", AWS_KEY)


def test_ex07_project_scan_text_reports_lines_and_masks_matches(project):
    text = "debug = true\npassword = FAKE-pass-123\naws = " + AWS_KEY + "\nthe password policy is long\n"
    found = project.scan_text(text, "cfg.txt")
    assert [(f["line"], f["rule"]) for f in found] == [(2, "PASSWORD_ASSIGNMENT"), (3, "AWS_ACCESS_KEY")]
    assert found[1]["match"] == "*" * 16 + "MPLE"
    assert all(AWS_KEY not in f["match"] and "FAKE-pass-123" not in f["match"] for f in found)


def test_ex07_project_generic_api_key_rule(project):
    line = "api_key = '" + "FAKE" + "x" * 20 + "'"
    assert [f["rule"] for f in project.scan_text(line)] == ["GENERIC_API_KEY"]
    assert project.scan_text("token = short") == []


def make_tree(root: Path) -> None:
    (root / "src").mkdir()
    (root / "src" / "settings.txt").write_text("password = FAKE-pass-123\naws = " + AWS_KEY + "\n", encoding="utf-8")
    (root / "README.txt").write_text("the password policy is long\n", encoding="utf-8")
    (root / "logo.PNG").write_bytes(("aws = " + AWS_KEY).encode())  # skipped: binary suffix


def test_ex07_project_scan_folder_walks_subfolders_and_skips_binaries(project):
    with tempfile.TemporaryDirectory() as tmp:
        make_tree(Path(tmp))
        found = project.scan_folder(Path(tmp))
    assert [(f["file"], f["line"], f["rule"]) for f in found] == [
        ("src/settings.txt", 1, "PASSWORD_ASSIGNMENT"),
        ("src/settings.txt", 2, "AWS_ACCESS_KEY"),
    ]
    assert project.exit_code(found) == 1


def test_ex07_project_baseline_suppresses_known_findings_even_after_lines_move(project):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        make_tree(root)
        baseline = {f["id"] for f in project.scan_folder(root) if f["rule"] == "AWS_ACCESS_KEY"}
        settings = root / "src" / "settings.txt"
        settings.write_text("# moved\n\n" + settings.read_text(encoding="utf-8"), encoding="utf-8")
        found = project.scan_folder(root, baseline)
    assert [(f["line"], f["rule"]) for f in found] == [(3, "PASSWORD_ASSIGNMENT")]


def test_ex07_project_clean_folder_passes_the_gate(project):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "notes.txt").write_text("nothing to see\n", encoding="utf-8")
        found = project.scan_folder(Path(tmp))
    assert found == [] and project.exit_code(found) == 0
