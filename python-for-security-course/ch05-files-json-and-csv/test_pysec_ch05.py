"""Tests for chapter 05 of the Python for Security course (files, JSON and CSV).

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYSEC_ANSWERS environment variable:

    # PowerShell, from the repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch05-files-json-and-csv -v
    Remove-Item Env:PYSEC_ANSWERS

    # Git Bash
    PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch05-files-json-and-csv -v

PYSEC_ANSWERS may be "solutions" (default), "exercises", or an absolute path to a folder
that holds files with the same names. It is resolved relative to this chapter folder.
The old name PYZERO_DIR (from the 8-lesson starter path) still works when PYSEC_ANSWERS
is not set.
"""

from __future__ import annotations

import json
import re
import tempfile
import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EXERCISE_NAMES = ["ex05_files_json_csv", "ex05_project_log_pipeline"]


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
def test_ch05_every_starter_file_imports_and_still_has_todos(name):
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in (HERE / "exercises" / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_ch05_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


DATA = HERE / "data"


@pytest.fixture
def ex05():
    return load("ex05_files_json_csv")


@pytest.fixture
def project():
    return load("ex05_project_log_pipeline")


def test_fixture_data_is_fake():
    text = "".join((DATA / f).read_text(encoding="utf-8") for f in ("auth_events.txt", "users.csv", "app_config.json"))
    for email in re.findall(r"[\w.+-]+@([\w.-]+)", text):
        assert email == "example.com"
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), ip


# ---------- ex05 files, JSON and CSV ---------------------------------------------

def test_ex05_load_config(ex05):
    cfg = ex05.load_config(DATA / "app_config.json")
    assert cfg["app"] == "helpdesk-bot" and cfg["tls"]["enabled"] is False


def test_ex05_read_users_and_risky_users(ex05):
    users = ex05.read_users(DATA / "users.csv")
    assert len(users) == 5 and users[0]["username"] == "alice"
    assert ex05.risky_users(users) == ["carol", "svc_backup"]


def test_ex05_parse_auth_log_counts_bad_lines_instead_of_crashing(ex05):
    events, bad = ex05.parse_auth_log(DATA / "auth_events.txt")
    assert len(events) == 14
    assert bad == 2  # the broken line and the LOCKED line with no ip=
    assert events[1] == {"ts": "2026-12-01T09:00:01Z", "result": "FAIL", "user": "alice@example.com", "ip": "203.0.113.66"}


def test_ex05_parse_handles_crlf_and_extra_fields(ex05):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "auth.txt"
        path.write_bytes(b"# c\r\n2026-12-02T01:00:00Z FAIL user=bob@example.com ip=192.0.2.9 agent=curl\r\n\r\n")
        events, bad = ex05.parse_auth_log(path)
    assert bad == 0 and events == [{"ts": "2026-12-02T01:00:00Z", "result": "FAIL", "user": "bob@example.com", "ip": "192.0.2.9"}]


def test_ex05_write_jsonl_round_trips(ex05):
    records = [{"rule": "BRUTE_FORCE", "ip": "203.0.113.66"}, {"rule": "SPRAY", "ip": "192.0.2.44"}]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "findings.jsonl"
        assert ex05.write_jsonl(records, path) == 2
        lines = path.read_bytes().split(b"\n")
    assert lines[-1] == b"" and [json.loads(x) for x in lines[:-1]] == records


# ---------- mini-project: log-to-findings pipeline ---------------------------------

EXPECTED = [
    {"rule": "BRUTE_FORCE_SUCCESS", "user": "alice@example.com", "ip": "203.0.113.66", "failures": 6},
    {"rule": "PASSWORD_SPRAY", "ip": "192.0.2.44", "users": 4},
]


def test_ex05_project_detect_finds_the_brute_force_and_the_spray(project):
    events, _ = project.parse_auth_log(DATA / "auth_events.txt")
    assert project.detect(events) == EXPECTED


def test_ex05_project_thresholds_are_keyword_options(project):
    events, _ = project.parse_auth_log(DATA / "auth_events.txt")
    assert [f["rule"] for f in project.detect(events, spray_users=5)] == ["BRUTE_FORCE_SUCCESS"]
    assert [f["rule"] for f in project.detect(events, brute_threshold=7)] == ["PASSWORD_SPRAY"]


def test_ex05_project_streaks_are_per_user_and_ip(project):
    events = (
        [{"result": "FAIL", "user": "alice@example.com", "ip": "192.0.2.9"}] * 3
        + [{"result": "FAIL", "user": "bob@example.com", "ip": "192.0.2.9"}] * 3
        + [{"result": "SUCCESS", "user": "alice@example.com", "ip": "192.0.2.9"}]
    )
    assert project.detect(events) == []  # 3 + 3 failures across two users is not a 5-streak


@pytest.mark.parametrize("bad_name", ["../evil.jsonl", "sub/../../evil.jsonl", "findings.txt", "."])
def test_ex05_project_safe_output_path_refuses_escapes(project, bad_name):
    with tempfile.TemporaryDirectory() as tmp:
        with pytest.raises(ValueError):
            project.safe_output_path(Path(tmp), bad_name)


def test_ex05_project_safe_output_path_refuses_an_absolute_path(project):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
        with pytest.raises(ValueError):
            project.safe_output_path(Path(tmp), str(Path(other) / "evil.jsonl"))
        assert project.safe_output_path(Path(tmp), "out.jsonl") == (Path(tmp) / "out.jsonl").resolve()


def test_ex05_project_run_pipeline_writes_json_lines(project):
    with tempfile.TemporaryDirectory() as tmp:
        summary = project.run_pipeline(DATA / "auth_events.txt", Path(tmp))
        out = Path(summary["output"])
        lines = out.read_bytes().split(b"\n")
        assert out.parent == Path(tmp).resolve()
    assert {k: summary[k] for k in ("events", "bad_lines", "findings")} == {"events": 14, "bad_lines": 2, "findings": 2}
    assert lines[-1] == b"" and [json.loads(x) for x in lines[:-1]] == EXPECTED
