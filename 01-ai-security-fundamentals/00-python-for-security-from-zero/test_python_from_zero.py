"""Tests for the Python-from-zero starter path.

By default they run against solutions/ (so the repo stays green). Point them at your
own work with the PYZERO_DIR environment variable:

    # PowerShell, from the repository root
    $env:PYZERO_DIR = "exercises"
    python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex03
    Remove-Item Env:PYZERO_DIR

PYZERO_DIR may be "solutions" (default), "exercises", or an absolute path to a
folder that holds files with the same names (ex01_values_strings.py ...).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

from aisec_lab import MockLLM, load_lab_module

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
EXERCISE_NAMES = [
    "ex01_values_strings", "ex02_conditions_loops", "ex03_collections", "ex04_functions_modules",
    "ex05_files_json_csv", "ex06_exceptions_sql", "ex07_regex_hashing", "ex08_testing_pairs",
    "ex09_mock_llm",
]


def target_dir() -> Path:
    raw = os.environ.get("PYZERO_DIR", "solutions")
    path = Path(raw)
    return path if path.is_absolute() else HERE / raw


def load(name: str, folder: Path | None = None):
    # load_lab_module(file, name) loads "<name>.py" from the folder that holds `file`.
    # Passing a (non-existent) anchor file inside the target folder points it there.
    return load_lab_module(str((folder or target_dir()) / "_anchor.py"), name)


@pytest.fixture
def ex01():
    return load("ex01_values_strings")


@pytest.fixture
def ex02():
    return load("ex02_conditions_loops")


@pytest.fixture
def ex03():
    return load("ex03_collections")


@pytest.fixture
def ex04():
    return load("ex04_functions_modules")


@pytest.fixture
def ex05():
    return load("ex05_files_json_csv")


@pytest.fixture
def ex06():
    return load("ex06_exceptions_sql")


@pytest.fixture
def ex07():
    return load("ex07_regex_hashing")


@pytest.fixture
def ex08():
    return load("ex08_testing_pairs")


@pytest.fixture
def ex09():
    return load("ex09_mock_llm")


# ---------- the starter files themselves -------------------------------------------

@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_every_starter_file_imports_and_still_has_todos(name):
    path = HERE / "exercises" / f"{name}.py"
    load(name, HERE / "exercises")  # a syntax error in a starter would fail here
    assert "TODO" in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", EXERCISE_NAMES)
def test_every_solution_is_complete(name):
    assert "NotImplementedError" not in (HERE / "solutions" / f"{name}.py").read_text(encoding="utf-8")


def test_fixture_data_is_fake():
    text = "".join((DATA / f).read_text(encoding="utf-8") for f in ("auth_events.txt", "users.csv", "app_config.json"))
    for email in re.findall(r"[\w.+-]+@([\w.-]+)", text):
        assert email == "example.com"
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), ip


# ---------- ex01 values, types and strings ---------------------------------------

def test_ex01_normalise_username_makes_case_and_spaces_irrelevant(ex01):
    assert ex01.normalise_username("  Alice@Example.COM ") == "alice@example.com"
    assert ex01.normalise_username("bob") == "bob"


def test_ex01_mask_secret_keeps_only_the_tail(ex01):
    assert ex01.mask_secret("sk-test-FAKE-1234abcd") == "*" * 17 + "abcd"
    assert ex01.mask_secret("abc") == "***"
    assert ex01.mask_secret("FAKE-12345678", keep=2) == "*" * 11 + "78"


def test_ex01_login_summary_is_an_exact_log_line(ex01):
    assert ex01.login_summary("alice@example.com", 6, True) == "user=alice@example.com failures=6 locked=True"


def test_ex01_is_long_enough(ex01):
    assert ex01.is_long_enough("tiger") is False
    assert ex01.is_long_enough("x" * 12) is True
    assert ex01.is_long_enough("short", minimum=4) is True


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


# ---------- ex03 lists, dicts and sets -------------------------------------------

def test_ex03_failures_by_ip(ex03):
    assert ex03.failures_by_ip(ex03.SAMPLE_EVENTS) == {"203.0.113.66": 2, "192.0.2.44": 2}
    assert ex03.failures_by_ip([]) == {}


def test_ex03_noisy_ips_is_sorted(ex03):
    assert ex03.noisy_ips({"203.0.113.66": 6, "192.0.2.44": 4, "198.51.100.7": 1}, 4) == ["192.0.2.44", "203.0.113.66"]


def test_ex03_users_per_ip_finds_the_spray(ex03):
    seen = ex03.users_per_ip(ex03.SAMPLE_EVENTS)
    assert seen["192.0.2.44"] == {"carol@example.com", "dave@example.com"}
    assert seen["203.0.113.66"] == {"alice@example.com"}  # many tries, ONE user: brute force, not spray
    assert "198.51.100.7" not in seen


def test_ex03_new_privileged(ex03):
    assert ex03.new_privileged({"alice"}, {"alice", "svc_backup"}) == {"svc_backup"}
    assert ex03.new_privileged({"alice", "carol"}, {"alice"}) == set()


# ---------- ex04 functions and modules -------------------------------------------

def test_ex04_checker_finds_all_four_problems_in_the_sample_config(ex04):
    cfg = json.loads((DATA / "app_config.json").read_text(encoding="utf-8"))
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
    cfg = json.loads((DATA / "app_config.json").read_text(encoding="utf-8"))
    assert ex04.report(cfg) == ["CRITICAL DEFAULT_PASSWORD", "HIGH TLS_DISABLED", "HIGH WILDCARD_CORS", "MEDIUM DEBUG_ENABLED"]
    assert ex04.severity_of("SOMETHING_NEW") == "medium"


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


# ---------- ex09 MockLLM: spot the injection -------------------------------------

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
