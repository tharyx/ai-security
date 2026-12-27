"""Tests for chapter 10: CLI tools, logging and config.

By default they run against solutions/. Point them at your own work:

    # PowerShell, repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch10-cli-tools-logging-and-config -k ex01
    Remove-Item Env:PYSEC_ANSWERS
"""

import hashlib
import importlib.util
import io
import json
import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
CONFIGS = HERE / "data" / "configs"


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


EXERCISES = ["ex01_secscan_cli", "ex02_redacting_log_filter", "ex03_config_loader",
             "ex04_config_folder_scanner"]


@pytest.mark.parametrize("name", EXERCISES)
def test_ch10_exercise_starters_import_cleanly(name):
    path = HERE / "exercises" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"pysec_ch10_starter_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)


def _write(folder: str, name: str, content) -> Path:
    path = Path(folder) / name
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _run(mod, argv):
    out, err = io.StringIO(), io.StringIO()
    code = mod.main(argv, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


# ---- ex01: secscan CLI ------------------------------------------------------

SAFE = {"debug": False, "tls": {"enabled": True}, "cors_origins": ["https://app.example.com"]}


def test_ex01_check_config_rules():
    m = load("ex01_secscan_cli")
    assert m.check_config(SAFE) == []
    rules = [f["rule"] for f in m.check_config({"debug": True, "cors_origins": ["*"], "admin_bind": "0.0.0.0"})]
    assert rules == ["ADMIN_ON_ALL_INTERFACES", "TLS_DISABLED", "DEBUG_ENABLED", "WILDCARD_CORS"]
    assert [f["rule"] for f in m.check_config({"tls": {"enabled": "yes"}})] == ["TLS_DISABLED"]


def test_ex01_exit_codes_follow_fail_on():
    m = load("ex01_secscan_cli")
    with tempfile.TemporaryDirectory() as d:
        clean = _write(d, "clean.json", SAFE)
        medium = _write(d, "medium.json", {**SAFE, "debug": True})
        assert _run(m, ["check-config", str(clean)])[0] == 0
        assert _run(m, ["check-config", str(medium)])[0] == 0                       # default: high
        assert _run(m, ["check-config", str(medium), "--fail-on", "medium"])[0] == 2
        assert _run(m, ["check-config", str(_write(d, "no_tls.json", {}))])[0] == 2


def test_ex01_tool_errors_and_usage_errors_are_distinct():
    m = load("ex01_secscan_cli")
    with tempfile.TemporaryDirectory() as d:
        code, _, err = _run(m, ["check-config", str(Path(d) / "missing.json")])
        assert code == 1 and "not found" in err
        assert _run(m, ["check-config", str(_write(d, "bad.json", "{oops"))])[0] == 1
        assert _run(m, ["check-config", str(_write(d, "list.json", [1, 2]))])[0] == 1
        good = _write(d, "a.json", SAFE)
        assert _run(m, ["check-config", str(good), "--fail-on", "extreme"])[0] == 64
        assert _run(m, ["scan-everything"])[0] == 64
        assert _run(m, [])[0] == 64
        assert _run(m, ["--help"])[0] == 0


def test_ex01_json_output_is_machine_readable():
    m = load("ex01_secscan_cli")
    with tempfile.TemporaryDirectory() as d:
        path = _write(d, "app.json", {"debug": True})
        code, out, _ = _run(m, ["check-config", str(path), "--format", "json"])
        doc = json.loads(out)
        assert code == 2 and doc["file"] == "app.json"
        assert {f["rule"] for f in doc["findings"]} == {"TLS_DISABLED", "DEBUG_ENABLED"}


def test_ex01_hash_subcommand_matches_hashlib():
    m = load("ex01_secscan_cli")
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "blob.bin"
        data = b"FAKE evidence bytes\n" * 5000          # > one 64 KiB chunk
        path.write_bytes(data)
        code, out, _ = _run(m, ["hash", str(path)])
        assert code == 0 and out.split()[0] == hashlib.sha256(data).hexdigest()
        code, out, _ = _run(m, ["hash", str(path), "--algorithm", "blake2b"])
        assert out.split()[0] == hashlib.blake2b(data).hexdigest()
        assert _run(m, ["hash", str(path), "--algorithm", "md5"])[0] == 64


# ---- ex02: redacting logs -----------------------------------------------------

def _logger(m, name):
    stream = io.StringIO()
    return m.make_logger(f"pysec.ch10.{name}", stream), stream


def _lines(stream):
    return [json.loads(line) for line in stream.getvalue().splitlines()]


def test_ex02_redact_function_patterns():
    m = load("ex02_redacting_log_filter")
    key_id = "AKIA" + "FAKEFAKEFAKEFAKE"
    text = (f"password=FAKE-hunter2 token: 'FAKE abc' Authorization: Bearer FAKE.jwt.value "
            f"key {key_id} url https://svc:FAKE-pw@db.example.com/x user=asha")
    out = m.redact(text)
    for leaked in ("hunter2", "FAKE abc", "FAKE.jwt.value", key_id, "FAKE-pw"):
        assert leaked not in out
    assert "user=asha" in out and "db.example.com" in out
    assert m.redact("nothing secret here") == "nothing secret here"


def test_ex02_logger_writes_json_lines_with_redaction():
    m = load("ex02_redacting_log_filter")
    log, stream = _logger(m, "json")
    log.info("login ok user=%s password=%s", "asha", "FAKE-pass-1")
    log.debug("hidden at INFO level")
    rows = _lines(stream)
    assert len(rows) == 1
    row = rows[0]
    assert {"time", "level", "logger", "message"} <= set(row)
    assert row["level"] == "INFO" and row["logger"] == "pysec.ch10.json"
    assert "FAKE-pass-1" not in stream.getvalue() and "user=asha" in row["message"]


def test_ex02_extra_fields_are_kept_but_secrets_masked():
    m = load("ex02_redacting_log_filter")
    log, stream = _logger(m, "extra")
    log.warning("api call", extra={"event": "api_call", "api_token": "FAKE-tok-9", "note": "secret=FAKE-x"})
    row = _lines(stream)[0]
    assert row["event"] == "api_call"
    assert row["api_token"] == "[REDACTED]"
    assert "FAKE-x" not in row["note"]


def test_ex02_exceptions_are_logged_and_redacted():
    m = load("ex02_redacting_log_filter")
    log, stream = _logger(m, "exc")
    try:
        raise ValueError("connect failed password=FAKE-in-traceback")
    except ValueError:
        log.exception("db error")
    row = _lines(stream)[0]
    assert row["level"] == "ERROR" and "ValueError" in row["exception"]
    assert "FAKE-in-traceback" not in stream.getvalue()


def test_ex02_make_logger_twice_does_not_duplicate_or_propagate():
    m = load("ex02_redacting_log_filter")
    stream = io.StringIO()
    m.make_logger("pysec.ch10.twice", stream)
    log = m.make_logger("pysec.ch10.twice", stream)
    log.info("once")
    assert len(stream.getvalue().splitlines()) == 1
    assert log.propagate is False
    assert isinstance(log.handlers[0].filters[0], logging.Filter)


# ---- ex03: config loader ------------------------------------------------------

def test_ex03_defaults_then_file_then_env():
    m = load("ex03_config_loader")
    assert m.load_config(env={}) == {**m.DEFAULTS, "api_token": None}
    with tempfile.TemporaryDirectory() as d:
        path = _write(d, "c.json", {"timeout": 20, "log_level": "debug"})
        cfg = m.load_config(path, env={})
        assert cfg["timeout"] == 20 and cfg["log_level"] == "DEBUG"
        cfg = m.load_config(path, env={"SECSCAN_TIMEOUT": "45", "SECSCAN_API_TOKEN": "FAKE-t", "OTHER": "x"})
        assert cfg["timeout"] == 45 and cfg["api_token"] == "FAKE-t"
        assert m.sources(path, env={"SECSCAN_TIMEOUT": "45"}) == {
            "log_level": "file", "timeout": "env", "verify_tls": "default",
            "api_url": "default", "api_token": "unset"}


def test_ex03_token_in_file_and_unknown_keys_rejected():
    m = load("ex03_config_loader")
    with tempfile.TemporaryDirectory() as d:
        with pytest.raises(m.ConfigError, match="SECSCAN_API_TOKEN"):
            m.load_config(_write(d, "t.json", {"api_token": "FAKE-in-file"}), env={})
        with pytest.raises(m.ConfigError, match="verify_tsl"):
            m.load_config(_write(d, "u.json", {"verify_tsl": False}), env={})
        with pytest.raises(m.ConfigError):
            m.load_config(Path(d) / "missing.json", env={})
        with pytest.raises(m.ConfigError):
            m.load_config(_write(d, "bad.json", "{nope"), env={})


@pytest.mark.parametrize("env", [
    {"SECSCAN_TIMEOUT": "0"}, {"SECSCAN_TIMEOUT": "ten"}, {"SECSCAN_TIMEOUT": "301"},
    {"SECSCAN_VERIFY_TLS": "maybe"}, {"SECSCAN_LOG_LEVEL": "LOUD"},
    {"SECSCAN_API_URL": "http://intel.example.com"}, {"SECSCAN_API_URL": "https://"},
])
def test_ex03_invalid_values_rejected(env):
    m = load("ex03_config_loader")
    with pytest.raises(m.ConfigError):
        m.load_config(env=env)


def test_ex03_bool_parsing_and_safe_view():
    m = load("ex03_config_loader")
    assert m.load_config(env={"SECSCAN_VERIFY_TLS": "False"})["verify_tls"] is False
    assert m.parse_bool(" YES ") is True and m.parse_bool(False) is False
    with tempfile.TemporaryDirectory() as d:
        with pytest.raises(m.ConfigError):
            m.load_config(_write(d, "b.json", {"timeout": True}), env={})
    cfg = m.load_config(env={"SECSCAN_API_TOKEN": "FAKE-secret-tok"})
    view = m.safe_view(cfg)
    assert view["api_token"] == "***set***" and "FAKE-secret-tok" not in json.dumps(view)
    assert cfg["api_token"] == "FAKE-secret-tok"            # original untouched
    assert m.safe_view(m.load_config(env={}))["api_token"] is None


# ---- ex04: config folder scanner (mini-project) -------------------------------

EXPECTED = {
    ("app_prod.json", "database.password", "DEFAULT_CREDENTIAL"),
    ("app_prod.json", "http_client.verify_tls", "TLS_VERIFY_DISABLED"),
    ("app_prod.json", "server.bind", "BIND_ALL_INTERFACES"),
    ("app_prod.json", "http_client.upstream", "INSECURE_HTTP_URL"),
    ("app_dev.json", "debug", "DEBUG_ENABLED"),
    ("app_dev.json", "cors_origins", "WILDCARD_CORS"),
    ("legacy.ini", "server.listen", "BIND_ALL_INTERFACES"),
    ("legacy.ini", "server.debug", "DEBUG_ENABLED"),
    ("legacy.ini", "ldap.bind_password", "PLAINTEXT_SECRET"),
    ("legacy.ini", "ldap.ssl_verify", "TLS_VERIFY_DISABLED"),
    ("worker.env", "smtp_password", "DEFAULT_CREDENTIAL"),
    ("broken.json", "-", "PARSE_ERROR"),
}


def test_ex04_scan_finds_exactly_the_planted_issues():
    m = load("ex04_config_folder_scanner")
    findings, scanned = m.scan_folder(CONFIGS)
    assert scanned == 6
    assert {(f["file"], f["key"], f["rule"]) for f in findings} == EXPECTED
    assert not any(f["file"] == "clean.json" for f in findings)     # references like ${X} are fine
    ranks = [m.SEVERITY_RANK[f["severity"]] for f in findings]
    assert ranks == sorted(ranks, reverse=True)
    assert m.summarise(findings) == {"critical": 2, "high": 3, "medium": 6, "low": 1}


def test_ex04_never_prints_secret_values():
    m = load("ex04_config_folder_scanner")
    code, out, _ = _run(m, [str(CONFIGS), "--fail-on", "critical"])
    assert code == 2
    for secret in ("Tiger", "FAKE-ldap-pass-2019", "changeme"):
        assert secret not in out
    assert "DEFAULT_CREDENTIAL" in out and "12 finding(s)" in out


def test_ex04_flatten_and_formats():
    m = load("ex04_config_folder_scanner")
    assert m.flatten({"A": {"B": {"c": 1}}, "d": [1, "*"]}) == {"a.b.c": 1, "d": [1, "*"]}
    with tempfile.TemporaryDirectory() as d:
        _write(d, "x.env", "export API_TOKEN='FAKE-env-tok'\n# comment\nDEBUG=on\n")
        _write(d, "y.cfg", "[web]\nverify = no\n")
        _write(d, "notes.txt", "password=ignored, not a config type")
        findings, scanned = m.scan_folder(d)
        assert scanned == 2
        assert {(f["file"], f["rule"]) for f in findings} == {
            ("x.env", "PLAINTEXT_SECRET"), ("x.env", "DEBUG_ENABLED"), ("y.cfg", "TLS_VERIFY_DISABLED")}


def test_ex04_exit_codes_and_json_report():
    m = load("ex04_config_folder_scanner")
    with tempfile.TemporaryDirectory() as d:
        _write(d, "ok.json", {"debug": False, "server": {"bind": "127.0.0.1"}})
        assert _run(m, [d])[0] == 0
        _write(d, "low.json", {"url": "http://partner.example.com"})
        assert _run(m, [d])[0] == 0
        assert _run(m, [d, "--fail-on", "low"])[0] == 2
        report_path = Path(d) / "out" / "report.json"
        report_path.parent.mkdir()
        code, out, _ = _run(m, [d, "--format", "json", "--json", str(report_path), "--fail-on", "low"])
        assert code == 2
        assert json.loads(out) == json.loads(report_path.read_text(encoding="utf-8"))
        assert json.loads(out)["summary"]["low"] == 1
        assert _run(m, [str(Path(d) / "nope")])[0] == 1
        assert _run(m, [d, "--fail-on", "panic"])[0] == 64


def test_ex04_runs_as_a_real_cli_process():
    script = answers_dir() / "ex04_config_folder_scanner.py"
    with tempfile.TemporaryDirectory() as d:
        report = Path(d) / "r.json"
        proc = subprocess.run([sys.executable, "-I", str(script), str(CONFIGS), "--json", str(report)],
                              capture_output=True, text=True, timeout=60, cwd=d)
        assert proc.returncode == 2, proc.stderr
        assert "SEVERITY" in proc.stdout and "6 file(s) scanned" in proc.stdout
        assert json.loads(report.read_text(encoding="utf-8"))["scanned_files"] == 6
