"""Tests for chapter 19: secure coding in Python.

Default: test solutions/.  Your own work:  $env:PYSEC_ANSWERS = "exercises"
Each vulnerable/secure pair is tested by IMPACT: first prove the bug is real, then that the fix removes it.
"""

import importlib.util
import inspect
import json
import logging
import math
import os
import sys
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "data" / "samples"


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


@pytest.mark.parametrize("path", sorted((HERE / "exercises").glob("ex*.py")), ids=lambda p: p.stem)
def test_ch19_exercise_starters_import(path):
    spec = importlib.util.spec_from_file_location(f"pysec_ch19_starter_{path.stem}", path)
    spec.loader.exec_module(importlib.util.module_from_spec(spec))


# ---------------------------------------------------------------- ex01 pairs
def test_ex01_eval_impact_and_fix():
    m = load("ex01_fix_vulnerable")
    assert m.vulnerable_calc("__import__('math').pi") == pytest.approx(math.pi)   # it imported a module
    assert m.secure_calc("(2 + 3) * -4") == -20 and m.secure_calc("1 / 4") == 0.25
    for attack in ["__import__('math').pi", "().__class__", "2 ** 1000000", "open('x')", "x", "1 +", "'a' * 3"]:
        with pytest.raises(ValueError):
            m.secure_calc(attack)


def test_ex01_shell_injection_impact_and_fix():
    m = load("ex01_fix_vulnerable")
    vuln = [line.strip() for line in m.vulnerable_greet("ann & echo PWNED").splitlines()]
    assert "PWNED" in vuln                         # a second command ran
    safe = m.secure_greet("ann & echo PWNED").splitlines()
    assert safe == ["Hello ann & echo PWNED"]      # the whole thing stayed one argument
    assert "shell=True" not in inspect.getsource(m.secure_greet).replace(" ", "")


def test_ex01_format_string_injection_impact_and_fix():
    m = load("ex01_fix_vulnerable")
    evil = "{user.__init__.__globals__[SECRET_KEY]}"
    assert m.vulnerable_render(evil, m.User("ann")) == m.SECRET_KEY            # leaked a module global
    out = m.secure_render("Hi $name ($role) " + evil, m.User("ann", "analyst"))
    assert out.startswith("Hi ann (analyst)") and m.SECRET_KEY not in out
    assert m.SECRET_KEY not in m.secure_render("${SECRET_KEY} $__class__", m.User("ann"))


def test_ex01_predictable_token_impact_and_fix():
    m = load("ex01_fix_vulnerable")
    t = 1767225600
    assert m.vulnerable_reset_token(t) == m.vulnerable_reset_token(t)          # attacker rebuilds it
    a, b = m.secure_reset_token(), m.secure_reset_token()
    assert a != b and len(a) >= 40
    names = m.secure_reset_token.__code__.co_names
    assert "secrets" in names and "random" not in names


def test_ex01_temp_file_race_impact_and_fix():
    m = load("ex01_fix_vulnerable")
    with tempfile.TemporaryDirectory() as d:
        planted = Path(d) / "report.tmp"
        planted.write_text("attacker-owned:", encoding="utf-8")                # attacker got there first
        m.vulnerable_temp_report(d, "SECRET-REPORT")
        assert "SECRET-REPORT" in planted.read_text(encoding="utf-8")          # wrote into the attacker's file
        planted.write_text("attacker-owned:", encoding="utf-8")
        p1, p2 = m.secure_temp_report(d, "SECRET-REPORT"), m.secure_temp_report(d, "SECRET-REPORT")
        assert p1 != p2 and Path(p1) != planted and Path(p1).parent == Path(d)
        assert planted.read_text(encoding="utf-8") == "attacker-owned:"
        assert Path(p1).read_text(encoding="utf-8") == "SECRET-REPORT"
        if os.name == "posix":
            assert Path(p1).stat().st_mode & 0o077 == 0                       # owner-only


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(); self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))


def test_ex01_logging_secret_impact_and_fix():
    m = load("ex01_fix_vulnerable")
    logger = logging.getLogger("pysec_ch19_test"); logger.setLevel(logging.INFO); logger.propagate = False
    h = _ListHandler(); logger.addHandler(h)
    try:
        password = "FAKE-" + "pw-" + "5521"
        m.vulnerable_log_login(logger, "ann", password, True)
        assert password in h.lines[-1]
        m.secure_log_login(logger, "ann", password, False)
        assert password not in h.lines[-1] and "ann" in h.lines[-1] and "False" in h.lines[-1]
    finally:
        logger.removeHandler(h)


def _optimised(m, func):
    """Recompile a function as `python -O` would (asserts removed)."""
    ns = {"DELETED": [], "User": m.User}
    exec(compile(inspect.getsource(func), m.__file__, "exec", optimize=2), ns)
    return ns[func.__name__], ns["DELETED"]


def test_ex01_assert_access_check_impact_and_fix():
    m = load("ex01_fix_vulnerable")
    intern = m.User("ivan", "user")
    with pytest.raises(AssertionError):
        m.vulnerable_delete_user(intern, "bob")                                # looks safe in tests...
    fn, deleted = _optimised(m, m.vulnerable_delete_user)
    fn(intern, "bob")
    assert deleted == ["bob"]                                                   # ...but not under -O
    fn, deleted = _optimised(m, m.secure_delete_user)
    with pytest.raises(PermissionError):
        fn(intern, "bob")
    assert deleted == []
    fn(m.User("root", "admin"), "bob")
    assert deleted == ["bob"]


# ---------------------------------------------------------------- ex02
def test_ex02_naive_join_is_dangerous():
    m = load("ex02_safe_path_join")
    with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as other:
        other_abs = str(Path(other).resolve())
        assert m.naive_join(base, other_abs) == other_abs                       # absolute part wins
        assert ".." in m.naive_join(base, "../x")                               # nothing stops '..'


def test_ex02_safe_join_allows_and_denies():
    m = load("ex02_safe_path_join")
    with tempfile.TemporaryDirectory() as d:
        root = Path(d).resolve()
        (root / "sub").mkdir()
        (root / "sub" / "q2.txt").write_text("q2", encoding="utf-8")
        assert m.safe_join(d, "sub/q2.txt") == root / "sub" / "q2.txt"
        assert m.safe_join(d, "sub/../sub/q2.txt") == root / "sub" / "q2.txt"
        for bad in ["../secret.txt", "sub/../../x", "/etc/passwd", "\\\\server\\share\\x", "C:/Windows/win.ini",
                    "C:x", "", "a\x00.txt", str(root / "sub" / "q2.txt")]:
            with pytest.raises(ValueError):
                m.safe_join(d, bad)


def test_ex02_symlink_escape_is_denied():
    m = load("ex02_safe_path_join")
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
        (Path(outside) / "secret.txt").write_text("FAKE", encoding="utf-8")
        try:
            os.symlink(outside, Path(d) / "link", target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not permitted here (Windows without developer mode)")
        with pytest.raises(ValueError):
            m.safe_join(d, "link/secret.txt")


def test_ex02_read_user_file():
    m = load("ex02_safe_path_join")
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "a.txt").write_text("hello", encoding="utf-8")
        (Path(d) / "big.txt").write_text("x" * 50, encoding="utf-8")
        assert m.read_user_file(d, "a.txt") == "hello"
        with pytest.raises(FileNotFoundError):
            m.read_user_file(d, "missing.txt")
        with pytest.raises(ValueError):
            m.read_user_file(d, "big.txt", max_bytes=10)
        with pytest.raises(ValueError):
            m.read_user_file(d, "../a.txt")


# ---------------------------------------------------------------- ex03
def test_ex03_pickle_impact_and_json_fix():
    m = load("ex03_safe_deserialise")
    blob = m.canary_pickle()
    assert m.CANARY_HITS == []
    m.vulnerable_load_session(blob)
    assert len(m.CANARY_HITS) == 1                     # the attacker's function ran during loading
    with pytest.raises(ValueError):
        m.load_session(blob)
    assert len(m.CANARY_HITS) == 1                     # and the safe loader ran nothing


def test_ex03_round_trip():
    m = load("ex03_safe_deserialise")
    s = {"user": "ann.lee", "roles": ["viewer", "analyst"], "theme": "dark", "exp": 1767225600}
    assert m.load_session(m.dump_session(s)) == s


@pytest.mark.parametrize("bad", [
    {"user": "ann", "roles": ["viewer"], "theme": "dark", "exp": 1, "is_admin": True},
    {"user": "ann", "roles": ["root"], "theme": "dark", "exp": 1},
    {"user": "ann", "roles": ["admin", "admin"], "theme": "dark", "exp": 1},
    {"user": "Ann'; --", "roles": [], "theme": "dark", "exp": 1},
    {"user": "ann", "roles": [], "theme": "neon", "exp": 1},
    {"user": "ann", "roles": [], "theme": "dark", "exp": True},
    {"user": "ann", "roles": "admin", "theme": "dark", "exp": 1},
    ["not", "a", "dict"],
])
def test_ex03_schema_rejects(bad):
    m = load("ex03_safe_deserialise")
    with pytest.raises(ValueError):
        m.load_session(json.dumps(bad).encode())


def test_ex03_size_limit_and_garbage():
    m = load("ex03_safe_deserialise")
    with pytest.raises(ValueError):
        m.load_session(b"{" + b" " * 5000 + b"}")
    with pytest.raises(ValueError):
        m.load_session(b"\x80\x04not json")


# ---------------------------------------------------------------- ex04
SAMPLE = (
    "import pickle, subprocess, yaml, os\n"          # 1
    "DB_PASSWORD = 'FAKE-db-pass-123'\n"             # 2
    "API_KEY = 'changeme'\n"                         # 3 placeholder
    "TOKEN_ENV = 'APP_TOKEN'\n"                      # 4 env var name
    "def run(cmd, blob, text, db):\n"                # 5
    "    subprocess.run(cmd, shell=True)\n"          # 6
    "    subprocess.run([cmd], shell=False)\n"       # 7
    "    eval(text); exec(text)\n"                   # 8
    "    yaml.load(text)\n"                          # 9
    "    yaml.load(text, Loader=yaml.SafeLoader)\n"  # 10
    "    yaml.load(text, yaml.SafeLoader)\n"         # 11
    "    os.system(cmd)\n"                           # 12
    "    db.connect(password='FAKE-pw-998877')\n"    # 13
    "    pwd = os.environ['APP_PASSWORD']\n"         # 14
    "    return pickle.loads(blob)\n"                # 15
)


def test_ex04_call_name():
    m = load("ex04_ast_checks")
    import ast
    calls = [n for n in ast.walk(ast.parse("eval(x); pickle.loads(b); a.b.c(); f()()")) if isinstance(n, ast.Call)]
    assert sorted(m.call_name(c) for c in calls) == ["", "a.b.c", "eval", "f", "pickle.loads"]


def test_ex04_checks_find_the_right_lines():
    m = load("ex04_ast_checks")
    assert m.find_eval_exec(SAMPLE) == [8, 8]
    assert m.find_unsafe_deserialise(SAMPLE) == [9, 15]
    assert m.find_shell_true(SAMPLE) == [6, 12]
    assert m.find_hardcoded_secrets(SAMPLE) == [2, 13]


def test_ex04_never_executes_the_code():
    m = load("ex04_ast_checks")
    src = "raise SystemExit('this file must never run')\neval('1')\n"
    assert m.find_eval_exec(src) == [2]


# ---------------------------------------------------------------- ex05 mini-project
EXPECTED = {
    ("loaders.py", 13, "PYS002"), ("loaders.py", 17, "PYS002"), ("loaders.py", 21, "PYS002"),
    ("loaders.py", 29, "PYS002"), ("loaders.py", 33, "PYS001"),
    ("tokens.py", 12, "PYS008"), ("tokens.py", 16, "PYS009"), ("tokens.py", 20, "PYS006"),
    ("tokens.py", 24, "PYS010"),
    ("web_app.py", 8, "PYS005"), ("web_app.py", 9, "PYS004"), ("web_app.py", 14, "PYS003"),
    ("web_app.py", 18, "PYS003"), ("web_app.py", 22, "PYS007"), ("web_app.py", 26, "PYS004"),
    ("web_app.py", 30, "PYS005"),
}


def test_ex05_samples_exact_findings():
    m = load("ex05_bandit_lite")
    findings, n = m.scan_path(SAMPLES)
    assert n == 4
    assert {(f.file, f.line, f.rule_id) for f in findings} == EXPECTED
    assert findings == sorted(findings)
    assert all(f.severity == m.RULES[f.rule_id][0] for f in findings)


def test_ex05_clean_file_has_no_findings_and_nosec_works():
    m = load("ex05_bandit_lite")
    assert m.scan_path(SAMPLES / "clean.py")[0] == []
    # tokens.py line 28 has sha1 with "# nosec PYS009": suppressed
    assert not [f for f in m.scan_path(SAMPLES)[0] if f.file == "tokens.py" and f.line == 28]
    # a nosec for a DIFFERENT rule does not hide this one
    assert [f.rule_id for f in m.scan_source("eval(x)  # nosec PYS004\n")] == ["PYS001"]
    assert m.scan_source("eval(x)  # nosec\n") == []


def test_ex05_import_aliases_and_syntax_errors():
    m = load("ex05_bandit_lite")
    src = ("from pickle import loads as pl\nimport subprocess as sp\nfrom os import system\n"
           "from json import loads\npl(b)\nsp.call(c, shell=True)\nsystem(c)\nloads(b)\n")
    assert [(f.line, f.rule_id) for f in m.scan_source(src)] == [(5, "PYS002"), (6, "PYS003"), (7, "PYS003")]
    broken = m.scan_source("def broken(:\n", "broken.py")
    assert [(f.rule_id, f.file) for f in broken] == [("PYS000", "broken.py")]


def test_ex05_json_output_and_exit_codes():
    m = load("ex05_bandit_lite")
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "findings.json"
        assert m.main([str(SAMPLES), "--format", "json", "--out", str(out)]) == 1
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data["files_scanned"] == 4 and data["summary"] == {"HIGH": 7, "MEDIUM": 6, "LOW": 3}
        assert set(data["findings"][0]) == {"file", "line", "rule_id", "severity", "message"}
        assert m.main([str(SAMPLES / "tokens.py"), "--fail-on", "high", "--out", str(out)]) == 0
        assert m.main([str(SAMPLES / "tokens.py"), "--fail-on", "low", "--out", str(out)]) == 1
        assert m.main([str(SAMPLES / "clean.py"), "--fail-on", "low", "--out", str(out)]) == 0
        assert m.main([str(Path(d) / "nope")]) == 2


def test_ex05_scanning_never_imports_or_runs_files():
    m = load("ex05_bandit_lite")
    with tempfile.TemporaryDirectory() as d:
        marker = Path(d) / "RAN"
        (Path(d) / "trap.py").write_text(f"open({str(marker)!r}, 'w').write('x')\nimport os\nos.system('x')\n",
                                         encoding="utf-8")
        findings, _ = m.scan_path(d)
        assert [(f.line, f.rule_id) for f in findings] == [(3, "PYS003")]
        assert not marker.exists()
    assert not any("web_app" in name or "loaders" in name for name in sys.modules)
