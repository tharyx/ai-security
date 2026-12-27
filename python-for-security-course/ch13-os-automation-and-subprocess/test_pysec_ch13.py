"""Tests for chapter 13: OS automation and subprocess.

All files live in tempfile directories that the tests create and delete.
The only programs run are sys.executable (this Python) and one harmless `echo`.

    python -m pytest python-for-security-course/ch13-os-automation-and-subprocess
    $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch13-os-automation-and-subprocess
"""

import os, importlib.util
import stat
import sys
import tempfile
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw
def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


EXERCISES = ["ex01_permission_audit", "ex02_safe_subprocess", "ex03_file_integrity", "ex04_cleanup_old_files",
             "ex05_host_hygiene"]
F, D = stat.S_IFREG, stat.S_IFDIR
DAY = 86400
NOW = 1_800_000_000.0          # a fixed "now" (January 2027) so ages are deterministic


def make_tree(root: Path, files: dict) -> None:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


def set_age(path: Path, days: float) -> None:
    t = NOW - days * DAY
    os.utime(path, (t, t))


# ------------------------------------------------------------------ starters
@pytest.mark.parametrize("name", EXERCISES)
def test_ch13_every_exercise_starter_imports(name):
    spec = importlib.util.spec_from_file_location(f"pysec_ch13_starter_{name}", HERE / "exercises" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.__doc__


# ------------------------------------------------------------------ ex01 permissions
@pytest.mark.parametrize("name,mode,expected", [
    ("app.conf", F | 0o644, []),
    ("app.conf", F | 0o666, ["world-writable", "group-writable"]),
    ("app.conf", F | 0o664, ["group-writable"]),
    (".env", F | 0o600, []),
    (".env", F | 0o640, ["secret-readable-by-others"]),
    ("id_rsa", F | 0o644, ["secret-readable-by-others"]),
    ("backup.sh", F | 0o4755, ["setuid"]),
    ("tmp", D | 0o1777, []),
    ("upload", D | 0o777, ["world-writable-dir-without-sticky-bit"]),
])
def test_ex01_mode_findings(name, mode, expected):
    assert load("ex01_permission_audit").mode_findings(name, mode) == expected


def test_ex01_describe_mode_and_secret_names():
    m = load("ex01_permission_audit")
    assert m.describe_mode(F | 0o640) == "-rw-r-----"
    assert m.describe_mode(D | 0o1777) == "drwxrwxrwt"
    assert m.looks_secret("cwallet.sso") and m.looks_secret("PROD.ENV") and not m.looks_secret("app.conf")


def test_ex01_audit_tree_with_simulated_modes():
    m = load("ex01_permission_audit")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        make_tree(root, {"etc/app.conf": b"x", "etc/db.conf": b"x", "keys/server.key": b"FAKE"})
        modes = {"etc": D | 0o755, "keys": D | 0o700, "etc/app.conf": F | 0o644,
                 "etc/db.conf": F | 0o666, "keys/server.key": F | 0o644}
        result = m.audit_tree(root, modes)
    assert [(r["path"], r["finding"]) for r in result] == [
        ("etc/db.conf", "group-writable"), ("etc/db.conf", "world-writable"),
        ("keys/server.key", "secret-readable-by-others")]
    assert result[0]["mode"] == "-rw-rw-rw-"


@pytest.mark.skipif(os.name == "nt", reason="real POSIX permission bits need Linux/macOS")
def test_ex01_audit_tree_with_real_chmod():
    m = load("ex01_permission_audit")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        make_tree(root, {"open.conf": b"x"})
        os.chmod(root / "open.conf", 0o666)
        assert {r["finding"] for r in m.audit_tree(root)} >= {"world-writable"}


@pytest.mark.skipif(os.name != "nt", reason="Windows-only behaviour")
def test_ex01_windows_skips_paths_without_simulated_modes():
    m = load("ex01_permission_audit")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        make_tree(root, {"a.conf": b"x", "b.conf": b"x"})
        result = m.audit_tree(root, {"a.conf": F | 0o666})
    assert {r["path"] for r in result} == {"a.conf"}      # b.conf: bits mean nothing on Windows


# ------------------------------------------------------------------ ex02 subprocess
@pytest.mark.parametrize("arg", ["a;b", "a && b", "$(whoami)", "`id`", "a|b", "x > out", "%PATH%",
                                 "-rf", "--output=/tmp/x", "", "a\nb", "a\x00b", "x" * 300, 42])
def test_ex02_check_arg_refuses(arg):
    m = load("ex02_safe_subprocess")
    with pytest.raises(m.UnsafeArgument):
        m.check_arg(arg)


def test_ex02_check_arg_allows_plain_values():
    m = load("ex02_safe_subprocess")
    for ok in ("report.txt", "ORCLPDB1", "192.0.2.10", "a_b-c.d", "logs/2026/12"):
        assert m.check_arg(ok) == ok


def test_ex02_shell_true_is_injectable_but_list_argv_is_not():
    m = load("ex02_safe_subprocess")
    evil = "bob && echo INJECTED"
    assert "INJECTED" in m.unsafe_greet(evil).splitlines()          # the second command RAN
    assert m.safe_greet(evil).strip() == "Hello bob && echo INJECTED"  # just text


def test_ex02_run_safe_output_and_return_code():
    m = load("ex02_safe_subprocess")
    r = m.run_safe([sys.executable, "-c", "import sys; print(sys.argv[1:])"], ["report.txt"])
    assert r.ok and r.returncode == 0 and r.stdout.strip() == "['report.txt']" and not r.timed_out
    r = m.run_safe([sys.executable, "-c", "import sys; print('boom', file=sys.stderr); sys.exit(3)"])
    assert r.returncode == 3 and not r.ok and "boom" in r.stderr


def test_ex02_run_safe_timeout():
    m = load("ex02_safe_subprocess")
    start = time.monotonic()
    r = m.run_safe([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.5)
    assert r.timed_out and r.returncode is None and not r.ok
    assert time.monotonic() - start < 8


def test_ex02_run_safe_refuses_strings_and_unknown_programs():
    m = load("ex02_safe_subprocess")
    with pytest.raises(TypeError):
        m.run_safe(f"{sys.executable} -c print(1)")
    with pytest.raises(m.UnsafeArgument):
        m.run_safe(["powershell", "-c", "echo hi"])
    with pytest.raises(m.UnsafeArgument):
        m.run_safe([sys.executable, "-c", "print(1)"], ["x; echo INJECTED"])


def test_ex02_minimal_env_drops_secrets(monkeypatch):
    m = load("ex02_safe_subprocess")
    fake = {"PATH": "/usr/bin", "SystemRoot": "C:\\Windows", "AWS_SECRET_ACCESS_KEY": "FAKE", "DB_PASSWORD": "FAKE"}
    assert m.minimal_env(fake) == {"PATH": "/usr/bin", "SystemRoot": "C:\\Windows"}
    monkeypatch.setenv("PYSEC_FAKE_SECRET", "FAKE-value-123")
    r = m.run_safe([sys.executable, "-c", "import os; print(os.environ.get('PYSEC_FAKE_SECRET'))"])
    assert r.stdout.strip() == "None"


# ------------------------------------------------------------------ ex03 FIM
def test_ex03_hash_file_matches_known_value():
    m = load("ex03_file_integrity")
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "a.txt"
        p.write_bytes(b"abc")
        assert m.hash_file(p) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_ex03_baseline_diff_added_removed_changed():
    m = load("ex03_file_integrity")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        make_tree(root, {"app.conf": b"debug=false\n", "bin/run.sh": b"echo 1\n", "keep.txt": b"same\n",
                         "__pycache__/x.pyc": b"ignored"})
        before = m.build_baseline(root)
        assert set(before) == {"app.conf", "bin/run.sh", "keep.txt"}
        (root / "app.conf").write_bytes(b"debug=true\n")
        (root / "bin/run.sh").unlink()
        (root / "bin/helper.sh").write_bytes(b"echo new\n")
        diff = m.diff_baseline(before, m.build_baseline(root))
    assert diff == {"added": ["bin/helper.sh"], "removed": ["bin/run.sh"], "changed": ["app.conf"]}


def test_ex03_save_load_and_seal():
    m = load("ex03_file_integrity")
    base = {"b.txt": "22", "a.txt": "11"}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "baseline.json"
        m.save_baseline(base, path)
        first = path.read_bytes()
        m.save_baseline(dict(reversed(list(base.items()))), path)
        assert path.read_bytes() == first                   # sorted keys: same bytes
        assert m.load_baseline(path) == base
    key = b"FAKE-fim-key"
    tag = m.seal(base, key)
    assert m.verify_seal(base, key, tag)
    assert not m.verify_seal({**base, "a.txt": "99"}, key, tag)
    assert "compare_digest" in m.verify_seal.__code__.co_names


def test_ex03_custom_ignore_list():
    m = load("ex03_file_integrity")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        make_tree(root, {"keep/a.txt": b"1", "cache/b.txt": b"2", "c.txt": b"3"})
        assert set(m.build_baseline(root, ignore={"cache"})) == {"c.txt", "keep/a.txt"}


# ------------------------------------------------------------------ ex04 cleanup
def test_ex04_dry_run_lists_but_keeps_files():
    m = load("ex04_cleanup_old_files")
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        make_tree(base, {"logs/old.log": b"12345", "logs/new.log": b"1", "logs/old.trc": b"1",
                         "logs/sub/older.log": b"123"})
        for rel, age in (("logs/old.log", 40), ("logs/new.log", 1), ("logs/old.trc", 90), ("logs/sub/older.log", 60)):
            set_age(base / rel, age)
        report = m.cleanup(base / "logs", 30, base, now=NOW, pattern="*.log")
        assert report == {"dry_run": True, "files": ["old.log", "sub/older.log"], "bytes": 8, "errors": []}
        assert (base / "logs/old.log").exists()
        real = m.cleanup(base / "logs", 30, base, now=NOW, pattern="*.log", dry_run=False)
        assert real["files"] == ["old.log", "sub/older.log"] and not real["dry_run"]
        left = sorted(p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file())
    assert left == ["logs/new.log", "logs/old.trc"]


def test_ex04_refuses_dangerous_roots():
    m = load("ex04_cleanup_old_files")
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
        base = Path(tmp)
        with pytest.raises(m.UnsafeCleanup):
            m.check_cleanup_root(other, base)                         # outside the base
        with pytest.raises(m.UnsafeCleanup):
            m.check_cleanup_root(base / ".." / Path(other).name, base)  # ../ escape
        with pytest.raises(m.UnsafeCleanup):
            m.check_cleanup_root(base / "missing", base)
        with pytest.raises(m.UnsafeCleanup):
            m.check_cleanup_root(base, Path(base.anchor))            # base = filesystem root
        with pytest.raises(m.UnsafeCleanup):
            m.find_old_files(base, -1, now=NOW)
        assert m.check_cleanup_root(base, base) == base.resolve()


def test_ex04_find_old_files_age_and_pattern():
    m = load("ex04_cleanup_old_files")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        make_tree(root, {"a.log": b"", "b.log": b"", "c.dmp": b""})
        set_age(root / "a.log", 10)
        set_age(root / "b.log", 5)
        set_age(root / "c.dmp", 10)
        names = lambda found: [p.name for p in found]
        assert names(m.find_old_files(root, 7, now=NOW)) == ["a.log", "c.dmp"]
        assert names(m.find_old_files(root, 7, now=NOW, pattern="*.log")) == ["a.log"]
        assert names(m.find_old_files(root, 0, now=NOW)) == ["a.log", "b.log", "c.dmp"]


# ------------------------------------------------------------------ ex05 host hygiene (mini-project)
def hygiene_run(m, drift=True):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    modes = m.build_fake_host(root, NOW)
    baseline = m.sha256_tree(root)
    if drift:
        m.simulate_drift(root)
        modes["bin/helper.sh"] = F | 0o755
    return tmp, root, modes, baseline


def test_ex05_each_check_finds_its_problems():
    m = load("ex05_host_hygiene")
    tmp, root, modes, baseline = hygiene_run(m)
    with tmp:
        perms = {(f.path, f.severity, f.detail.split(" (")[0]) for f in m.check_permissions(modes)}
        assert perms == {("etc/db.conf", "high", "world-writable"), ("bin/backup.sh", "high", "setuid"),
                         ("secrets/app.env", "high", "secret file readable by others")}
        env = m.scan_env_files(root)
        assert [(f.path, f.detail.split(":")[1].split()[0]) for f in env] == [
            ("secrets/.env", "AWS_SECRET_ACCESS_KEY"), ("secrets/app.env", "DB_PASSWORD")]
        stale = m.stale_temp_files(root, NOW)
        assert [(f.path, f.severity) for f in stale] == [("tmp/export_2026_10.dmp.part", "low")]
        drift = {(f.path, f.severity) for f in m.integrity_drift(root, baseline)}
        assert drift == {("bin/backup.sh", "high"), ("bin/helper.sh", "medium")}


def test_ex05_secret_values_never_appear_in_report():
    m = load("ex05_host_hygiene")
    tmp, root, modes, baseline = hygiene_run(m)
    with tmp:
        text = m.render(m.run_checks(root, baseline, modes, NOW))
    assert "FAKE-db-pass-123" not in text and "FAKE-secret-0000" not in text
    assert "DB_PASSWORD has a literal value (16 chars)" in text
    assert "API_TOKEN" not in text            # vault: reference is fine
    assert "EMPTY_SECRET" not in text


def test_ex05_report_order_and_exit_codes():
    m = load("ex05_host_hygiene")
    tmp, root, modes, baseline = hygiene_run(m)
    with tmp:
        report = m.run_checks(root, baseline, modes, NOW)
    sev = [f.severity for f in report.findings]
    assert sev == sorted(sev, key=lambda s: -m.SEVERITY_ORDER[s])
    assert report.counts() == {"high": 6, "medium": 1, "low": 1}
    assert m.exit_code(report) == 2
    assert m.render(report).splitlines()[0] == "host hygiene: 6 high, 1 medium, 1 low"
    assert m.render(report).splitlines()[-1] == "exit code 2"
    assert m.exit_code(m.Report([m.Finding("stale-temp", "low", "tmp/x", "9 days old")])) == 1
    assert m.exit_code(m.Report([])) == 0


def test_ex05_clean_host_after_fixes_exits_zero():
    m = load("ex05_host_hygiene")
    tmp, root, modes, _ = hygiene_run(m, drift=False)
    with tmp:
        (root / "secrets/app.env").write_text("DB_USER=app\nDB_PASSWORD=vault:kv/app/db\n", encoding="utf-8")
        (root / "secrets/.env").write_text("AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}\n", encoding="utf-8")
        (root / "tmp/export_2026_10.dmp.part").unlink()
        fixed = {rel: F | 0o600 if rel.startswith("secrets/") else F | 0o644 for rel in modes}
        report = m.run_checks(root, m.sha256_tree(root), fixed, NOW)
    assert report.findings == [] and m.exit_code(report) == 0
