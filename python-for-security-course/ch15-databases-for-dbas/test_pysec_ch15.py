"""Tests for chapter 15: databases for DBAs.

They run against solutions/ by default. Point them at your own work:

    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch15-databases-for-dbas -k ex03
    Remove-Item Env:PYSEC_ANSWERS
"""

import csv
import importlib.util
import json
import os
import sqlite3
import tempfile
from datetime import date
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


def load_helper():
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_fake_dictionary", HERE / "fake_dictionary.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


FD = load_helper()


@pytest.fixture
def dictionary():
    conn = FD.build()
    yield conn
    conn.close()


# ---------------------------------------------------------------- starters

def test_ch15_every_starter_imports():
    names = sorted(p.stem for p in (HERE / "exercises").glob("ex*.py"))
    assert names == ["ex01_parameterised_crud", "ex02_find_injectable_sql", "ex03_privilege_audit",
                     "ex04_mask_pii_export", "ex05_audit_report"]
    for name in names:
        spec = importlib.util.spec_from_file_location(f"pysec_ch15_starter_{name}", HERE / "exercises" / f"{name}.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # must not raise


def test_ch15_fake_dictionary_is_fake_and_stable(dictionary):
    users = [r[0] for r in dictionary.execute("SELECT USERNAME FROM DBA_USERS ORDER BY 1")]
    assert len(users) == 12 and "SCOTT" in users
    v = FD.fake_verifier("scott", "tiger")
    assert v == FD.fake_verifier("SCOTT", "TIGER") and len(v) == 16
    assert v in FD.known_default_verifiers()


# ---------------------------------------------------------------- ex01

def test_ex01_crud_round_trip():
    m = load("ex01_parameterised_crud")
    db = m.connect()
    cid = m.add_customer(db, "Asha Rao", "asha@example.com", 10)
    assert m.get_customer(db, cid) == {"id": cid, "name": "Asha Rao", "email": "asha@example.com", "credits": 10}
    assert m.update_email(db, cid, "asha.rao@example.com") == 1
    assert m.update_email(db, 999, "nobody@example.com") == 0
    assert m.find_by_email(db, "asha.rao@example.com")[0]["id"] == cid
    assert m.delete_customer(db, cid) == 1
    assert m.get_customer(db, cid) is None


def test_ex01_injection_strings_are_only_data():
    m = load("ex01_parameterised_crud")
    db = m.connect()
    m.add_customer(db, "Ben", "ben@example.com")
    assert m.find_by_email(db, "x' OR '1'='1") == []
    evil = "eve'); DROP TABLE customers; --"
    cid = m.add_customer(db, evil, "eve@example.com")
    assert m.get_customer(db, cid)["name"] == evil  # stored literally
    assert db.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 2


def test_ex01_transfer_is_atomic():
    m = load("ex01_parameterised_crud")
    db = m.connect()
    a = m.add_customer(db, "A", "a@example.com", 100)
    b = m.add_customer(db, "B", "b@example.com", 0)
    m.transfer_credits(db, a, b, 30)
    assert (m.get_customer(db, a)["credits"], m.get_customer(db, b)["credits"]) == (70, 30)
    with pytest.raises(ValueError, match="insufficient"):
        m.transfer_credits(db, b, a, 31)
    with pytest.raises(LookupError):
        m.transfer_credits(db, a, 999, 5)       # the debit must be rolled back too
    with pytest.raises(ValueError):
        m.transfer_credits(db, a, b, 0)
    assert (m.get_customer(db, a)["credits"], m.get_customer(db, b)["credits"]) == (70, 30)


def test_ex01_sort_uses_allowlist():
    m = load("ex01_parameterised_crud")
    db = m.connect()
    m.add_customer(db, "Zed", "z@example.com", 1)
    m.add_customer(db, "Amy", "a@example.com", 9)
    assert [r["name"] for r in m.list_customers(db)] == ["Amy", "Zed"]
    assert [r["name"] for r in m.list_customers(db, "credits")] == ["Amy", "Zed"]
    for bad in ["name; DROP TABLE customers", "(SELECT 1)", "id"]:
        with pytest.raises(ValueError):
            m.list_customers(db, bad)


# ---------------------------------------------------------------- ex02

def test_ex02_kinds_detected():
    m = load("ex02_find_injectable_sql")
    src = "\n".join([
        'cur.execute(f"SELECT * FROM t WHERE id = {x}")',
        'cur.execute("SELECT * FROM t WHERE id = " + x)',
        'cur.execute("SELECT * FROM t WHERE id = %s" % x)',
        'cur.execute("SELECT * FROM t WHERE id = {}".format(x))',
    ])
    assert [f.kind for f in m.scan_source(src)] == ["f-string", "concatenation", "percent-format", "format"]


def test_ex02_safe_patterns_not_flagged():
    m = load("ex02_find_injectable_sql")
    src = "\n".join([
        'Q = "SELECT * FROM t"',
        'cur.execute(Q)',
        'cur.execute("SELECT * FROM t WHERE id = ?", (x,))',
        'cur.execute("SELECT * FROM t WHERE id = :id", {"id": x})',
        'cur.execute(f"SELECT 1")',
        'print(f"not sql {x}")',
    ])
    assert m.scan_source(src) == []


def test_ex02_variables_and_suppression():
    m = load("ex02_find_injectable_sql")
    src = "\n".join([
        'sql = f"SELECT * FROM t WHERE a = {a}"',
        'cur.execute(sql)',
        'q = "SELECT * FROM t"',
        'q += " WHERE b = " + b',
        'cur.executemany(q, rows)',
        'cur.execute(f"SELECT * FROM t ORDER BY {col}")  # reviewed: allowlisted column',
    ])
    found = m.scan_source(src, "x.py")
    assert [(f.line, f.kind) for f in found] == [(2, "variable:sql"), (5, "variable:q")]
    assert found[0].file == "x.py" and found[0].code == "cur.execute(sql)"


def test_ex02_sample_folder():
    m = load("ex02_find_injectable_sql")
    found = m.scan_folder(HERE / "data" / "sample_code")
    per_file = {}
    for f in found:
        per_file[f.file] = per_file.get(f.file, 0) + 1
    assert per_file == {"orders_repo.py": 4, "report_job.py": 2, "safe_repo.py": 1}
    assert all("# reviewed:" not in f.code for f in found)


def test_ex02_own_solutions_are_clean():
    # Our own chapter code uses binds; the two dynamic spots carry a "# reviewed:" note.
    m = load("ex02_find_injectable_sql")
    assert m.scan_folder(HERE / "solutions") == []


# ---------------------------------------------------------------- ex03

def test_ex03_status_counts(dictionary):
    m = load("ex03_privilege_audit")
    assert m.account_status_counts(dictionary) == {"OPEN": 10, "LOCKED": 1, "EXPIRED & LOCKED": 1}


def test_ex03_dba_holders_include_nested_roles(dictionary):
    m = load("ex03_privilege_audit")
    holders = m.users_with_role(dictionary, "DBA")
    assert [u for u, _ in holders] == ["APP_OWNER", "JDOE", "RPT_USER", "SYS", "SYSTEM"]
    assert ("RPT_USER", "RPT_USER -> REPORTING -> ANALYTICS_ADMIN -> DBA") in holders
    assert m.users_with_role(dictionary, "NO_SUCH_ROLE") == []


def test_ex03_public_and_any(dictionary):
    m = load("ex03_privilege_audit")
    assert m.public_execute_grants(dictionary) == ["UTL_FILE", "UTL_HTTP"]
    assert m.public_execute_grants(dictionary, ["DBMS_LOB"]) == ["DBMS_LOB"]
    assert m.public_execute_grants(dictionary, ["x') OR 1=1 --"]) == []
    assert m.any_privilege_grants(dictionary) == [
        ("ASMITH", "EXECUTE ANY PROCEDURE"), ("OLD_ETL", "DROP ANY TABLE"), ("RPT_USER", "SELECT ANY TABLE")]


def test_ex03_weak_profiles_and_maintained(dictionary):
    m = load("ex03_privilege_audit")
    weak = m.weak_profile_settings(dictionary)
    assert [(w["profile"], w["resource"]) for w in weak] == [
        ("APP_PROFILE", "FAILED_LOGIN_ATTEMPTS"), ("APP_PROFILE", "PASSWORD_LIFE_TIME"),
        ("APP_PROFILE", "PASSWORD_VERIFY_FUNCTION"), ("DEFAULT", "PASSWORD_VERIFY_FUNCTION")]
    assert all(w["reason"] for w in weak)
    assert len(m.weak_profile_settings(dictionary, max_failed_logins=4)) == 6  # 5 and 10 now too high
    assert m.open_oracle_maintained(dictionary) == ["DBSNMP"]


# ---------------------------------------------------------------- ex04

def test_ex04_maskers():
    m = load("ex04_mask_pii_export")
    assert m.mask_email("asha.rao@example.com") == "a***@example.com"
    assert m.mask_email("not-an-email") == "***" and m.mask_email("a@b@c") == "***"
    assert m.mask_card("4111 1111 1111 1234") == "************1234"
    assert m.mask_card("123") == "****"
    assert m.mask_name("Asha Rao") == "A*** R***"
    assert m.safe_cell("=SUM(A1)") == "'=SUM(A1)" and m.safe_cell("@cmd") == "'@cmd"
    assert m.safe_cell("Pune") == "Pune" and m.safe_cell(5) == 5


def test_ex04_pseudonym_is_stable_and_keyed():
    m = load("ex04_mask_pii_export")
    k1, k2 = b"k1" * 16, b"k2" * 16
    t = m.pseudonymise("C-1001", k1)
    assert t.startswith("tok_") and len(t) == 20
    assert t == m.pseudonymise("C-1001", k1) != m.pseudonymise("C-1001", k2)
    assert m.pseudonymise("C-1002", k1) != t


def test_ex04_apply_policy_does_not_mutate():
    m = load("ex04_mask_pii_export")
    row = {"full_name": "Ben Ortiz", "national_id": "FAKE-ID-9", "city": "Leeds", "email": None}
    out = m.apply_policy(row, m.POLICY, b"k" * 32)
    assert out == {"full_name": "B*** O***", "city": "Leeds", "email": None}
    assert row["national_id"] == "FAKE-ID-9"
    with pytest.raises(ValueError):
        m.apply_policy({"x": "1"}, {"x": "rot13"}, b"k")


def test_ex04_csv_and_json_exports():
    m = load("ex04_mask_pii_export")
    cols, rows = m.query_to_dicts(m.make_demo_db(), "SELECT * FROM customers WHERE city <> ? ORDER BY customer_ref", ("x",))
    assert cols == ["customer_ref", "full_name", "email", "card_number", "national_id", "city"] and len(rows) == 3
    with tempfile.TemporaryDirectory() as tmp:
        assert m.export_csv(rows, Path(tmp) / "c.csv", m.POLICY, b"k" * 32) == 3
        with open(Path(tmp) / "c.csv", newline="", encoding="utf-8") as fh:
            got = list(csv.DictReader(fh))
        text = (Path(tmp) / "c.csv").read_text(encoding="utf-8")
        assert "national_id" not in got[0] and "FAKE-ID" not in text and "4111" + "1111" not in text
        assert got[2]["full_name"].startswith("'=") and got[2]["city"] == "'-Oslo"
        assert m.export_json(rows, Path(tmp) / "c.json", m.POLICY, b"k" * 32) == 3
        data = json.loads((Path(tmp) / "c.json").read_text(encoding="utf-8"))
        assert data[0]["email"] == "a***@example.com" and data[0]["card_number"].endswith("1111")


# ---------------------------------------------------------------- ex05 mini-project

def _audit(m, conn):
    return m.run_audit(conn, date.fromisoformat(FD.AUDIT_DATE), {"SYS", "SYSTEM", "JDOE"}, FD.known_default_verifiers())


def test_ex05_findings_and_order(dictionary):
    m = load("ex05_audit_report")
    found = _audit(m, dictionary)
    got = [(f.check_id, f.severity, f.subject) for f in found]
    assert got == [
        ("DB-01", "critical", "APP_OWNER"), ("DB-01", "critical", "RPT_USER"),
        ("DB-03", "critical", "DBSNMP"), ("DB-03", "critical", "SCOTT"),
        ("DB-02", "high", "SYS.UTL_FILE"), ("DB-02", "high", "SYS.UTL_HTTP"),
        ("DB-05", "high", "ASMITH"), ("DB-05", "high", "OLD_ETL"), ("DB-05", "high", "RPT_USER"),
        ("DB-04", "medium", "ASMITH"), ("DB-04", "medium", "SCOTT"),
        ("DB-06", "medium", "PROFILE APP_PROFILE"), ("DB-06", "medium", "PROFILE DEFAULT"),
        ("DB-03", "low", "OUTLN"),
    ]
    assert "REPORTING -> ANALYTICS_ADMIN" in found[1].detail
    assert m.summary(found) == {"critical": 4, "high": 5, "medium": 4, "low": 1}


def test_ex05_fixing_the_data_removes_findings(dictionary):
    m = load("ex05_audit_report")
    with dictionary:
        dictionary.execute("DELETE FROM DBA_ROLE_PRIVS WHERE GRANTEE = 'APP_OWNER' AND GRANTED_ROLE = 'DBA'")
        dictionary.execute("UPDATE DBA_USERS SET ACCOUNT_STATUS = 'LOCKED' WHERE USERNAME = 'SCOTT'")
        dictionary.execute("DELETE FROM DBA_TAB_PRIVS WHERE GRANTEE = 'PUBLIC' AND TABLE_NAME = 'UTL_FILE'")
    found = _audit(m, dictionary)
    subjects = {(f.check_id, f.subject, f.severity) for f in found}
    assert ("DB-01", "APP_OWNER", "critical") not in subjects
    assert ("DB-03", "SCOTT", "low") in subjects and ("DB-04", "SCOTT", "medium") not in subjects
    assert ("DB-02", "SYS.UTL_FILE", "high") not in subjects


def test_ex05_stale_threshold(dictionary):
    m = load("ex05_audit_report")
    stale = m.check_stale_accounts(dictionary, date(2026, 12, 1), max_idle_days=1)
    assert [f.subject for f in stale] == ["APP_OWNER", "ASMITH", "RPT_USER", "SCOTT"]
    assert m.check_stale_accounts(dictionary, date(2026, 12, 1), max_idle_days=1000) == []


def test_ex05_report_rendering(dictionary):
    m = load("ex05_audit_report")
    found = _audit(m, dictionary)
    md = m.render_markdown(found, "FAKEPROD", date(2026, 12, 1))
    assert md.startswith("# Database security audit: FAKEPROD")
    assert "2026-12-01" in md and "| critical | 4 |" in md
    assert md.count("| DB-0") == len(found)
    tricky = [m.AuditFinding("DB-99", "low", "A|B", "x|y", "fix")]
    assert "A\\|B" in m.render_markdown(tricky, "X", date(2026, 1, 1))
    assert json.loads(m.to_json(found))[0]["check_id"] == "DB-01"


def test_ex05_empty_dictionary_is_clean():
    m = load("ex05_audit_report")
    conn = sqlite3.connect(":memory:")
    conn.executescript((HERE / "data" / "fake_dictionary.sql").read_text(encoding="utf-8").split("INSERT INTO")[0])
    assert m.run_audit(conn, date(2026, 12, 1), set(), set()) == []
    assert m.summary([]) == {"critical": 0, "high": 0, "medium": 0, "low": 0}
