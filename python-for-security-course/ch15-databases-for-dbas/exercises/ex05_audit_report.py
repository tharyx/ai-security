"""Chapter 15 mini-project: an Oracle-style security audit report over the FAKE dictionary.

Checks
    DB-01  DBA role (direct or nested) held by a user who is not on the approved list   critical
    DB-02  PUBLIC can EXECUTE a sensitive package                                     high
    DB-03  account still uses a known default password (OPEN: critical, else low)     critical/low
    DB-04  stale account: OPEN, not Oracle-maintained, no login for > max_idle_days   medium
    DB-05  '... ANY ...' system privilege granted to a non-admin grantee              high
    DB-06  weak password profile assigned to OPEN password-authenticated accounts     medium

Reuse your exercise 3 queries: copy them in (this file must stand alone).

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch15-databases-for-dbas -k ex05
"""

import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import date

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SENSITIVE_PACKAGES = ("UTL_FILE", "UTL_HTTP", "UTL_TCP", "UTL_SMTP", "UTL_INADDR", "DBMS_JAVA", "DBMS_SCHEDULER")
ADMIN_GRANTEES = {"SYS", "SYSTEM", "DBA"}


@dataclass
class AuditFinding:
    check_id: str
    severity: str
    subject: str        # a username, "SYS.UTL_FILE" or "PROFILE APP_PROFILE"
    detail: str
    recommendation: str


def check_dba_grants(conn: sqlite3.Connection, approved: set[str]) -> list[AuditFinding]:
    """DB-01: users holding DBA (directly or via nested roles) who are not approved.
    Put the path (e.g. "RPT_USER -> REPORTING -> ANALYTICS_ADMIN -> DBA") in detail."""
    raise NotImplementedError("TODO ex05: check_dba_grants")


def check_public_execute(conn: sqlite3.Connection, sensitive=SENSITIVE_PACKAGES) -> list[AuditFinding]:
    """DB-02: one finding per sensitive package executable by PUBLIC; subject "OWNER.PACKAGE"."""
    raise NotImplementedError("TODO ex05: check_public_execute")


def check_default_passwords(conn: sqlite3.Connection, known_verifiers: set[str]) -> list[AuditFinding]:
    """DB-03: JOIN DBA_USERS to FAKE_PASSWORD_VERIFIERS; a verifier in known_verifiers is a finding.
    OPEN -> critical, any other status -> low."""
    raise NotImplementedError("TODO ex05: check_default_passwords")


def check_stale_accounts(conn: sqlite3.Connection, today: date, max_idle_days: int = 90) -> list[AuditFinding]:
    """DB-04: OPEN, ORACLE_MAINTAINED='N' accounts with no login for > max_idle_days.
    Never logged in (LAST_LOGIN NULL) counts from CREATED. Hint: date.fromisoformat()."""
    raise NotImplementedError("TODO ex05: check_stale_accounts")


def check_any_privileges(conn: sqlite3.Connection, admin_grantees=ADMIN_GRANTEES) -> list[AuditFinding]:
    """DB-05: one finding per (grantee, '... ANY ...' privilege) outside admin_grantees."""
    raise NotImplementedError("TODO ex05: check_any_privileges")


def check_weak_profiles(conn: sqlite3.Connection, max_failed_logins: int = 10) -> list[AuditFinding]:
    """DB-06: one finding per weak profile used by OPEN, AUTHENTICATION_TYPE='PASSWORD' accounts.
    subject "PROFILE <name>"; list the weak settings and the users in detail."""
    raise NotImplementedError("TODO ex05: check_weak_profiles")


def run_audit(conn: sqlite3.Connection, today: date, approved_dbas: set[str], known_verifiers: set[str],
              max_idle_days: int = 90) -> list[AuditFinding]:
    """Run every check; sort by severity (worst first), then check_id, then subject."""
    raise NotImplementedError("TODO ex05: run_audit")


def summary(findings: list[AuditFinding]) -> dict[str, int]:
    """Counts per severity, always with all four keys (critical, high, medium, low)."""
    raise NotImplementedError("TODO ex05: summary")


def render_markdown(findings: list[AuditFinding], db_name: str, today: date) -> str:
    """A Markdown report: a '# Database security audit: <db_name>' title, the audit date,
    a severity summary table, then one table row per finding. Escape '|' inside cells."""
    raise NotImplementedError("TODO ex05: render_markdown")


def to_json(findings: list[AuditFinding]) -> str:
    """GIVEN."""
    return json.dumps([asdict(f) for f in findings], indent=2)


if __name__ == "__main__":
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("fake_dictionary", Path(__file__).resolve().parent.parent / "fake_dictionary.py")
    fd = importlib.util.module_from_spec(spec); spec.loader.exec_module(fd)
    db = fd.build()
    result = run_audit(db, date.fromisoformat(fd.AUDIT_DATE), {"SYS", "SYSTEM", "JDOE"}, fd.known_default_verifiers())
    print(render_markdown(result, "FAKEPROD (fake data)", date.fromisoformat(fd.AUDIT_DATE)))
