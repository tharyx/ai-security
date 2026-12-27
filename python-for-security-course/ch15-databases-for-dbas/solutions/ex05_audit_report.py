"""Chapter 15 mini-project (SOLUTION): an Oracle-style security audit report over the FAKE dictionary.

Checks
    DB-01  DBA role (direct or nested) held by a user who is not on the approved list   critical
    DB-02  PUBLIC can EXECUTE a sensitive package                                     high
    DB-03  account still uses a known default password (OPEN: critical, else low)     critical/low
    DB-04  stale account: OPEN, not Oracle-maintained, no login for > max_idle_days   medium
    DB-05  '... ANY ...' system privilege granted to a non-admin grantee              high
    DB-06  weak password profile assigned to OPEN accounts                            medium

Run it:
    python python-for-security-course/ch15-databases-for-dbas/solutions/ex05_audit_report.py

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
    subject: str
    detail: str
    recommendation: str


def check_dba_grants(conn: sqlite3.Connection, approved: set[str]) -> list[AuditFinding]:
    """DB-01: users holding DBA (directly or via nested roles) who are not approved."""
    sql = """
    WITH RECURSIVE holders(grantee, path, depth) AS (
        SELECT GRANTEE, GRANTEE || ' -> ' || GRANTED_ROLE, 1 FROM DBA_ROLE_PRIVS WHERE GRANTED_ROLE = 'DBA'
        UNION ALL
        SELECT rp.GRANTEE, rp.GRANTEE || ' -> ' || h.path, h.depth + 1
          FROM DBA_ROLE_PRIVS rp JOIN holders h ON rp.GRANTED_ROLE = h.grantee WHERE h.depth < 10
    )
    SELECT h.grantee, h.path FROM holders h JOIN DBA_USERS u ON u.USERNAME = h.grantee ORDER BY 1, 2
    """
    out = []
    for user, path in conn.execute(sql):
        if user not in approved:
            out.append(AuditFinding("DB-01", "critical", user, f"holds DBA via {path}",
                                    "Revoke DBA; grant only the privileges the job needs (least privilege)."))
    return out


def check_public_execute(conn: sqlite3.Connection, sensitive=SENSITIVE_PACKAGES) -> list[AuditFinding]:
    """DB-02: sensitive packages executable by PUBLIC."""
    sensitive = list(sensitive)
    marks = ", ".join("?" for _ in sensitive)
    sql = ("SELECT OWNER, TABLE_NAME FROM DBA_TAB_PRIVS WHERE GRANTEE = 'PUBLIC' AND PRIVILEGE = 'EXECUTE' "
           "AND TABLE_NAME IN (" + marks + ") ORDER BY TABLE_NAME")  # reviewed: placeholders only
    return [AuditFinding("DB-02", "high", f"{owner}.{pkg}", "EXECUTE granted to PUBLIC",
                         f"REVOKE EXECUTE ON {owner}.{pkg} FROM PUBLIC; grant it to named accounts that need it (test first).")
            for owner, pkg in conn.execute(sql, sensitive)]


def check_default_passwords(conn: sqlite3.Connection, known_verifiers: set[str]) -> list[AuditFinding]:
    """DB-03: verifier is in the known-default list. OPEN -> critical, otherwise low."""
    rows = conn.execute(
        "SELECT u.USERNAME, u.ACCOUNT_STATUS, v.VERIFIER FROM DBA_USERS u "
        "JOIN FAKE_PASSWORD_VERIFIERS v ON v.USERNAME = u.USERNAME ORDER BY u.USERNAME"
    ).fetchall()
    out = []
    for user, status, verifier in rows:
        if verifier in known_verifiers:
            sev = "critical" if status == "OPEN" else "low"
            out.append(AuditFinding("DB-03", sev, user, f"default password in use (status {status})",
                                    "Change the password now; lock the account if it is not needed."))
    return out


def check_stale_accounts(conn: sqlite3.Connection, today: date, max_idle_days: int = 90) -> list[AuditFinding]:
    """DB-04: OPEN, ORACLE_MAINTAINED='N' accounts with no login for > max_idle_days.

    Never logged in counts from CREATED.
    """
    out = []
    rows = conn.execute(
        "SELECT USERNAME, CREATED, LAST_LOGIN FROM DBA_USERS "
        "WHERE ACCOUNT_STATUS = 'OPEN' AND ORACLE_MAINTAINED = 'N' ORDER BY USERNAME"
    )
    for user, created, last_login in rows:
        since = date.fromisoformat(last_login or created)
        idle = (today - since).days
        if idle > max_idle_days:
            what = f"last login {last_login}" if last_login else f"never logged in (created {created})"
            out.append(AuditFinding("DB-04", "medium", user, f"{what}: idle {idle} days",
                                    "Confirm the owner in a user access review; lock, then drop if unused."))
    return out


def check_any_privileges(conn: sqlite3.Connection, admin_grantees=ADMIN_GRANTEES) -> list[AuditFinding]:
    """DB-05: '... ANY ...' system privileges outside the admin grantees."""
    rows = conn.execute(
        "SELECT GRANTEE, PRIVILEGE FROM DBA_SYS_PRIVS WHERE PRIVILEGE LIKE '% ANY %' ORDER BY GRANTEE, PRIVILEGE"
    )
    return [AuditFinding("DB-05", "high", grantee, f"has {priv}",
                         "Replace the ANY privilege with object grants on the specific schema objects.")
            for grantee, priv in rows if grantee not in admin_grantees]


def check_weak_profiles(conn: sqlite3.Connection, max_failed_logins: int = 10) -> list[AuditFinding]:
    """DB-06: one finding per weak profile that OPEN accounts use, listing the users."""
    weak: dict[str, list[str]] = {}
    for profile, resource, limit in conn.execute('SELECT PROFILE, RESOURCE_NAME, "LIMIT" FROM DBA_PROFILES ORDER BY 1, 2'):
        if resource == "FAILED_LOGIN_ATTEMPTS" and (limit == "UNLIMITED" or (limit.isdigit() and int(limit) > max_failed_logins)):
            weak.setdefault(profile, []).append(f"{resource}={limit}")
        elif resource == "PASSWORD_LIFE_TIME" and limit == "UNLIMITED":
            weak.setdefault(profile, []).append(f"{resource}={limit}")
        elif resource == "PASSWORD_VERIFY_FUNCTION" and limit == "NULL":
            weak.setdefault(profile, []).append(f"{resource}={limit}")
    out = []
    for profile, issues in sorted(weak.items()):
        users = [r[0] for r in conn.execute(
            "SELECT USERNAME FROM DBA_USERS WHERE PROFILE = :p AND ACCOUNT_STATUS = 'OPEN' "
            "AND AUTHENTICATION_TYPE = 'PASSWORD' ORDER BY USERNAME", {"p": profile})]
        if users:
            out.append(AuditFinding("DB-06", "medium", f"PROFILE {profile}",
                                    f"{', '.join(issues)}; used by {', '.join(users)}",
                                    "Set lockout, expiry and a verify function; move service accounts to external auth or a wallet."))
    return out


def run_audit(conn: sqlite3.Connection, today: date, approved_dbas: set[str], known_verifiers: set[str],
              max_idle_days: int = 90) -> list[AuditFinding]:
    """Run every check; sort by severity (worst first), then check_id, then subject."""
    findings = (check_dba_grants(conn, approved_dbas) + check_public_execute(conn)
                + check_default_passwords(conn, known_verifiers) + check_stale_accounts(conn, today, max_idle_days)
                + check_any_privileges(conn) + check_weak_profiles(conn))
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.check_id, f.subject))


def summary(findings: list[AuditFinding]) -> dict[str, int]:
    """Counts per severity, always with all four keys."""
    counts = {s: 0 for s in SEVERITY_RANK}
    for f in findings:
        counts[f.severity] += 1
    return counts


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(findings: list[AuditFinding], db_name: str, today: date) -> str:
    """A Markdown report: title, summary table, findings table."""
    counts = summary(findings)
    lines = [f"# Database security audit: {db_name}", "", f"Audit date: {today.isoformat()}  ",
             f"Findings: {len(findings)}", "", "| Severity | Count |", "|---|---|"]
    lines += [f"| {sev} | {n} |" for sev, n in counts.items()]
    lines += ["", "| ID | Severity | Subject | Detail | Recommendation |", "|---|---|---|---|---|"]
    lines += [f"| {f.check_id} | {f.severity} | {_cell(f.subject)} | {_cell(f.detail)} | {_cell(f.recommendation)} |"
              for f in findings]
    return "\n".join(lines) + "\n"


def to_json(findings: list[AuditFinding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2)


if __name__ == "__main__":
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("fake_dictionary", Path(__file__).resolve().parent.parent / "fake_dictionary.py")
    fd = importlib.util.module_from_spec(spec); spec.loader.exec_module(fd)
    db = fd.build()
    result = run_audit(db, date.fromisoformat(fd.AUDIT_DATE), {"SYS", "SYSTEM", "JDOE"}, fd.known_default_verifiers())
    print(render_markdown(result, "FAKEPROD (fake data)", date.fromisoformat(fd.AUDIT_DATE)))
