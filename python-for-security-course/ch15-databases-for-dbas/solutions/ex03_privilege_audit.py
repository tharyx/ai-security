"""Chapter 15, exercise 3 (SOLUTION): privilege audit queries over the FAKE data dictionary.

The same questions you ask in SQL*Plus, asked from Python so the answer can feed a report,
a ticket or a SIEM. The connection comes from fake_dictionary.build().

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch15-databases-for-dbas -k ex03
"""

import sqlite3

# Packages that a hardening benchmark (for example CIS for Oracle) usually wants revoked
# from PUBLIC. Check the benchmark for your version; this list is a teaching subset.
SENSITIVE_PACKAGES = ("UTL_FILE", "UTL_HTTP", "UTL_TCP", "UTL_SMTP", "UTL_INADDR", "DBMS_JAVA", "DBMS_SCHEDULER")
ADMIN_GRANTEES = ("SYS", "SYSTEM", "DBA")


def account_status_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Warm-up: {"OPEN": 10, "LOCKED": 1, ...} from DBA_USERS."""
    rows = conn.execute("SELECT ACCOUNT_STATUS, COUNT(*) FROM DBA_USERS GROUP BY ACCOUNT_STATUS").fetchall()
    return dict(rows)


def users_with_role(conn: sqlite3.Connection, role: str) -> list[tuple[str, str]]:
    """Every USER (not role) holding `role` directly or through nested roles.

    Returns sorted (username, path) pairs, e.g. ("RPT_USER", "RPT_USER -> REPORTING -> ANALYTICS_ADMIN -> DBA").
    Oracle equivalent: a CONNECT BY PRIOR walk over DBA_ROLE_PRIVS.
    """
    sql = """
    WITH RECURSIVE holders(grantee, path, depth) AS (
        SELECT GRANTEE, GRANTEE || ' -> ' || GRANTED_ROLE, 1
          FROM DBA_ROLE_PRIVS WHERE GRANTED_ROLE = :role
        UNION ALL
        SELECT rp.GRANTEE, rp.GRANTEE || ' -> ' || h.path, h.depth + 1
          FROM DBA_ROLE_PRIVS rp JOIN holders h ON rp.GRANTED_ROLE = h.grantee
         WHERE h.depth < 10
    )
    SELECT h.grantee, h.path FROM holders h JOIN DBA_USERS u ON u.USERNAME = h.grantee
     ORDER BY h.grantee, h.path
    """
    return [tuple(r) for r in conn.execute(sql, {"role": role}).fetchall()]


def public_execute_grants(conn: sqlite3.Connection, sensitive=SENSITIVE_PACKAGES) -> list[str]:
    """Sensitive packages that PUBLIC can EXECUTE, sorted.

    The IN list is built from placeholders only ("?, ?, ?"): the values are still bound.
    """
    sensitive = list(sensitive)
    if not sensitive:
        return []
    marks = ", ".join("?" for _ in sensitive)
    sql = ("SELECT TABLE_NAME FROM DBA_TAB_PRIVS WHERE GRANTEE = 'PUBLIC' AND PRIVILEGE = 'EXECUTE' "
           "AND TABLE_NAME IN (" + marks + ") ORDER BY TABLE_NAME")  # reviewed: placeholders only
    return [r[0] for r in conn.execute(sql, sensitive).fetchall()]


def any_privilege_grants(conn: sqlite3.Connection, exclude=ADMIN_GRANTEES) -> list[tuple[str, str]]:
    """(grantee, privilege) for every '... ANY ...' system privilege, minus the excluded grantees."""
    rows = conn.execute(
        "SELECT GRANTEE, PRIVILEGE FROM DBA_SYS_PRIVS WHERE PRIVILEGE LIKE '% ANY %' ORDER BY GRANTEE, PRIVILEGE"
    ).fetchall()
    return [(g, p) for g, p in rows if g not in set(exclude)]


def weak_profile_settings(conn: sqlite3.Connection, max_failed_logins: int = 10) -> list[dict]:
    """Weak password-profile limits, sorted by (profile, resource).

    Weak means: FAILED_LOGIN_ATTEMPTS is UNLIMITED or above max_failed_logins;
                PASSWORD_LIFE_TIME is UNLIMITED;
                PASSWORD_VERIFY_FUNCTION is NULL.
    Each item: {"profile", "resource", "limit", "reason"}.
    """
    out = []
    rows = conn.execute('SELECT PROFILE, RESOURCE_NAME, "LIMIT" FROM DBA_PROFILES ORDER BY PROFILE, RESOURCE_NAME')
    for profile, resource, limit in rows:
        reason = None
        if resource == "FAILED_LOGIN_ATTEMPTS" and (limit == "UNLIMITED" or (limit.isdigit() and int(limit) > max_failed_logins)):
            reason = "no or weak account lockout: brute force is possible"
        elif resource == "PASSWORD_LIFE_TIME" and limit == "UNLIMITED":
            reason = "passwords never expire"
        elif resource == "PASSWORD_VERIFY_FUNCTION" and limit == "NULL":
            reason = "no password complexity check"
        if reason:
            out.append({"profile": profile, "resource": resource, "limit": limit, "reason": reason})
    return out


def open_oracle_maintained(conn: sqlite3.Connection, exclude=("SYS", "SYSTEM")) -> list[str]:
    """Oracle-created accounts (ORACLE_MAINTAINED='Y') that are OPEN, minus SYS/SYSTEM."""
    rows = conn.execute(
        "SELECT USERNAME FROM DBA_USERS WHERE ORACLE_MAINTAINED = 'Y' AND ACCOUNT_STATUS = 'OPEN' ORDER BY USERNAME"
    ).fetchall()
    return [r[0] for r in rows if r[0] not in set(exclude)]


if __name__ == "__main__":
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("fake_dictionary", Path(__file__).resolve().parent.parent / "fake_dictionary.py")
    fd = importlib.util.module_from_spec(spec); spec.loader.exec_module(fd)
    db = fd.build()
    print(account_status_counts(db))
    for user, path in users_with_role(db, "DBA"):
        print(f"DBA  {user:<10} {path}")
    print("PUBLIC EXECUTE:", public_execute_grants(db))
    print("ANY privileges:", any_privilege_grants(db))
    for item in weak_profile_settings(db):
        print("weak profile:", item)
    print("open Oracle-maintained:", open_oracle_maintained(db))
