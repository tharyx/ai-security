"""Chapter 15, exercise 3: privilege audit queries over the FAKE data dictionary.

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
    # TODO: SELECT ACCOUNT_STATUS, COUNT(*) ... GROUP BY ACCOUNT_STATUS ; dict(rows)
    raise NotImplementedError("TODO ex03: account_status_counts")


def users_with_role(conn: sqlite3.Connection, role: str) -> list[tuple[str, str]]:
    """Every USER (not role) holding `role` directly or through nested roles.

    Returns sorted (username, path) pairs, e.g. ("RPT_USER", "RPT_USER -> REPORTING -> ANALYTICS_ADMIN -> DBA").
    Oracle equivalent: a CONNECT BY PRIOR walk over DBA_ROLE_PRIVS.
    """
    # TODO: WITH RECURSIVE holders(grantee, path, depth) AS (
    #           anchor:    rows of DBA_ROLE_PRIVS WHERE GRANTED_ROLE = :role
    #           recursive: DBA_ROLE_PRIVS rp JOIN holders h ON rp.GRANTED_ROLE = h.grantee (depth < 10)
    #       ) then JOIN DBA_USERS so roles drop out; ORDER BY grantee, path
    raise NotImplementedError("TODO ex03: users_with_role")


def public_execute_grants(conn: sqlite3.Connection, sensitive=SENSITIVE_PACKAGES) -> list[str]:
    """Sensitive packages that PUBLIC can EXECUTE, sorted.

    Build the IN list from placeholders only ("?, ?, ?"), then bind the values.
    """
    raise NotImplementedError("TODO ex03: public_execute_grants")


def any_privilege_grants(conn: sqlite3.Connection, exclude=ADMIN_GRANTEES) -> list[tuple[str, str]]:
    """(grantee, privilege) for every '... ANY ...' system privilege, minus the excluded grantees."""
    # TODO: WHERE PRIVILEGE LIKE '% ANY %' ORDER BY GRANTEE, PRIVILEGE ; filter exclude in Python
    raise NotImplementedError("TODO ex03: any_privilege_grants")


def weak_profile_settings(conn: sqlite3.Connection, max_failed_logins: int = 10) -> list[dict]:
    """Weak password-profile limits, sorted by (profile, resource).

    Weak means: FAILED_LOGIN_ATTEMPTS is UNLIMITED or above max_failed_logins;
                PASSWORD_LIFE_TIME is UNLIMITED;
                PASSWORD_VERIFY_FUNCTION is NULL.
    Each item: {"profile", "resource", "limit", "reason"} (any non-empty reason text).
    Note: LIMIT is a keyword, so quote the column: SELECT PROFILE, RESOURCE_NAME, "LIMIT" ...
    """
    raise NotImplementedError("TODO ex03: weak_profile_settings")


def open_oracle_maintained(conn: sqlite3.Connection, exclude=("SYS", "SYSTEM")) -> list[str]:
    """Oracle-created accounts (ORACLE_MAINTAINED='Y') that are OPEN, minus SYS/SYSTEM, sorted."""
    raise NotImplementedError("TODO ex03: open_oracle_maintained")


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
