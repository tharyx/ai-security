"""GIVEN helper for chapter 15: build a FAKE Oracle-style data dictionary in sqlite3.

    import fake_dictionary
    conn = fake_dictionary.build()          # in-memory sqlite3 connection
    conn.execute("SELECT USERNAME, ACCOUNT_STATUS FROM DBA_USERS").fetchall()

The schema lives in data/fake_dictionary.sql. Password verifiers are computed here, at
runtime, with a FAKE scheme that copies one weakness of old Oracle (10g) verifiers: they
were derived from username + password only, with no random salt, so the same default
password always gave the same verifier and a list of "known default verifiers" worked.
Real 11g+/12c verifiers are salted; real audits use the DBA_USERS_WITH_DEFPWD view.
Verify the details with the Oracle docs for your version.
"""

import hashlib
import sqlite3
from pathlib import Path

HERE = Path(__file__).resolve().parent
SQL_FILE = HERE / "data" / "fake_dictionary.sql"

# The fixed "audit date" the tests and the demo use, so results never change.
AUDIT_DATE = "2026-12-01"

# Publicly known historic Oracle defaults (username, password). FAKE use only.
KNOWN_DEFAULTS = [
    ("SYS", "CHANGE_ON_INSTALL"), ("SYSTEM", "MANAGER"), ("DBSNMP", "DBSNMP"),
    ("SCOTT", "TIGER"), ("OUTLN", "OUTLN"), ("CTXSYS", "CTXSYS"), ("MDSYS", "MDSYS"),
]

# Which FAKE password each account "has". Defaults for three of them, on purpose.
_FAKE_PASSWORDS = {
    "SYS": None, "SYSTEM": None, "DBSNMP": "DBSNMP", "OUTLN": "OUTLN", "SCOTT": "TIGER",
    "APP_OWNER": None, "APP_USER": None, "RPT_USER": None, "JDOE": None, "ASMITH": None,
    "OLD_ETL": None,
}


def fake_verifier(username: str, password: str) -> str:
    """FAKE unsalted verifier: 16 hex characters from username + password (case-insensitive)."""
    material = f"FAKE10G:{username.upper()}:{password.upper()}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16].upper()


def known_default_verifiers() -> set[str]:
    """The FAKE 'default password list', as verifiers."""
    return {fake_verifier(user, pw) for user, pw in KNOWN_DEFAULTS}


def build(conn: sqlite3.Connection | None = None) -> sqlite3.Connection:
    """Create the FAKE dictionary in conn (or a new in-memory database) and return it."""
    conn = conn or sqlite3.connect(":memory:")
    conn.executescript(SQL_FILE.read_text(encoding="utf-8"))
    rows = []
    for user, pw in _FAKE_PASSWORDS.items():
        # Accounts without a default get a long FAKE password built at runtime.
        pw = pw or ("fake-" + user.lower()[::-1] + "-not-a-default-" + str(len(user) * 7919))
        rows.append({"u": user, "v": fake_verifier(user, pw)})
    with conn:
        conn.executemany("INSERT INTO FAKE_PASSWORD_VERIFIERS VALUES (:u, :v)", rows)
    return conn


if __name__ == "__main__":
    db = build()
    for row in db.execute("SELECT USERNAME, ACCOUNT_STATUS, PROFILE FROM DBA_USERS ORDER BY 1"):
        print(row)
