"""Chapter 06 mini-project: a small user API that is safe by construction.

Values are bound with ?, identifiers (the sort column) come from an allowlist, input is
validated at the boundary, and errors are short fixed messages. All data is FAKE.
Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch06-exceptions-validation-and-safe-sql -k project
"""

from __future__ import annotations

import sqlite3

ROLES = {"admin", "analyst", "viewer"}
SORTABLE = {"name": "username", "role": "role", "created": "created_at"}  # user choice -> real column
ALLOWED_EXTRA = "._-"


def make_db() -> sqlite3.Connection:
    """GIVEN: an in-memory database with FAKE users."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (username TEXT PRIMARY KEY, role TEXT NOT NULL, created_at TEXT, api_key TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?, ?)",
        [
            ("alice", "admin", "2026-01-05", "FAKE-KEY-ALICE"),
            ("bob", "analyst", "2026-03-01", "FAKE-KEY-BOB"),
            ("erin", "viewer", "2026-02-10", "FAKE-KEY-ERIN"),
            ("zara", "admin", "2025-12-01", "FAKE-KEY-ZARA"),
        ],
    )
    return conn


def validate_username(name: str) -> str:
    """GIVEN (your ex06 answer): allowlist validation, returns the lower-case name."""
    if not isinstance(name, str) or not 3 <= len(name) <= 32 or not name.isascii():
        raise ValueError("invalid username")
    if not name[0].isalpha() or not all(ch.isalnum() or ch in ALLOWED_EXTRA for ch in name):
        raise ValueError("invalid username")
    return name.lower()


def search_users(conn: sqlite3.Connection, role: str, sort: str = "name") -> list[tuple]:
    """Return (username, role) rows WHERE role = ? ORDER BY the column SORTABLE[sort].

    role not in ROLES       -> raise ValueError("invalid role")
    sort not in SORTABLE    -> raise ValueError("invalid sort")
    A placeholder cannot bind a column name, so the column must come from YOUR dict.
    """
    # TODO: validate role; column = SORTABLE.get(sort); f"... ORDER BY {column}" is safe ONLY because column is yours
    # TODO: conn.execute(sql, (role,)).fetchall()
    raise NotImplementedError("TODO ex06 project: search_users")


def create_user(conn: sqlite3.Connection, username: str, role: str) -> dict:
    """Validate the username (validate_username) and the role (in ROLES), then INSERT with ?.

    success          -> {"ok": True, "username": <lower-case name>}
    bad input        -> {"ok": False, "error": "invalid input"}
    duplicate name   -> {"ok": False, "error": "user already exists"}  (catch sqlite3.IntegrityError)
    """
    # TODO: use `with conn:` around the INSERT so it commits or rolls back
    raise NotImplementedError("TODO ex06 project: create_user")


def handle(conn: sqlite3.Connection, request: dict) -> dict:
    """A tiny API front door.

    {"op": "search", "role": ..., "sort": ...} -> {"ok": True, "rows": [[username, role], ...]}
    {"op": "create", "username": ..., "role": ...} -> whatever create_user returns
    a ValueError anywhere -> {"ok": False, "error": "invalid input"}
    any other op         -> {"ok": False, "error": "unknown operation"}
    Never put exception text, SQL or a stack trace in the answer.
    """
    raise NotImplementedError("TODO ex06 project: handle")


if __name__ == "__main__":
    db = make_db()
    print(handle(db, {"op": "search", "role": "admin", "sort": "created"}))
    print(handle(db, {"op": "search", "role": "admin", "sort": "username; DROP TABLE users"}))
    print(handle(db, {"op": "search", "role": "admin' OR '1'='1"}))
    print(handle(db, {"op": "create", "username": "Dave", "role": "viewer"}))
    print(handle(db, {"op": "create", "username": "dave", "role": "viewer"}))
