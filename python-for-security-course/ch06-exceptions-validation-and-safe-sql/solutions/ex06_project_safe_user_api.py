"""Chapter 06 mini-project solution: a small user API that is safe by construction.

Values are bound with ?, identifiers (the sort column) come from an allowlist, input is
validated at the boundary, and errors are short fixed messages. All data is FAKE.
Run it:  python python-for-security-course/ch06-exceptions-validation-and-safe-sql/solutions/ex06_project_safe_user_api.py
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
    """Users with ``role``, ordered by an allowlisted column. Bad role or sort -> ValueError."""
    if role not in ROLES:
        raise ValueError("invalid role")
    column = SORTABLE.get(sort)
    if column is None:
        raise ValueError("invalid sort")
    # The column name comes from OUR dict, never from the caller; the value is bound.
    sql = f"SELECT username, role FROM users WHERE role = ? ORDER BY {column}"
    return conn.execute(sql, (role,)).fetchall()


def create_user(conn: sqlite3.Connection, username: str, role: str) -> dict:
    """Validate, then INSERT with bind variables. Never returns the api_key or the SQL error text."""
    try:
        name = validate_username(username)
    except ValueError:
        return {"ok": False, "error": "invalid input"}
    if role not in ROLES:
        return {"ok": False, "error": "invalid input"}
    try:
        with conn:  # commits on success, rolls back on error
            conn.execute("INSERT INTO users (username, role) VALUES (?, ?)", (name, role))
    except sqlite3.IntegrityError:
        return {"ok": False, "error": "user already exists"}
    return {"ok": True, "username": name}


def handle(conn: sqlite3.Connection, request: dict) -> dict:
    """A tiny API front door: {"op": "search" | "create", ...} -> a JSON-safe dict."""
    op = request.get("op")
    try:
        if op == "search":
            rows = search_users(conn, request.get("role", ""), request.get("sort", "name"))
            return {"ok": True, "rows": [list(r) for r in rows]}
        if op == "create":
            return create_user(conn, request.get("username", ""), request.get("role", ""))
    except ValueError:
        return {"ok": False, "error": "invalid input"}
    return {"ok": False, "error": "unknown operation"}


if __name__ == "__main__":
    db = make_db()
    print(handle(db, {"op": "search", "role": "admin", "sort": "created"}))
    print(handle(db, {"op": "search", "role": "admin", "sort": "username; DROP TABLE users"}))
    print(handle(db, {"op": "search", "role": "admin' OR '1'='1"}))
    print(handle(db, {"op": "create", "username": "Dave", "role": "viewer"}))
    print(handle(db, {"op": "create", "username": "dave", "role": "viewer"}))
