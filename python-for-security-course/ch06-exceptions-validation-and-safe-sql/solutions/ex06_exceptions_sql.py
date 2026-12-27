"""Chapter 06 solution: exceptions, validation and parameterised SQL with sqlite3.

Run it:  python python-for-security-course/ch06-exceptions-validation-and-safe-sql/solutions/ex06_exceptions_sql.py
"""

from __future__ import annotations

import sqlite3

ALLOWED_EXTRA = "._-"


def parse_port(text: str) -> int:
    """Turn user text into a TCP port or raise ValueError with a clear message."""
    try:
        port = int(text.strip())
    except (ValueError, AttributeError):
        raise ValueError(f"port is not a number: {text!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range 1-65535: {port}")
    return port


def validate_username(name: str) -> str:
    """Allowlist validation: 3-32 ASCII chars, starts with a letter, then letters, digits or . _ -"""
    if not isinstance(name, str) or not 3 <= len(name) <= 32 or not name.isascii():
        raise ValueError("invalid username")
    if not name[0].isalpha() or not all(ch.isalnum() or ch in ALLOWED_EXTRA for ch in name):
        raise ValueError("invalid username")
    return name.lower()


def make_demo_db() -> sqlite3.Connection:
    """An in-memory database with FAKE users (gone when the connection closes)."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (username TEXT PRIMARY KEY, role TEXT, api_key TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [("alice", "admin", "FAKE-KEY-ALICE"), ("bob", "analyst", "FAKE-KEY-BOB"), ("erin", "viewer", "FAKE-KEY-ERIN")],
    )
    return conn


def find_user_unsafe(conn: sqlite3.Connection, username: str) -> list[tuple]:
    """VULNERABLE: builds SQL by string concatenation. Never do this."""
    sql = f"SELECT username, role FROM users WHERE username = '{username}'"
    return conn.execute(sql).fetchall()


def find_user_safe(conn: sqlite3.Connection, username: str) -> list[tuple]:
    """Bind variable: the input is always data, never SQL (like :name in PL/SQL)."""
    return conn.execute("SELECT username, role FROM users WHERE username = ?", (username,)).fetchall()


def lookup(conn: sqlite3.Connection, raw: str) -> dict:
    """Validate, then query. Errors become a short safe message, never a stack trace for the user."""
    try:
        name = validate_username(raw)
    except ValueError:
        return {"ok": False, "error": "invalid username"}
    rows = find_user_safe(conn, name)
    return {"ok": True, "rows": rows}


if __name__ == "__main__":
    db = make_demo_db()
    attack = "x' OR '1'='1"
    print("unsafe:", find_user_unsafe(db, attack))
    print("safe:  ", find_user_safe(db, attack))
    print(lookup(db, "Alice"), lookup(db, attack))
    for text in ("443", "70000", "abc"):
        try:
            print(text, "->", parse_port(text))
        except ValueError as err:
            print(text, "->", err)
