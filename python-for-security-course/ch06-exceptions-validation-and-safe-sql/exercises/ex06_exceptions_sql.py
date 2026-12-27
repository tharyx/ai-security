"""Chapter 06 exercise: exceptions, validation and parameterised SQL with sqlite3.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch06-exceptions-validation-and-safe-sql -k ex06
"""

from __future__ import annotations

import sqlite3

ALLOWED_EXTRA = "._-"


def parse_port(text: str) -> int:
    """Turn text into a port number 1-65535, or raise ValueError with a clear message."""
    # TODO: try: port = int(text.strip())  except ValueError: raise ValueError("port is not a number ...")
    # TODO: then check the range and raise ValueError if it is outside 1-65535
    raise NotImplementedError("TODO ex06: parse_port")


def validate_username(name: str) -> str:
    """Return name.lower() if it is 3-32 ASCII characters, starts with a letter and has only
    letters, digits and . _ - ; otherwise raise ValueError("invalid username")."""
    # TODO: allowlist checks: len(), name.isascii(), name[0].isalpha(), all(... for ch in name)
    raise NotImplementedError("TODO ex06: validate_username")


def make_demo_db() -> sqlite3.Connection:
    """GIVEN: an in-memory database with FAKE users."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (username TEXT PRIMARY KEY, role TEXT, api_key TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [("alice", "admin", "FAKE-KEY-ALICE"), ("bob", "analyst", "FAKE-KEY-BOB"), ("erin", "viewer", "FAKE-KEY-ERIN")],
    )
    return conn


def find_user_unsafe(conn: sqlite3.Connection, username: str) -> list[tuple]:
    """GIVEN and VULNERABLE: string concatenation. Try it with  x' OR '1'='1"""
    sql = f"SELECT username, role FROM users WHERE username = '{username}'"
    return conn.execute(sql).fetchall()


def find_user_safe(conn: sqlite3.Connection, username: str) -> list[tuple]:
    """Same query with a bind variable."""
    # TODO: conn.execute("... WHERE username = ?", (username,)).fetchall()   <- note the comma
    raise NotImplementedError("TODO ex06: find_user_safe")


def lookup(conn: sqlite3.Connection, raw: str) -> dict:
    """validate_username, then find_user_safe.

    Valid:   {"ok": True, "rows": [...]}
    Invalid: {"ok": False, "error": "invalid username"}   (no stack trace, no detail)
    """
    # TODO: try / except ValueError around validate_username
    raise NotImplementedError("TODO ex06: lookup")


if __name__ == "__main__":
    db = make_demo_db()
    attack = "x' OR '1'='1"
    print("unsafe:", find_user_unsafe(db, attack))
    print("safe:  ", find_user_safe(db, attack))
    print(lookup(db, "Alice"), lookup(db, attack))
