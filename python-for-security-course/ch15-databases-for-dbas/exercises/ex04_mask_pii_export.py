"""Chapter 15, exercise 4: export query results to CSV/JSON with PII masked.

A masking POLICY maps column name -> strategy:
    "email"   j***@example.com      "card"  ************1111
    "name"    A*** R***               "drop"  the column is removed
    "token"   a keyed HMAC-SHA256 pseudonym: the same input gives the same token, so analysts
              can still join and count, but cannot reverse it without the key (see chapter 17)
Columns not in the policy pass through unchanged.

CSV cells that start with = + - @ (or a tab / carriage return) are prefixed with ' so a
spreadsheet does not run them as formulas (CSV / formula injection).

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch15-databases-for-dbas -k ex04
"""

import csv
import hashlib
import hmac
import json
import sqlite3
from pathlib import Path

POLICY = {"full_name": "name", "email": "email", "card_number": "card", "national_id": "drop", "customer_ref": "token"}
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def make_demo_db() -> sqlite3.Connection:
    """GIVEN: FAKE customers. The card number is a published test number, built at runtime."""
    test_card = "4111" + "1111" * 3
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE customers (customer_ref TEXT, full_name TEXT, email TEXT, card_number TEXT, national_id TEXT, city TEXT)")
    conn.executemany("INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?)", [
        ("C-1001", "Asha Rao", "asha.rao@example.com", test_card, "FAKE-ID-0001", "Pune"),
        ("C-1002", "Ben Ortiz", "ben@example.com", test_card, "FAKE-ID-0002", "Leeds"),
        ("C-1003", '=HYPERLINK("http://example.com","click")', "x@example.com", test_card, "FAKE-ID-0003", "-Oslo"),
    ])
    return conn


def query_to_dicts(conn: sqlite3.Connection, sql: str, params=()) -> tuple[list[str], list[dict]]:
    """Run a query with bound params; return (column names, rows as dicts) using cursor.description."""
    # TODO: cur = conn.execute(sql, params); columns = [d[0] for d in cur.description]
    raise NotImplementedError("TODO ex04: query_to_dicts")


def mask_email(email: str) -> str:
    """'asha.rao@example.com' -> 'a***@example.com'. Anything without exactly one '@' -> '***'."""
    raise NotImplementedError("TODO ex04: mask_email")


def mask_card(number: str) -> str:
    """Keep only the last 4 digits: '4111 1111 1111 1111' -> '************1111'. Under 8 digits -> '****'."""
    raise NotImplementedError("TODO ex04: mask_card")


def mask_name(name: str) -> str:
    """'Asha Rao' -> 'A*** R***'. Empty -> ''."""
    raise NotImplementedError("TODO ex04: mask_name")


def pseudonymise(value: str, key: bytes) -> str:
    """Stable keyed token: 'tok_' + the first 16 hex chars of HMAC-SHA256(key, value)."""
    # TODO: hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    raise NotImplementedError("TODO ex04: pseudonymise")


def apply_policy(row: dict, policy: dict, key: bytes) -> dict:
    """Return a NEW dict with the policy applied (the input row is not changed).

    "drop" removes the column; None values and columns not in the policy pass through;
    an unknown strategy name is ValueError.
    """
    raise NotImplementedError("TODO ex04: apply_policy")


def safe_cell(value):
    """Neutralise spreadsheet formulas: prefix ' when a text cell starts with = + - @ tab or CR."""
    raise NotImplementedError("TODO ex04: safe_cell")


def export_csv(rows: list[dict], path: str | Path, policy: dict, key: bytes) -> int:
    """Mask every row, neutralise formulas, write UTF-8 CSV with a header. Return rows written."""
    # TODO: open(path, "w", newline="", encoding="utf-8") and csv.DictWriter
    raise NotImplementedError("TODO ex04: export_csv")


def export_json(rows: list[dict], path: str | Path, policy: dict, key: bytes) -> int:
    """Mask every row and write a JSON list (indent=2). Return rows written."""
    raise NotImplementedError("TODO ex04: export_json")


if __name__ == "__main__":
    import os
    import tempfile
    db = make_demo_db()
    cols, rows = query_to_dicts(db, "SELECT * FROM customers WHERE city <> :skip ORDER BY customer_ref", {"skip": "Nowhere"})
    demo_key = os.urandom(32)  # in real life: from a vault / KMS, never in code
    with tempfile.TemporaryDirectory() as tmp:
        n = export_csv(rows, Path(tmp) / "customers.csv", POLICY, demo_key)
        print(n, "rows")
        print((Path(tmp) / "customers.csv").read_text(encoding="utf-8"))
