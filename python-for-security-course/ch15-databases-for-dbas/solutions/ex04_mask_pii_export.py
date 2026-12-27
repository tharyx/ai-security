"""Chapter 15, exercise 4 (SOLUTION): export query results to CSV/JSON with PII masked.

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
    cur = conn.execute(sql, params)
    columns = [d[0] for d in cur.description]
    return columns, [dict(zip(columns, row)) for row in cur.fetchall()]


def mask_email(email: str) -> str:
    """'asha.rao@example.com' -> 'a***@example.com'. Anything without one '@' -> '***'."""
    if not isinstance(email, str) or email.count("@") != 1:
        return "***"
    local, domain = email.split("@")
    if not local or not domain:
        return "***"
    return f"{local[0]}***@{domain}"


def mask_card(number: str) -> str:
    """Keep only the last 4 digits: '4111 1111 1111 1111' -> '************1111'."""
    digits = "".join(ch for ch in str(number) if ch.isdigit())
    if len(digits) < 8:
        return "****"
    return "*" * (len(digits) - 4) + digits[-4:]


def mask_name(name: str) -> str:
    """'Asha Rao' -> 'A*** R***'. Empty -> ''."""
    return " ".join(part[0] + "***" for part in str(name).split())


def pseudonymise(value: str, key: bytes) -> str:
    """Stable keyed token: 'tok_' + the first 16 hex chars of HMAC-SHA256(key, value)."""
    return "tok_" + hmac.new(key, str(value).encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def apply_policy(row: dict, policy: dict, key: bytes) -> dict:
    """Return a NEW dict with the policy applied (the input row is not changed)."""
    out = {}
    for column, value in row.items():
        strategy = policy.get(column)
        if strategy == "drop":
            continue
        if value is None or strategy is None:
            out[column] = value
        elif strategy == "email":
            out[column] = mask_email(value)
        elif strategy == "card":
            out[column] = mask_card(value)
        elif strategy == "name":
            out[column] = mask_name(value)
        elif strategy == "token":
            out[column] = pseudonymise(value, key)
        else:
            raise ValueError(f"unknown masking strategy {strategy!r} for column {column!r}")
    return out


def safe_cell(value):
    """Neutralise spreadsheet formulas: prefix ' when a text cell starts with = + - @ tab or CR."""
    if isinstance(value, str) and value.startswith(FORMULA_START):
        return "'" + value
    return value


def export_csv(rows: list[dict], path: str | Path, policy: dict, key: bytes) -> int:
    """Mask every row, neutralise formulas, write UTF-8 CSV with a header. Return rows written."""
    masked = [apply_policy(r, policy, key) for r in rows]
    if not masked:
        Path(path).write_text("", encoding="utf-8")
        return 0
    columns = list(masked[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns)
        writer.writeheader()
        for r in masked:
            writer.writerow({c: safe_cell(r.get(c)) for c in columns})
    return len(masked)


def export_json(rows: list[dict], path: str | Path, policy: dict, key: bytes) -> int:
    """Mask every row and write a JSON list (indent=2). Return rows written."""
    masked = [apply_policy(r, policy, key) for r in rows]
    Path(path).write_text(json.dumps(masked, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return len(masked)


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
