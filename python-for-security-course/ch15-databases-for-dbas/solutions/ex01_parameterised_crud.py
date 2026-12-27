"""Chapter 15, exercise 1 (SOLUTION): parameterised CRUD and transactions with DB-API 2.0.

Every value goes in as a bind variable (:name, the same style as Oracle). Table and column
names cannot be bound, so the sort column comes from an allowlist.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch15-databases-for-dbas -k ex01
"""

import sqlite3

SCHEMA = """
CREATE TABLE customers (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL,
    email   TEXT NOT NULL UNIQUE,
    credits INTEGER NOT NULL DEFAULT 0 CHECK (credits >= 0)
)
"""

# User-facing sort key -> the ONLY SQL text allowed after ORDER BY.
SORT_COLUMNS = {"name": "name", "email": "email", "credits": "credits DESC, name"}


def connect() -> sqlite3.Connection:
    """GIVEN: a new in-memory database with the customers table."""
    conn = sqlite3.connect(":memory:")
    conn.execute(SCHEMA)
    return conn


def _row_to_dict(cursor: sqlite3.Cursor, row: tuple) -> dict:
    """Column names come from cursor.description (a DB-API 2.0 attribute)."""
    return {col[0]: value for col, value in zip(cursor.description, row)}


def add_customer(conn: sqlite3.Connection, name: str, email: str, credits: int = 0) -> int:
    """INSERT one customer with named binds, commit, and return the new id."""
    with conn:  # commits on success, rolls back on an exception (it does NOT close)
        cur = conn.execute(
            "INSERT INTO customers (name, email, credits) VALUES (:name, :email, :credits)",
            {"name": name, "email": email, "credits": credits},
        )
    return cur.lastrowid


def get_customer(conn: sqlite3.Connection, customer_id: int) -> dict | None:
    """Return one customer as a dict, or None."""
    cur = conn.execute("SELECT id, name, email, credits FROM customers WHERE id = :id", {"id": customer_id})
    row = cur.fetchone()
    return _row_to_dict(cur, row) if row else None


def find_by_email(conn: sqlite3.Connection, email: str) -> list[dict]:
    """Return every customer whose email equals the value (bound, never formatted)."""
    cur = conn.execute("SELECT id, name, email, credits FROM customers WHERE email = :email", {"email": email})
    return [_row_to_dict(cur, row) for row in cur.fetchall()]


def update_email(conn: sqlite3.Connection, customer_id: int, new_email: str) -> int:
    """UPDATE and return the number of rows changed (cursor.rowcount)."""
    with conn:
        cur = conn.execute("UPDATE customers SET email = :email WHERE id = :id", {"email": new_email, "id": customer_id})
    return cur.rowcount


def delete_customer(conn: sqlite3.Connection, customer_id: int) -> int:
    """DELETE and return the number of rows removed."""
    with conn:
        cur = conn.execute("DELETE FROM customers WHERE id = :id", {"id": customer_id})
    return cur.rowcount


def transfer_credits(conn: sqlite3.Connection, from_id: int, to_id: int, amount: int) -> None:
    """Move credits in ONE transaction: both updates happen, or neither.

    ValueError("amount must be positive") for amount <= 0.
    LookupError("no such customer") if either id does not exist.
    ValueError("insufficient credits") if the CHECK constraint fails.
    """
    if not isinstance(amount, int) or amount <= 0:
        raise ValueError("amount must be positive")
    try:
        with conn:
            cur = conn.execute("UPDATE customers SET credits = credits - :amt WHERE id = :id", {"amt": amount, "id": from_id})
            if cur.rowcount != 1:
                raise LookupError("no such customer")
            cur = conn.execute("UPDATE customers SET credits = credits + :amt WHERE id = :id", {"amt": amount, "id": to_id})
            if cur.rowcount != 1:
                raise LookupError("no such customer")  # raising inside `with` rolls back the debit too
    except sqlite3.IntegrityError:
        raise ValueError("insufficient credits") from None


def list_customers(conn: sqlite3.Connection, order_by: str = "name") -> list[dict]:
    """Return all customers sorted by an allowlisted key; anything else is ValueError."""
    if order_by not in SORT_COLUMNS:
        raise ValueError(f"unsupported sort key; choose one of {sorted(SORT_COLUMNS)}")
    cur = conn.execute(f"SELECT id, name, email, credits FROM customers ORDER BY {SORT_COLUMNS[order_by]}")  # reviewed: allowlisted identifier
    return [_row_to_dict(cur, row) for row in cur.fetchall()]


if __name__ == "__main__":
    db = connect()
    a = add_customer(db, "Asha Rao", "asha@example.com", 100)
    b = add_customer(db, "Ben Ortiz", "ben@example.com", 5)
    print(find_by_email(db, "x' OR '1'='1"))           # [] : the attack is just a string
    transfer_credits(db, a, b, 40)
    try:
        transfer_credits(db, b, a, 999)
    except ValueError as err:
        print("rolled back:", err)
    print(list_customers(db, "credits"))
