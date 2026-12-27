"""Chapter 15, exercise 1: parameterised CRUD and transactions with DB-API 2.0.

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
    """GIVEN: column names come from cursor.description (a DB-API 2.0 attribute)."""
    return {col[0]: value for col, value in zip(cursor.description, row)}


def add_customer(conn: sqlite3.Connection, name: str, email: str, credits: int = 0) -> int:
    """INSERT one customer with named binds, commit, and return the new id."""
    # TODO: with conn:  cur = conn.execute("INSERT ... VALUES (:name, :email, :credits)", {...})
    # TODO: return cur.lastrowid
    raise NotImplementedError("TODO ex01: add_customer")


def get_customer(conn: sqlite3.Connection, customer_id: int) -> dict | None:
    """Return one customer as a dict, or None."""
    # TODO: SELECT ... WHERE id = :id ; row = cur.fetchone(); return _row_to_dict(cur, row) or None
    raise NotImplementedError("TODO ex01: get_customer")


def find_by_email(conn: sqlite3.Connection, email: str) -> list[dict]:
    """Return every customer whose email equals the value (bound, never formatted)."""
    # TODO: bind :email; fetchall(); convert each row with _row_to_dict
    raise NotImplementedError("TODO ex01: find_by_email")


def update_email(conn: sqlite3.Connection, customer_id: int, new_email: str) -> int:
    """UPDATE and return the number of rows changed (cursor.rowcount)."""
    # TODO: with conn: ... return cur.rowcount
    raise NotImplementedError("TODO ex01: update_email")


def delete_customer(conn: sqlite3.Connection, customer_id: int) -> int:
    """DELETE and return the number of rows removed."""
    raise NotImplementedError("TODO ex01: delete_customer")


def transfer_credits(conn: sqlite3.Connection, from_id: int, to_id: int, amount: int) -> None:
    """Move credits in ONE transaction: both updates happen, or neither.

    ValueError("amount must be positive") for amount <= 0.
    LookupError("no such customer") if either id does not exist.
    ValueError("insufficient credits") if the CHECK constraint fails.
    """
    # TODO: validate amount first
    # TODO: try:  with conn:  debit (credits - :amt), check rowcount == 1; credit, check rowcount == 1
    #       raising inside `with conn:` rolls back BOTH updates
    # TODO: except sqlite3.IntegrityError: raise ValueError("insufficient credits") from None
    raise NotImplementedError("TODO ex01: transfer_credits")


def list_customers(conn: sqlite3.Connection, order_by: str = "name") -> list[dict]:
    """Return all customers sorted by an allowlisted key; anything else is ValueError."""
    # TODO: if order_by not in SORT_COLUMNS: raise ValueError(...)
    # TODO: put SORT_COLUMNS[order_by] (never order_by itself) after ORDER BY
    raise NotImplementedError("TODO ex01: list_customers")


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
