"""FAKE sample code for exercise 2: every query uses bind variables."""

import sqlite3


def find_user(conn: sqlite3.Connection, username):
    return conn.execute("SELECT id, username FROM users WHERE username = :u", {"u": username}).fetchone()


def lock_user(conn: sqlite3.Connection, user_id):
    with conn:
        conn.execute("UPDATE users SET locked = 1 WHERE id = ?", (user_id,))


def users_in(conn: sqlite3.Connection, ids):
    marks = ", ".join("?" for _ in ids)                          # builds only "?, ?, ?"
    sql = "SELECT id FROM users WHERE id IN (" + marks + ")"     # the scanner still flags this: a human reviews it
    return conn.execute(sql, list(ids)).fetchall()
