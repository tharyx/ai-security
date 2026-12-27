"""FAKE nightly report job for exercise 2. Mixed safe and unsafe code."""

import sqlite3

TOP_SQL = "SELECT customer, SUM(amount) FROM orders GROUP BY customer ORDER BY 2 DESC LIMIT 10"
SORTS = {"amount": "amount DESC", "date": "placed"}


def top_customers(conn: sqlite3.Connection):
    return conn.execute(TOP_SQL).fetchall()                      # safe: a constant


def region_report(conn: sqlite3.Connection, region):
    sql = f"SELECT * FROM orders WHERE region = '{region}'"
    return conn.execute(sql).fetchall()                          # unsafe: variable built with an f-string


def filtered(conn: sqlite3.Connection, extra_filter):
    query = "SELECT * FROM orders WHERE 1 = 1"
    query += " AND " + extra_filter
    return conn.execute(query).fetchall()                        # unsafe: += concatenation


def sorted_orders(conn: sqlite3.Connection, key):
    column = SORTS[key]                                          # KeyError for anything not allowlisted
    return conn.execute(f"SELECT * FROM orders ORDER BY {column}").fetchall()  # reviewed: allowlisted identifier


def bulk_load(conn: sqlite3.Connection, rows):
    conn.executemany("INSERT INTO orders (id, customer, amount) VALUES (?, ?, ?)", rows)  # safe
