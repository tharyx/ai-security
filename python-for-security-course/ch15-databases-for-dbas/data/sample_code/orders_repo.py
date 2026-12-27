"""FAKE sample code for exercise 2. Do not copy: several functions are injectable on purpose."""

import sqlite3


def get_order(conn: sqlite3.Connection, order_id):
    return conn.execute(f"SELECT * FROM orders WHERE id = {order_id}").fetchone()


def orders_for(conn: sqlite3.Connection, customer):
    cur = conn.cursor()
    cur.execute("SELECT * FROM orders WHERE customer = '" + customer + "'")
    return cur.fetchall()


def orders_since(conn: sqlite3.Connection, day):
    return conn.execute("SELECT * FROM orders WHERE placed >= '%s'" % day).fetchall()


def orders_by_status(conn: sqlite3.Connection, status):
    return conn.execute("SELECT * FROM orders WHERE status = '{}'".format(status)).fetchall()


def order_total(conn: sqlite3.Connection, order_id):
    # Safe: a bind variable.
    return conn.execute("SELECT SUM(amount) FROM order_lines WHERE order_id = ?", (order_id,)).fetchone()
