"""orders-api (fixture sibling repo: parsed only, never imported or run)."""
from flask import request

ORDERS_TABLE = "orders"


def order_by_id():
    oid = request.args.get("id")
    cur.execute(f"SELECT * FROM orders WHERE id = '{oid}'")
    return cur.fetchone()


def orders_for_customer():
    cust = request.args.get("customer")
    cur.execute("SELECT * FROM orders WHERE customer = %s", (cust,))
    return cur.fetchall()


def count_orders():
    cur.execute("SELECT count(*) FROM " + ORDERS_TABLE)
    return cur.fetchone()


def orders_by_status():
    status = request.args.get("status")
    cur.execute("SELECT * FROM orders WHERE status = '{}'".format(status))
    return cur.fetchall()
