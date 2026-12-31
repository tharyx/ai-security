"""payments-api, src/refunds.py BEFORE the fix (fixture: parsed only, never imported or run).

Confirmed by a pen-test: the refund lookup builds SQL from the order id in the URL.
"""
from flask import request


def refund_status():
    order_id = request.args.get("order")
    cur.execute("SELECT status FROM refunds WHERE order_id = '" + order_id + "'")
    return cur.fetchone()
