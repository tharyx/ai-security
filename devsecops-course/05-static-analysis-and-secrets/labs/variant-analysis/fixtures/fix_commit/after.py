"""payments-api, src/refunds.py AFTER the fix (fixture: parsed only, never imported or run).

The value is passed as a bind parameter; the SQL text is a constant.
"""
from flask import request


def refund_status():
    order_id = request.args.get("order")
    cur.execute("SELECT status FROM refunds WHERE order_id = %s", (order_id,))
    return cur.fetchone()
