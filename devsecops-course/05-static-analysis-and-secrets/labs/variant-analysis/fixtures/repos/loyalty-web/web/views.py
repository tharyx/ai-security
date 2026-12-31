"""loyalty-web (fixture sibling repo: parsed only, never imported or run)."""
from flask import request

POINTS_QUERY = "SELECT points FROM loyalty WHERE member = %s"


def points():
    member = request.args.get("member")
    cur.execute(POINTS_QUERY, (member,))
    return cur.fetchone()


def tier_name():
    cur.execute("SELECT name FROM tiers " + "ORDER BY rank")
    return cur.fetchall()


def search_members():
    term = request.args.get("q")
    cur.execute("SELECT * FROM members WHERE name LIKE '%" + term + "%'")  # variant-ok:
    return cur.fetchall()
