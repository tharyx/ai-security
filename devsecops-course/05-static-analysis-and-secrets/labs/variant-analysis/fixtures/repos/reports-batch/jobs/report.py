"""reports-batch (fixture sibling repo: parsed only, never imported or run)."""
import sys

REGIONS = ("north", "south")


def regional_report():
    region = sys.argv[1]
    q = "SELECT * FROM sales WHERE region = '" + region + "'"
    cur.execute(q)
    return cur.fetchall()


def monthly_report(month):
    cur.execute("SELECT * FROM sales WHERE month = '%s'" % month)
    return cur.fetchall()


def load_rows(rows):
    cur.executemany("INSERT INTO staging VALUES (%s, %s)", rows)


def region_summary(region):
    if region not in REGIONS:
        raise ValueError(region)
    cur.execute("SELECT sum(total) FROM sales_" + region)  # variant-ok: region checked against the fixed REGIONS allow-list above
    return cur.fetchone()


def purge_month(month):
    cur.executemany("DELETE FROM staging WHERE month = '" + month + "'", [()])
