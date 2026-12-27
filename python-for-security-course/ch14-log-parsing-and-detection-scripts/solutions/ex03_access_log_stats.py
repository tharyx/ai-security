"""Chapter 14, exercise 3 (SOLUTION): Apache/Nginx access logs: top talkers and 4xx/5xx ratios.

Combined log format:
    203.0.113.10 - - [01/Dec/2026:15:30:00 +0530] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"

A client with a very high 4xx ratio is usually a scanner (probing /.env, /wp-admin, ...).
A path with a high 5xx ratio is a broken (or attacked) endpoint.

Check:  python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts -k ex03
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) (?P<proto>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?\s*$'
)
TS_RE = re.compile(r"^(?P<d>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<y>\d{4}):(?P<H>\d{2}):(?P<M>\d{2}):(?P<S>\d{2}) "
                   r"(?P<sign>[+-])(?P<oh>\d{2})(?P<om>\d{2})$")
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def parse_access_ts(text: str) -> datetime:
    """'01/Dec/2026:15:30:00 +0530' -> aware datetime in UTC (2026-12-01 10:00:00+00:00).

    No strptime("%b"): month names depend on the machine's locale. Raises ValueError on bad input.
    """
    m = TS_RE.match(text)
    if not m or m["mon"] not in MONTHS:
        raise ValueError(f"bad access-log timestamp {text!r}")
    offset = timedelta(hours=int(m["oh"]), minutes=int(m["om"]))
    tz = timezone(offset if m["sign"] == "+" else -offset)
    local = datetime(int(m["y"]), MONTHS[m["mon"]], int(m["d"]), int(m["H"]), int(m["M"]), int(m["S"]), tzinfo=tz)
    return local.astimezone(timezone.utc)


def parse_access_line(line: str) -> dict | None:
    """dict(ip, ts (UTC), method, path, status (int), size (int, '-' -> 0), ua) or None for junk."""
    m = ACCESS_RE.match(line.strip())
    if not m:
        return None
    try:
        ts = parse_access_ts(m["ts"])
    except ValueError:
        return None
    return {"ip": m["ip"], "ts": ts, "method": m["method"], "path": m["path"], "status": int(m["status"]),
            "size": 0 if m["size"] == "-" else int(m["size"]), "ua": m["ua"] or ""}


def top_talkers(entries, n: int = 3) -> list[tuple[str, int]]:
    """The n IPs with the most requests, as (ip, count). Ties: ip ascending."""
    counts = Counter(e["ip"] for e in entries)
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]


def status_ratios(entries, min_requests: int = 5) -> dict[str, dict]:
    """{ip: {"requests": n, "4xx": ratio, "5xx": ratio}} for IPs with at least min_requests.

    Ratios are rounded to 3 decimals. Small clients are left out: 1 error in 2 requests means nothing.
    """
    per_ip = defaultdict(Counter)
    for e in entries:
        c = per_ip[e["ip"]]
        c["requests"] += 1
        c[f"{e['status'] // 100}xx"] += 1
    out = {}
    for ip, c in sorted(per_ip.items()):
        if c["requests"] >= min_requests:
            out[ip] = {"requests": c["requests"],
                       "4xx": round(c["4xx"] / c["requests"], 3),
                       "5xx": round(c["5xx"] / c["requests"], 3)}
    return out


def suspicious_clients(ratios: dict[str, dict], max_4xx: float = 0.5) -> list[str]:
    """IPs whose 4xx ratio is above max_4xx (likely scanners), sorted."""
    return sorted(ip for ip, r in ratios.items() if r["4xx"] > max_4xx)


def error_paths(entries, min_requests: int = 3, min_5xx: float = 0.25) -> list[tuple[str, float]]:
    """Paths with at least min_requests and a 5xx ratio of at least min_5xx, as (path, ratio), worst first."""
    total, errors = Counter(), Counter()
    for e in entries:
        total[e["path"]] += 1
        errors[e["path"]] += e["status"] >= 500
    rows = [(p, round(errors[p] / total[p], 3)) for p in total if total[p] >= min_requests]
    return sorted((r for r in rows if r[1] >= min_5xx), key=lambda r: (-r[1], r[0]))


if __name__ == "__main__":
    from pathlib import Path

    log = Path(__file__).resolve().parent.parent / "data" / "access.log"
    with open(log, encoding="utf-8") as fh:
        entries = [e for e in (parse_access_line(line) for line in fh) if e]
    print(len(entries), "requests; first at", entries[0]["ts"].isoformat())
    print("top talkers:", top_talkers(entries))
    ratios = status_ratios(entries)
    for ip, r in ratios.items():
        print(f"  {ip:<15} {r}")
    print("suspicious:", suspicious_clients(ratios))
    print("error paths:", error_paths(entries))
