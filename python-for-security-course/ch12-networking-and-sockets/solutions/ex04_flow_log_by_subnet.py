"""Chapter 12, exercise 4 (SOLUTION): parse a FAKE flow log and aggregate by subnet.

Line format (vendor-neutral, like a simplified cloud flow log or firewall log):
    2026-12-01T10:00:00Z ACCEPT TCP 10.0.1.10:50000 -> 203.0.113.80:443 bytes=1500

Check:  python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex04
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from pathlib import Path

LINE_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<action>ACCEPT|REJECT)\s+(?P<proto>TCP|UDP|ICMP)\s+"
    r"(?P<src>[0-9.]+):(?P<sport>\d+)\s+->\s+(?P<dst>[0-9.]+):(?P<dport>\d+)\s+bytes=(?P<bytes>\d+)\s*$"
)


def read_flow_log(path: str | Path):
    """Yield lines one at a time (a generator). Never read the whole file into memory."""
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            yield line.rstrip("\n")


def parse_flow_line(line: str) -> dict | None:
    """Return a dict for a good line, or None for comments, blanks and junk.

    Keys: ts (aware datetime), action, proto, src, sport, dst, dport, bytes.
    Bad IPs (like 999.1.1.1) also give None.
    """
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    try:
        ipaddress.ip_address(m["src"])
        ipaddress.ip_address(m["dst"])
        ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00"))
    except ValueError:
        return None
    return {
        "ts": ts,
        "action": m["action"],
        "proto": m["proto"],
        "src": m["src"],
        "sport": int(m["sport"]),
        "dst": m["dst"],
        "dport": int(m["dport"]),
        "bytes": int(m["bytes"]),
    }


def aggregate_by_subnet(records, prefix: int = 24, side: str = "src") -> dict[str, dict]:
    """Group records by the /prefix network of their src (or dst) address.

    Each value: {"flows": int, "bytes": int, "rejected": int, "dst_ports": sorted list of ints}.
    """
    if side not in ("src", "dst"):
        raise ValueError("side must be 'src' or 'dst'")
    agg: dict[str, dict] = {}
    for rec in records:
        if rec is None:
            continue
        net = str(ipaddress.ip_network(f"{rec[side]}/{prefix}", strict=False))
        row = agg.setdefault(net, {"flows": 0, "bytes": 0, "rejected": 0, "dst_ports": set()})
        row["flows"] += 1
        row["bytes"] += rec["bytes"]
        row["rejected"] += rec["action"] == "REJECT"
        row["dst_ports"].add(rec["dport"])
    for row in agg.values():
        row["dst_ports"] = sorted(row["dst_ports"])
    return agg


def top_subnets(agg: dict[str, dict], n: int = 3, key: str = "bytes") -> list[tuple[str, int]]:
    """The n subnets with the highest value of key. Ties are broken by subnet name, so output is stable."""
    return sorted(((net, row[key]) for net, row in agg.items()), key=lambda kv: (-kv[1], kv[0]))[:n]


if __name__ == "__main__":
    here = Path(__file__).resolve().parent.parent
    records = [parse_flow_line(line) for line in read_flow_log(here / "data" / "flow_log.txt")]
    agg = aggregate_by_subnet(records)
    for net, row in sorted(agg.items()):
        print(f"{net:<16} flows={row['flows']:>3} bytes={row['bytes']:>7} rejected={row['rejected']:>3}")
    print("top by bytes:", top_subnets(agg, 2))
    print("top by rejected:", top_subnets(agg, 1, key="rejected"))
