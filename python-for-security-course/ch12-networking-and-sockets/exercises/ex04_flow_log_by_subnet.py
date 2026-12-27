"""Chapter 12, exercise 4: parse a FAKE flow log and aggregate by subnet.

Line format (vendor-neutral, like a simplified cloud flow log or firewall log):
    2026-12-01T10:00:00Z ACCEPT TCP 10.0.1.10:50000 -> 203.0.113.80:443 bytes=1500

Data: ../data/flow_log.txt

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex04
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from pathlib import Path

# GIVEN: the pattern for one good line. Named groups: ts action proto src sport dst dport bytes
LINE_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<action>ACCEPT|REJECT)\s+(?P<proto>TCP|UDP|ICMP)\s+"
    r"(?P<src>[0-9.]+):(?P<sport>\d+)\s+->\s+(?P<dst>[0-9.]+):(?P<dport>\d+)\s+bytes=(?P<bytes>\d+)\s*$"
)


def read_flow_log(path: str | Path):
    """Yield lines one at a time (a generator). Never read the whole file into memory."""
    # TODO: with open(path, encoding="utf-8") as fh: for line in fh: yield line.rstrip("\n")
    raise NotImplementedError("TODO ch12 ex04: read_flow_log")


def parse_flow_line(line: str) -> dict | None:
    """Return a dict for a good line, or None for comments, blanks and junk.

    Keys: ts (aware datetime), action, proto, src, sport, dst, dport, bytes (ports and bytes as int).
    Bad IPs (like 999.1.1.1) also give None: check them with ipaddress.ip_address.
    Timestamp: datetime.fromisoformat(ts.replace("Z", "+00:00")).
    """
    # TODO
    raise NotImplementedError("TODO ch12 ex04: parse_flow_line")


def aggregate_by_subnet(records, prefix: int = 24, side: str = "src") -> dict[str, dict]:
    """Group records by the /prefix network of their src (or dst) address. Skip None records.

    Each value: {"flows": int, "bytes": int, "rejected": int, "dst_ports": sorted list of ints}.
    side must be "src" or "dst", otherwise ValueError.
    """
    # TODO: ipaddress.ip_network(f"{rec[side]}/{prefix}", strict=False) gives the subnet;
    #       collect dst ports in a set, turn each set into a sorted list at the end
    raise NotImplementedError("TODO ch12 ex04: aggregate_by_subnet")


def top_subnets(agg: dict[str, dict], n: int = 3, key: str = "bytes") -> list[tuple[str, int]]:
    """The n subnets with the highest value of key, as (subnet, value). Ties: subnet name ascending."""
    # TODO: sorted(..., key=lambda kv: (-kv[1], kv[0]))[:n]
    raise NotImplementedError("TODO ch12 ex04: top_subnets")


if __name__ == "__main__":
    here = Path(__file__).resolve().parent.parent
    records = [parse_flow_line(line) for line in read_flow_log(here / "data" / "flow_log.txt")]
    agg = aggregate_by_subnet(records)
    for net, row in sorted(agg.items()):
        print(f"{net:<16} flows={row['flows']:>3} bytes={row['bytes']:>7} rejected={row['rejected']:>3}")
    print("top by bytes:", top_subnets(agg, 2))
    print("top by rejected:", top_subnets(agg, 1, key="rejected"))
