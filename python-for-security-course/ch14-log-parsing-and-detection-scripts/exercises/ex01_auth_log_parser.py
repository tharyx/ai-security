"""Chapter 14, exercise 1: a generator-based parser for Linux auth.log (sshd lines).

Big-log rules: read line by line (never .read() a 10 GB file), parse lazily with
generators, and keep only counters in memory.

Syslog lines have NO year and NO timezone:
    Dec  1 10:05:00 db-01 sshd[1300]: Failed password for oracle from 203.0.113.50 port 52300 ssh2
so the caller must say which year and which timezone the server logs in.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts -k ex01
"""

# No "from __future__ import annotations" here: the course tests load files without
# registering them in sys.modules, and @dataclass then cannot resolve string annotations.

import gzip
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone, tzinfo
from pathlib import Path

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

SYSLOG_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
                       r"(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")
SSHD_RE = re.compile(r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?"
                     r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)")


@dataclass(frozen=True)
class AuthEvent:
    ts: datetime          # timezone-aware
    host: str
    user: str
    src_ip: str
    success: bool
    method: str           # password, publickey, ...
    invalid_user: bool    # sshd said "invalid user": the account does not exist


def open_log(path):
    """Yield the lines of a text log one at a time, without the newline.

    Works for plain files and for rotated .gz files (auth.log.2.gz) transparently.
    Bad bytes are replaced, not fatal: logs are written by many programs.
    """
    # TODO: opener = gzip.open if path.suffix == '.gz' else open
    #       with opener(path, 'rt', encoding='utf-8', errors='replace') as fh: for line in fh: yield line.rstrip('\r\n')
    raise NotImplementedError("TODO ch14 ex01: open_log")


def parse_syslog_ts(mon: str, day: str, hms: str, year: int, tz: tzinfo = timezone.utc) -> datetime:
    """Build an aware datetime from syslog parts. Month names are mapped by hand (strptime %b depends on the locale)."""
    # TODO: raise ValueError for a month not in MONTHS; split hms on ':'
    #       return datetime(year, MONTHS[mon], int(day), h, m, s, tzinfo=tz)  (bad days raise ValueError by themselves)
    raise NotImplementedError("TODO ch14 ex01: parse_syslog_ts")


def parse_auth_line(line: str, year: int = 2026, tz: tzinfo = timezone.utc):
    """Return an AuthEvent for an sshd Failed/Accepted line, else None (other programs, junk, bad dates)."""
    # TODO: m = SYSLOG_RE.match(line); None unless it matched and m['prog'] == 'sshd'
    #       s = SSHD_RE.match(m['msg']); None if not
    #       ts = parse_syslog_ts(...) inside try/except ValueError -> None
    #       AuthEvent(ts, host, user, ip, result == 'Accepted', method, bool(s['invalid']))
    raise NotImplementedError("TODO ch14 ex01: parse_auth_line")


def iter_auth_events(lines, year: int = 2026, tz: tzinfo = timezone.utc):
    """Generator: parsed AuthEvents only, skipping lines that are not sshd auth results."""
    # TODO: a generator: for line in lines: ev = parse_auth_line(...); if ev is not None: yield ev
    raise NotImplementedError("TODO ch14 ex01: iter_auth_events")


def failed_by_ip(events) -> Counter:
    """Counter of FAILED attempts per source IP."""
    # TODO: Counter(e.src_ip for e in events if not e.success)
    raise NotImplementedError("TODO ch14 ex01: failed_by_ip")


def failed_by_user(events) -> Counter:
    """Counter of FAILED attempts per user name."""
    # TODO: same idea, per user
    raise NotImplementedError("TODO ch14 ex01: failed_by_user")


if __name__ == "__main__":
    log = Path(__file__).resolve().parent.parent / "data" / "auth.log"
    events = list(iter_auth_events(open_log(log)))
    print(len(events), "sshd auth events")
    print("failed by ip:  ", failed_by_ip(events).most_common(3))
    print("failed by user:", failed_by_user(events).most_common(3))
