"""Capstone 1 (starter): log-triage CLI.

Parse three log sources (Linux sshd auth.log, web access log, CloudTrail JSON lines) into one
event shape, run detections, correlate by source IP, and write a Markdown or JSON report.

    python exercises/ex01_log_triage.py --auth data/logs/auth.log --web data/logs/web_access.log \
        --cloudtrail data/logs/cloudtrail.jsonl --format md

Exit code: 1 if any finding is HIGH or CRITICAL, else 0. Self-contained: standard library only.
"""

# No "from __future__ import annotations": dataclasses in a module loaded by file path.

import argparse
import html
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}

AUTH_RE = re.compile(r"^(?P<ts>\w{3}\s+\d+ \d\d:\d\d:\d\d) (?P<host>\S+) sshd\[\d+\]: "
                     r"(?P<result>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>\S+) "
                     r"from (?P<ip>[\d.]+) port \d+")
SYSLOG_RE = re.compile(r"^\w{3}\s+\d+ \d\d:\d\d:\d\d \S+ ")
WEB_RE = re.compile(r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
                    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"')
WEB_ATTACK_RE = re.compile(r"(\.\./|%2e%2e|\bunion\b.+\bselect\b|'\s*or\s*1\s*=\s*1|<script|/etc/passwd)", re.I)
TAMPER_EVENTS = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}


@dataclass
class Event:
    ts: datetime
    source: str            # "auth" | "web" | "cloudtrail"
    ip: str
    user: str
    action: str
    outcome: str           # "success" | "failure" | HTTP status
    detail: dict = field(default_factory=dict)


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    ip: str
    first_seen: str
    evidence: str


def parse_auth(lines, year: int = 2026):
    """Return (events, bad_line_count). Non-sshd syslog lines are skipped, not 'bad'."""
    # TODO: for each line: AUTH_RE.match; if no match: count it as bad ONLY if it is not a syslog line (SYSLOG_RE)
    # TODO: timestamp: datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    # TODO: Event(ts, "auth", ip, user, "ssh_login", "success" or "failure"); return events, bad
    raise NotImplementedError("TODO ex01: parse_auth")


def parse_web(lines):
    # TODO: WEB_RE.match each non-empty line (no match -> bad += 1)
    # TODO: ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    # TODO: detail = {"ua": ..., "path": unquote_plus(path)}  (decode BEFORE matching attack patterns)
    raise NotImplementedError("TODO ex01: parse_web")


def parse_cloudtrail(lines):
    # TODO: json.loads each line; KeyError/ValueError/TypeError -> bad += 1
    # TODO: outcome from responseElements.ConsoleLogin (default "success"), lower-case
    # TODO: detail = {"params": requestParameters or {}, "mfa": additionalEventData.MFAUsed}
    raise NotImplementedError("TODO ex01: parse_cloudtrail")


def _f(rule, sev, title, e: Event, evidence):
    return Finding(rule, sev, title, e.ip, e.ts.isoformat(), evidence)


def detect(events, *, threshold: int = 5, window_min: int = 10, scan_404: int = 10):
    # TODO: group events by IP (sorted by time)
    # TODO: LT-001: threshold failures inside window_min minutes; LT-002: a success after the burst
    # TODO: LT-003: WEB_ATTACK_RE on detail["path"]; LT-004: >= scan_404 x 404 from one IP
    # TODO: LT-005 console login without MFA; LT-006 TAMPER_EVENTS; LT-007 admin policy attached, or CreateAccessKey for ANOTHER user
    # TODO: return correlate(findings, by_ip) + findings
    raise NotImplementedError("TODO ex01: detect")


def correlate(findings, by_ip):
    """LT-100: an IP with findings from 2+ different log sources is one attack chain."""
    # TODO: for each flagged IP: if its events come from 2+ sources AND it has 2+ different rules -> one LT-100 critical Finding
    # TODO: first_seen = earliest first_seen of that IP's findings
    raise NotImplementedError("TODO ex01: correlate")


def sort_findings(findings):
    # TODO: sorted by (-SEVERITY[severity], first_seen, rule, ip)
    raise NotImplementedError("TODO ex01: sort_findings")


def render_md(findings, stats) -> str:
    # TODO: title, a stats line (events, unparsed, counts per severity), then a Markdown table
    # TODO: html.escape the evidence and replace 
    # TODO:  with /: log text is attacker-controlled
    raise NotImplementedError("TODO ex01: render_md")


def triage(auth=None, web=None, cloudtrail=None):
    # TODO: open each given path (utf-8, errors="replace"), run its parser, add up events and bad lines
    # TODO: return sort_findings(detect(events)), {"events": n, "bad": b}
    raise NotImplementedError("TODO ex01: triage")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Triage auth, web and CloudTrail logs")
    p.add_argument("--auth"); p.add_argument("--web"); p.add_argument("--cloudtrail")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--min-severity", choices=list(SEVERITY), default="low")
    p.add_argument("--out")
    a = p.parse_args(argv)
    findings, stats = triage(a.auth, a.web, a.cloudtrail)
    findings = [f for f in findings if SEVERITY[f.severity] >= SEVERITY[a.min_severity]]
    text = (json.dumps({"stats": stats, "findings": [asdict(f) for f in findings]}, indent=2)
            if a.format == "json" else render_md(findings, stats))
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 1 if any(SEVERITY[f.severity] >= SEVERITY["high"] for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
