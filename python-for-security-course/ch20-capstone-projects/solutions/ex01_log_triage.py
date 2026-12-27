"""Capstone 1 (solution): log-triage CLI.

Parse three log sources (Linux sshd auth.log, web access log, CloudTrail JSON lines) into one
event shape, run detections, correlate by source IP, and write a Markdown or JSON report.

    python solutions/ex01_log_triage.py --auth data/logs/auth.log --web data/logs/web_access.log \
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
    events, bad = [], 0
    for line in lines:
        line = line.rstrip("\n")
        if not line:
            continue
        m = AUTH_RE.match(line)
        if not m:
            bad += 0 if SYSLOG_RE.match(line) else 1
            continue
        ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        events.append(Event(ts, "auth", m["ip"], m["user"], "ssh_login",
                            "success" if m["result"] == "Accepted" else "failure"))
    return events, bad


def parse_web(lines):
    events, bad = [], 0
    for line in lines:
        if not line.strip():
            continue
        m = WEB_RE.match(line)
        if not m:
            bad += 1
            continue
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
        events.append(Event(ts, "web", m["ip"], "-", f"{m['method']} {m['path']}", m["status"],
                            {"ua": m["ua"], "path": unquote_plus(m["path"])}))
    return events, bad


def parse_cloudtrail(lines):
    events, bad = [], 0
    for line in lines:
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            ts = datetime.strptime(r["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            name = r["eventName"]
        except (ValueError, KeyError, TypeError):
            bad += 1
            continue
        outcome = (r.get("responseElements") or {}).get("ConsoleLogin", "success").lower()
        events.append(Event(ts, "cloudtrail", r.get("sourceIPAddress", "-"),
                            (r.get("userIdentity") or {}).get("userName", "-"), name, outcome,
                            {"params": r.get("requestParameters") or {},
                             "mfa": (r.get("additionalEventData") or {}).get("MFAUsed")}))
    return events, bad


def _f(rule, sev, title, e: Event, evidence):
    return Finding(rule, sev, title, e.ip, e.ts.isoformat(), evidence)


def detect(events, *, threshold: int = 5, window_min: int = 10, scan_404: int = 10):
    out = []
    by_ip = defaultdict(list)
    for e in sorted(events, key=lambda e: e.ts):
        by_ip[e.ip].append(e)
    for ip, evs in by_ip.items():
        fails = [e for e in evs if e.source == "auth" and e.outcome == "failure"]
        burst = None
        for i in range(len(fails) - threshold + 1):
            if fails[i + threshold - 1].ts - fails[i].ts <= timedelta(minutes=window_min):
                burst = fails[i]
                break
        if burst:
            n = len(fails)
            out.append(_f("LT-001", "high", "SSH brute force", burst, f"{n} failed logins"))
            ok = [e for e in evs if e.source == "auth" and e.outcome == "success" and e.ts > burst.ts]
            if ok:
                out.append(_f("LT-002", "critical", "SSH login succeeded after brute force", ok[0],
                              f"user {ok[0].user} logged in after {n} failures"))
        for e in evs:
            if e.source == "web" and WEB_ATTACK_RE.search(e.detail["path"]):
                out.append(_f("LT-003", "medium", "Web attack pattern in URL", e, e.detail["path"][:80]))
        not_found = [e for e in evs if e.source == "web" and e.outcome == "404"]
        if len(not_found) >= scan_404:
            out.append(_f("LT-004", "low", "Web content scanning", not_found[0], f"{len(not_found)} x 404"))
        for e in evs:
            if e.source != "cloudtrail":
                continue
            if e.action == "ConsoleLogin" and e.outcome == "success" and e.detail["mfa"] != "Yes":
                out.append(_f("LT-005", "medium", "Console login without MFA", e, f"user {e.user}"))
            if e.action in TAMPER_EVENTS:
                out.append(_f("LT-006", "critical", "CloudTrail logging tampered", e, f"{e.action} by {e.user}"))
            p = e.detail["params"]
            if e.action in {"AttachUserPolicy", "PutUserPolicy"} and "AdministratorAccess" in json.dumps(p):
                out.append(_f("LT-007", "high", "Admin policy attached to a user", e, f"{e.user} -> {p.get('userName')}"))
            if e.action == "CreateAccessKey" and p.get("userName") not in (None, e.user):
                out.append(_f("LT-007", "high", "Access key created for another user", e,
                              f"{e.user} -> {p.get('userName')}"))
    return correlate(out, by_ip) + out


def correlate(findings, by_ip):
    """LT-100: an IP with findings from 2+ different log sources is one attack chain."""
    out = []
    flagged = {f.ip for f in findings}
    for ip in sorted(flagged):
        sources = {e.source for e in by_ip[ip]}
        rules = {f.rule for f in findings if f.ip == ip}
        if len(sources) >= 2 and len(rules) >= 2:
            first = min(f.first_seen for f in findings if f.ip == ip)
            out.append(Finding("LT-100", "critical", "Multi-source attack chain", ip, first,
                               f"sources={','.join(sorted(sources))} rules={','.join(sorted(rules))}"))
    return out


def sort_findings(findings):
    return sorted(findings, key=lambda f: (-SEVERITY[f.severity], f.first_seen, f.rule, f.ip))


def render_md(findings, stats) -> str:
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY}
    lines = ["# Log triage report", "",
             f"Events parsed: {stats['events']} · unparsed lines: {stats['bad']} · findings: {len(findings)} "
             f"(critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, low {counts['low']})",
             "", "| Severity | Rule | Title | Source IP | First seen | Evidence |", "|---|---|---|---|---|---|"]
    for f in findings:
        evidence = html.escape(f.evidence).replace("|", "/")   # log text is attacker-controlled
        lines.append(f"| {f.severity.upper()} | {f.rule} | {f.title} | {f.ip} | {f.first_seen} | {evidence} |")
    return "\n".join(lines) + "\n"


def triage(auth=None, web=None, cloudtrail=None):
    events, bad = [], 0
    for path, parser in ((auth, parse_auth), (web, parse_web), (cloudtrail, parse_cloudtrail)):
        if path:
            with open(path, encoding="utf-8", errors="replace") as fh:
                evs, b = parser(fh)
            events += evs
            bad += b
    return sort_findings(detect(events)), {"events": len(events), "bad": bad}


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
