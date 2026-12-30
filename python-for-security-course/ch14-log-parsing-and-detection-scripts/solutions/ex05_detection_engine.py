"""Chapter 14 mini-project (SOLUTION): a mini detection engine.

    INGEST     four FAKE sources: Linux auth.log, Windows events (JSON lines),
               CloudTrail-like JSON, Oracle unified-audit-like CSV
    NORMALISE  every record becomes one dict with the same keys (the "schema")
    DETECT     rules are DATA (dicts), run by one small engine:
                 type "threshold": count (or count DISTINCT values) per group in a sliding window
                 type "rare":      values of a field seen at most N times in the whole data set
    ALERT      one alert per rule and entity, with evidence lines
    SCORE      compare alerts with labelled ground truth: precision and recall
    EXPORT     each rule as a Sigma-like dict, a KQL string and an SPL string

Check:  python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts -k ex05
Run:    python python-for-security-course/ch14-log-parsing-and-detection-scripts/solutions/ex05_detection_engine.py
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath

DATA = Path(__file__).resolve().parent.parent / "data"
FIELDS = ("source", "ts", "user", "src", "host", "action", "outcome", "process", "object", "raw")

# ---------------------------------------------------------------- rules are data
RULES = [
    {"id": "AUTH-BRUTE-001", "title": "Brute force: many failed logons for one account from one source",
     "type": "threshold", "severity": "high", "attack": "T1110.001",
     "where": {"action": "logon", "outcome": "failure", "source": ["linux_auth", "windows"]},
     "group_by": ["src", "user"], "window_minutes": 5, "threshold": 10},
    {"id": "AUTH-SPRAY-001", "title": "Password spray: one source fails against many accounts",
     "type": "threshold", "severity": "high", "attack": "T1110.003",
     "where": {"action": "logon", "outcome": "failure"},
     "group_by": ["src"], "distinct": "user", "window_minutes": 10, "threshold": 5},
    {"id": "DB-BRUTE-001", "title": "Failed logons to SYS or SYSTEM",
     "type": "threshold", "severity": "high", "attack": "T1110",
     "where": {"source": "oracle", "action": "logon", "outcome": "failure", "user": ["SYS", "SYSTEM"]},
     "group_by": ["src", "user"], "window_minutes": 5, "threshold": 5},
    {"id": "DB-PRIV-001", "title": "DBA role granted",
     "type": "threshold", "severity": "high", "attack": "T1098",
     "where": {"source": "oracle", "action": "grant", "object": "DBA"},
     "group_by": ["user"], "window_minutes": 60, "threshold": 1},
    {"id": "CLOUD-TAMPER-001", "title": "Cloud audit logging stopped or deleted",
     # ATT&CK v19 (April 2026) revoked T1562.008; T1685.002 Disable or Modify Cloud Log replaced it
     "type": "threshold", "severity": "critical", "attack": "T1685.002",
     "where": {"source": "cloudtrail", "action": ["StopLogging", "DeleteTrail", "UpdateTrail"]},
     "group_by": ["user"], "window_minutes": 60, "threshold": 1},
    {"id": "EDR-RARE-001", "title": "Rare process started (seen once in the whole fleet)",
     "type": "rare", "severity": "medium", "attack": "T1204",
     "where": {"source": "windows", "action": "process_start"},
     "field": "process", "max_count": 1},
]


def event(**kw) -> dict:
    """A normalised event: every FIELDS key present ('' when a source does not have it)."""
    ev = {k: "" for k in FIELDS}
    ev.update(kw)
    return ev


def parse_iso(text: str) -> datetime:
    dt = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"naive timestamp {text!r}")
    return dt.astimezone(timezone.utc)


# ---------------------------------------------------------------- loaders (one per source)
_SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
                     r"sshd\[\d+\]:\s+(?P<res>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>\S+) "
                     r"from (?P<ip>\S+) port \d+")
_MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep",
                                        "Oct", "Nov", "Dec"], start=1)}


def load_linux_auth(path, year: int = 2026) -> list[dict]:
    """sshd Failed/Accepted lines -> logon events. Syslog has no year/timezone: we assume `year` and UTC."""
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = _SYSLOG.match(line.strip())
            if not m or m["mon"] not in _MONTHS:
                continue
            h, mi, s = (int(x) for x in m["hms"].split(":"))
            try:
                ts = datetime(year, _MONTHS[m["mon"]], int(m["day"]), h, mi, s, tzinfo=timezone.utc)
            except ValueError:
                continue
            out.append(event(source="linux_auth", ts=ts, user=m["user"], src=m["ip"], host=m["host"],
                             action="logon", outcome="success" if m["res"] == "Accepted" else "failure",
                             raw=line.strip()))
    return out


def load_windows(path) -> list[dict]:
    """JSON lines. 4624/4625 -> logon success/failure; 4688 -> process_start (process = lower-case file name)."""
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            eid, ts = rec.get("EventID"), parse_iso(rec["TimeCreated"])
            if eid in (4624, 4625):
                out.append(event(source="windows", ts=ts, user=rec.get("TargetUserName", ""), src=rec.get("IpAddress", ""),
                                 host=rec.get("Computer", ""), action="logon",
                                 outcome="success" if eid == 4624 else "failure", raw=line.strip()))
            elif eid == 4688:
                name = PureWindowsPath(rec.get("NewProcessName", "")).name.lower()
                out.append(event(source="windows", ts=ts, user=rec.get("SubjectUserName", ""), host=rec.get("Computer", ""),
                                 action="process_start", outcome="success", process=name, raw=line.strip()))
    return out


def load_cloudtrail(path) -> list[dict]:
    """{"Records": [...]}. action = eventName. ConsoleLogin is also mapped to a logon event."""
    out = []
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for rec in data.get("Records", []):
        ident = rec.get("userIdentity", {})
        user = ident.get("userName") or ident.get("arn", "")
        failed = bool(rec.get("errorCode")) or (rec.get("responseElements") or {}).get("ConsoleLogin") == "Failure"
        name = rec.get("eventName", "")
        common = dict(source="cloudtrail", ts=parse_iso(rec["eventTime"]), user=user, src=rec.get("sourceIPAddress", ""),
                      host=rec.get("awsRegion", ""), outcome="failure" if failed else "success",
                      raw=json.dumps(rec, sort_keys=True))
        out.append(event(action="logon" if name == "ConsoleLogin" else name, **common))
    return out


def load_oracle_audit(path) -> list[dict]:
    """UNIFIED_AUDIT_TRAIL-like CSV. RETURN_CODE 0 = success (1017 = ORA-01017 bad password). action lower-case."""
    out = []
    with open(path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            out.append(event(source="oracle", ts=parse_iso(row["EVENT_TIMESTAMP"]), user=row["DBUSERNAME"],
                             src=row["USERHOST"], host="ORCLPDB1", action=row["ACTION_NAME"].lower(),
                             outcome="success" if row["RETURN_CODE"] == "0" else "failure",
                             object=row["OBJECT_NAME"], raw=",".join(row.values())))
    return out


def load_all(data_dir=DATA) -> list[dict]:
    d = Path(data_dir)
    events = (load_linux_auth(d / "auth.log") + load_windows(d / "windows_events.jsonl")
              + load_cloudtrail(d / "cloudtrail.json") + load_oracle_audit(d / "oracle_audit.csv"))
    return sorted(events, key=lambda e: (e["ts"], e["source"]))


# ---------------------------------------------------------------- the engine
def matches(ev: dict, where: dict) -> bool:
    """Every condition must hold. A list value means "one of"; anything else means "equals"."""
    for field, want in where.items():
        have = ev.get(field, "")
        if isinstance(want, (list, tuple, set)):
            if have not in want:
                return False
        elif have != want:
            return False
    return True


def _alert(rule, entity, evs) -> dict:
    return {"rule_id": rule["id"], "title": rule["title"], "severity": rule["severity"], "attack": rule["attack"],
            "entity": entity, "count": len(evs), "first_seen": evs[0]["ts"], "last_seen": evs[-1]["ts"],
            "evidence": [e["raw"] for e in evs[:5]]}


def run_threshold(rule: dict, events) -> list[dict]:
    """Sliding window per group. Fires once per group, the first time the count (or distinct count) reaches threshold."""
    window = timedelta(minutes=rule["window_minutes"])
    groups = defaultdict(list)
    for ev in events:
        if matches(ev, rule["where"]):
            groups["|".join(str(ev[f]) for f in rule["group_by"])].append(ev)
    alerts = []
    for entity, evs in sorted(groups.items()):
        evs.sort(key=lambda e: e["ts"])
        win: deque = deque()
        for ev in evs:
            win.append(ev)
            while ev["ts"] - win[0]["ts"] > window:
                win.popleft()
            value = len({e[rule["distinct"]] for e in win}) if rule.get("distinct") else len(win)
            if value >= rule["threshold"]:
                alerts.append(_alert(rule, entity, list(win)))
                break
    return alerts


def run_rare(rule: dict, events) -> list[dict]:
    """One alert per value of rule['field'] that appears at most rule['max_count'] times among matching events."""
    selected = [ev for ev in events if matches(ev, rule["where"]) and ev[rule["field"]]]
    counts = Counter(ev[rule["field"]] for ev in selected)
    alerts = []
    for value in sorted(v for v, n in counts.items() if n <= rule["max_count"]):
        evs = sorted((e for e in selected if e[rule["field"]] == value), key=lambda e: e["ts"])
        alerts.append(_alert(rule, value, evs))
    return alerts


def run_rules(rules, events) -> list[dict]:
    """Run every rule. Unknown rule types raise ValueError. Alerts sorted by (first_seen, rule_id, entity)."""
    events = list(events)
    alerts = []
    for rule in rules:
        if rule["type"] == "threshold":
            alerts += run_threshold(rule, events)
        elif rule["type"] == "rare":
            alerts += run_rare(rule, events)
        else:
            raise ValueError(f"unknown rule type {rule['type']!r} in {rule['id']}")
    return sorted(alerts, key=lambda a: (a["first_seen"], a["rule_id"], a["entity"]))


# ---------------------------------------------------------------- scoring
def score(alerts, truth) -> dict:
    """Precision = TP / alerts, recall = TP / labelled attacks (both 0.0 when the divisor is 0).

    truth: list of {"rule_id", "entity"}. Returns tp, fp, fn as sorted lists of "RULE:entity", plus the two ratios.
    """
    got = {f"{a['rule_id']}:{a['entity']}" for a in alerts}
    want = {f"{t['rule_id']}:{t['entity']}" for t in truth}
    tp, fp, fn = got & want, got - want, want - got
    return {"tp": sorted(tp), "fp": sorted(fp), "fn": sorted(fn),
            "precision": round(len(tp) / len(got), 3) if got else 0.0,
            "recall": round(len(tp) / len(want), 3) if want else 0.0}


def load_truth(data_dir=DATA) -> list[dict]:
    return json.loads((Path(data_dir) / "ground_truth.json").read_text(encoding="utf-8"))["malicious"]


# ---------------------------------------------------------------- export (verify syntax for your SIEM version)
def _kql_cond(where: dict) -> str:
    parts = []
    for f, v in where.items():
        if isinstance(v, (list, tuple, set)):
            parts.append(f"{f} in ({', '.join(json.dumps(x) for x in v)})")
        else:
            parts.append(f"{f} == {json.dumps(v)}")
    return " and ".join(parts)


def _spl_cond(where: dict) -> str:
    parts = []
    for f, v in where.items():
        if isinstance(v, (list, tuple, set)):
            parts.append("(" + " OR ".join(f"{f}={json.dumps(x)}" for x in v) + ")")
        else:
            parts.append(f"{f}={json.dumps(v)}")
    return " ".join(parts)


def to_sigma(rule: dict) -> dict:
    """A Sigma-LIKE dict (real Sigma puts counting in separate correlation rules; verify with the Sigma spec)."""
    sigma = {"title": rule["title"], "id": rule["id"], "status": "experimental", "level": rule["severity"],
             "tags": [f"attack.{rule['attack'].lower()}"], "logsource": {"product": "normalised", "service": "events"},
             "detection": {"selection": dict(rule["where"]), "condition": "selection"}}
    if rule["type"] == "threshold" and (rule["threshold"] > 1 or rule.get("distinct")):
        counted = f"count({rule['distinct']})" if rule.get("distinct") else "count()"
        sigma["detection"]["condition"] = (f"selection | {counted} by {', '.join(rule['group_by'])} "
                                           f">= {rule['threshold']}")
        sigma["detection"]["timeframe"] = f"{rule['window_minutes']}m"
    if rule["type"] == "rare":
        sigma["detection"]["condition"] = f"selection | count() by {rule['field']} <= {rule['max_count']}"
    return sigma


def to_kql(rule: dict, table: str = "Events") -> str:
    """KQL for Microsoft Sentinel / Data Explorer over a normalised table. bin() makes TUMBLING windows."""
    lines = [table, f"| where {_kql_cond(rule['where'])}"]
    if rule["type"] == "rare":
        lines += [f"| summarize n = count() by {rule['field']}", f"| where n <= {rule['max_count']}"]
    else:
        agg = f"dcount({rule['distinct']})" if rule.get("distinct") else "count()"
        by = ", ".join(rule["group_by"] + [f"bin(ts, {rule['window_minutes']}m)"])
        lines += [f"| summarize n = {agg} by {by}", f"| where n >= {rule['threshold']}"]
    return "\n".join(lines)


def to_spl(rule: dict, index: str = "security") -> str:
    """SPL for Splunk over a normalised index. bin _time also makes TUMBLING windows."""
    base = f"index={index} {_spl_cond(rule['where'])}"
    if rule["type"] == "rare":
        return f"{base} | stats count AS n BY {rule['field']} | where n <= {rule['max_count']}"
    agg = f"dc({rule['distinct']}) AS n" if rule.get("distinct") else "count AS n"
    return (f"{base} | bin _time span={rule['window_minutes']}m "
            f"| stats {agg} BY _time {' '.join(rule['group_by'])} | where n >= {rule['threshold']}")


def render_alerts(alerts) -> str:
    lines = []
    for a in alerts:
        lines.append(f"{a['first_seen']:%Y-%m-%d %H:%M}Z  {a['severity']:<8} {a['rule_id']:<16} {a['entity']:<28} "
                     f"count={a['count']}")
    return "\n".join(lines)


def main() -> None:
    events = load_all()
    print(f"{len(events)} normalised events from {len({e['source'] for e in events})} sources")
    alerts = run_rules(RULES, events)
    print(render_alerts(alerts))
    s = score(alerts, load_truth())
    print(f"precision={s['precision']} recall={s['recall']}")
    print("false positives:", s["fp"])
    print("missed:         ", s["fn"])
    print(to_kql(RULES[1]))
    print(to_spl(RULES[1]))


if __name__ == "__main__":
    main()
