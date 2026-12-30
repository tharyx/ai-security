"""Chapter 14 mini-project: a mini detection engine.

    INGEST     four FAKE sources: Linux auth.log, Windows events (JSON lines),
               CloudTrail-like JSON, Oracle unified-audit-like CSV
    NORMALISE  every record becomes one dict with the same keys (the "schema")
    DETECT     rules are DATA (dicts), run by one small engine:
                 type "threshold": count (or count DISTINCT values) per group in a sliding window
                 type "rare":      values of a field seen at most N times in the whole data set
    ALERT      one alert per rule and entity, with evidence lines
    SCORE      compare alerts with labelled ground truth: precision and recall
    EXPORT     each rule as a Sigma-like dict, a KQL string and an SPL string

GIVEN: RULES, event(), parse_iso(), load_linux_auth(), load_all(), _alert(), to_sigma(), to_spl().
You write: three loaders, matches, run_threshold, run_rare, run_rules, score, to_kql.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts -k ex05
Run:    python python-for-security-course/ch14-log-parsing-and-detection-scripts/exercises/ex05_detection_engine.py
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
    # TODO: json.loads each line (skip JSONDecodeError); ts = parse_iso(rec['TimeCreated'])
    #       4624/4625 -> event(source='windows', action='logon', outcome success/failure,
    #                 user=TargetUserName, src=IpAddress, host=Computer, raw=line.strip())
    #       4688 -> action='process_start', process=PureWindowsPath(NewProcessName).name.lower(), user=SubjectUserName
    raise NotImplementedError("TODO ch14 ex05: load_windows")


def load_cloudtrail(path) -> list[dict]:
    """{"Records": [...]}. action = eventName. ConsoleLogin is also mapped to a logon event."""
    # TODO: data['Records']; user = userIdentity.userName or its arn; src = sourceIPAddress; host = awsRegion
    #       failure if errorCode, or responseElements.ConsoleLogin == 'Failure' (responseElements may be None!)
    #       action = 'logon' for ConsoleLogin, else the eventName; raw = json.dumps(rec, sort_keys=True)
    raise NotImplementedError("TODO ch14 ex05: load_cloudtrail")


def load_oracle_audit(path) -> list[dict]:
    """UNIFIED_AUDIT_TRAIL-like CSV. RETURN_CODE 0 = success (1017 = ORA-01017 bad password). action lower-case."""
    # TODO: csv.DictReader (open with newline=''); ts = parse_iso(EVENT_TIMESTAMP)
    #       user=DBUSERNAME, src=USERHOST, host='ORCLPDB1', action=ACTION_NAME.lower(),
    #       outcome success only when RETURN_CODE == '0', object=OBJECT_NAME, raw=','.join(row.values())
    raise NotImplementedError("TODO ch14 ex05: load_oracle_audit")


def load_all(data_dir=DATA) -> list[dict]:
    d = Path(data_dir)
    events = (load_linux_auth(d / "auth.log") + load_windows(d / "windows_events.jsonl")
              + load_cloudtrail(d / "cloudtrail.json") + load_oracle_audit(d / "oracle_audit.csv"))
    return sorted(events, key=lambda e: (e["ts"], e["source"]))


# ---------------------------------------------------------------- the engine
def matches(ev: dict, where: dict) -> bool:
    """Every condition must hold. A list value means "one of"; anything else means "equals"."""
    # TODO: for field, want in where.items(): a list/tuple/set means 'one of', anything else means '=='
    #       return False on the first condition that fails
    raise NotImplementedError("TODO ch14 ex05: matches")


def _alert(rule, entity, evs) -> dict:
    return {"rule_id": rule["id"], "title": rule["title"], "severity": rule["severity"], "attack": rule["attack"],
            "entity": entity, "count": len(evs), "first_seen": evs[0]["ts"], "last_seen": evs[-1]["ts"],
            "evidence": [e["raw"] for e in evs[:5]]}


def run_threshold(rule: dict, events) -> list[dict]:
    """Sliding window per group. Fires once per group, the first time the count (or distinct count) reaches threshold."""
    # TODO: group matching events by '|'.join(str(ev[f]) for f in rule['group_by'])
    #       per group (sorted by entity): sort by ts, sliding window of rule['window_minutes']
    #       value = number of DISTINCT ev[rule['distinct']] in the window if the rule has 'distinct', else len(window)
    #       first time value >= rule['threshold']: append _alert(rule, entity, list(window)) and break
    raise NotImplementedError("TODO ch14 ex05: run_threshold")


def run_rare(rule: dict, events) -> list[dict]:
    """One alert per value of rule['field'] that appears at most rule['max_count'] times among matching events."""
    # TODO: selected = matching events with a non-empty ev[rule['field']]; Counter of that field
    #       for each value (sorted) with count <= rule['max_count']: _alert(rule, value, its events sorted by ts)
    raise NotImplementedError("TODO ch14 ex05: run_rare")


def run_rules(rules, events) -> list[dict]:
    """Run every rule. Unknown rule types raise ValueError. Alerts sorted by (first_seen, rule_id, entity)."""
    # TODO: dispatch on rule['type']: 'threshold' / 'rare'; anything else -> ValueError
    #       return alerts sorted by (first_seen, rule_id, entity)
    raise NotImplementedError("TODO ch14 ex05: run_rules")


# ---------------------------------------------------------------- scoring
def score(alerts, truth) -> dict:
    """Precision = TP / alerts, recall = TP / labelled attacks (both 0.0 when the divisor is 0).

    truth: list of {"rule_id", "entity"}. Returns tp, fp, fn as sorted lists of "RULE:entity", plus the two ratios.
    """
    # TODO: got and want as sets of f"{rule_id}:{entity}"; tp = got & want, fp = got - want, fn = want - got
    #       precision = len(tp)/len(got), recall = len(tp)/len(want), round 3, 0.0 when dividing by zero
    #       return {'tp', 'fp', 'fn' (sorted lists), 'precision', 'recall'}
    raise NotImplementedError("TODO ch14 ex05: score")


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
    # TODO: lines = [table, f'| where {_kql_cond(rule["where"])}']
    #       rare: '| summarize n = count() by FIELD' then '| where n <= MAX'
    #       threshold: agg = dcount(DISTINCT) or count(); by = group_by + bin(ts, Wm)
    #                 '| summarize n = AGG by BY' then '| where n >= THRESHOLD'; join lines with newlines
    #       (to_spl below is GIVEN: use it as a model)
    raise NotImplementedError("TODO ch14 ex05: to_kql")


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
