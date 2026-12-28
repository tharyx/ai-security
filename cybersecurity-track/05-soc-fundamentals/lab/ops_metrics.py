"""SOC operations metrics with medians, not means.

Offline and synthetic. Each incident has four timestamps (UTC):
  first_activity  earliest evidence of the activity (often from an old log or file)
  created         the incident was created (alert time)
  acknowledged    a person picked it up (None if nobody ever did)
  resolved        it was closed

  MTTD = created - first_activity       (time to detect)
  MTTA = acknowledged - created         (time to acknowledge)
  MTTR = resolved - created             (time to resolve; say which one your SOC uses)

Why medians: one incident whose "first activity" is a file timestamp from a year
ago adds months to the mean MTTD of a whole severity. The median does not move.
Report both, per severity, and say which incident is the outlier.

Also here:
  closed-at-creation share  closed within a minute of creation by automation or
                            an MSSP, never acknowledged by a person. Sample them.
  per-rule outcomes         TP / BTP / FP counts per rule -> a tuning backlog.

Run the demo:  python soc_operating_model_demo.py
"""

from __future__ import annotations

import random
import statistics
from dataclasses import dataclass
from datetime import datetime

SEVERITIES = ("High", "Medium", "Low")


def _t(s: str | None) -> datetime | None:
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def _minutes(a: datetime | None, b: datetime | None) -> float | None:
    if a is None or b is None:
        return None
    return (b - a).total_seconds() / 60


def durations(inc: dict) -> dict[str, float | None]:
    fa, cr, ack, res = (_t(inc.get(k)) for k in ("first_activity", "created", "acknowledged", "resolved"))
    return {"MTTD": _minutes(fa, cr), "MTTA": _minutes(cr, ack), "MTTR": _minutes(cr, res)}


@dataclass
class Stat:
    n: int
    mean: float
    median: float


def per_severity(incidents: list[dict]) -> dict[str, dict[str, Stat]]:
    """{severity: {metric: Stat}} in minutes. Missing values are skipped, not zero."""
    out: dict[str, dict[str, Stat]] = {}
    for sev in SEVERITIES:
        rows = [durations(i) for i in incidents if i["severity"] == sev]
        if not rows:
            continue
        out[sev] = {}
        for metric in ("MTTD", "MTTA", "MTTR"):
            vals = [r[metric] for r in rows if r[metric] is not None]
            if vals:
                out[sev][metric] = Stat(len(vals), statistics.fmean(vals), statistics.median(vals))
    return out


def outliers(incidents: list[dict], metric: str = "MTTD", factor: float = 10.0) -> list[str]:
    """Incident ids whose value is more than `factor` x the median of their severity."""
    found = []
    for sev in SEVERITIES:
        rows = [(i["id"], durations(i)[metric]) for i in incidents if i["severity"] == sev]
        vals = [v for _, v in rows if v is not None]
        if len(vals) < 3:
            continue
        med = statistics.median(vals)
        found += [iid for iid, v in rows if v is not None and med > 0 and v > factor * med]
    return found


def closed_at_creation(inc: dict, within_min: float = 1.0) -> bool:
    """Closed by automation or an MSSP almost at once, and never seen by a person."""
    mttr = durations(inc)["MTTR"]
    return (inc.get("closed_by") in ("automation", "mssp") and inc.get("acknowledged") is None
            and mttr is not None and mttr <= within_min)


def closed_at_creation_share(incidents: list[dict]) -> float:
    return sum(closed_at_creation(i) for i in incidents) / len(incidents) if incidents else 0.0


def sample_closed_at_creation(incidents: list[dict], k: int, seed: int = 7) -> list[str]:
    """A seeded, repeatable sample of closed-at-creation incidents for human review."""
    pool = sorted(i["id"] for i in incidents if closed_at_creation(i))
    return sorted(random.Random(seed).sample(pool, min(k, len(pool))))


def per_rule_outcomes(incidents: list[dict]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for i in incidents:
        row = out.setdefault(i["rule"], {"TP": 0, "BTP": 0, "FP": 0})
        row[i["classification"]] += 1
    return out


def tuning_backlog(incidents: list[dict], min_n: int = 3) -> list[dict]:
    """Rank rules by noise (FP + BTP). FP-heavy -> fix the logic; BTP-heavy -> reviewed exception.

    Rules with fewer than `min_n` incidents are listed as 'watch' (too few to tune).
    Rules with no noise are left out.
    """
    items = []
    for rule, c in per_rule_outcomes(incidents).items():
        n = sum(c.values())
        noise = c["FP"] + c["BTP"]
        if noise == 0:
            continue
        if n < min_n:
            action = "watch: too few incidents to tune"
        elif c["FP"] >= c["BTP"]:
            action = "fix rule logic (FP-heavy)"
        else:
            action = "add narrow reviewed exception with owner and expiry (BTP-heavy)"
        items.append({"rule": rule, "n": n, "TP": c["TP"], "BTP": c["BTP"], "FP": c["FP"],
                      "noise_share": round(noise / n, 2), "action": action})
    return sorted(items, key=lambda r: (-(r["BTP"] + r["FP"]), -r["noise_share"], r["rule"]))


def fmt_minutes(m: float) -> str:
    if m >= 60 * 24:
        return f"{m / 1440:.1f} d"
    if m >= 60:
        return f"{m / 60:.1f} h"
    return f"{m:.0f} min"


# ---------------------------------------------------------------- fake incidents

def sample_incidents() -> list[dict]:
    """Twelve fake incidents. INC-2003's first_activity is a year-old file timestamp."""
    def inc(iid, rule, sev, fa, cr, ack, res, cls, by="analyst"):
        return {"id": iid, "rule": rule, "severity": sev, "first_activity": fa, "created": cr,
                "acknowledged": ack, "resolved": res, "classification": cls, "closed_by": by}
    return [
        inc("INC-2001", "impossible_travel", "High", "2026-12-01T08:00Z", "2026-12-01T08:20Z",
            "2026-12-01T08:30Z", "2026-12-01T11:20Z", "FP"),
        inc("INC-2002", "encoded_powershell", "High", "2026-12-02T01:00Z", "2026-12-02T01:30Z",
            "2026-12-02T01:40Z", "2026-12-02T06:30Z", "TP"),
        inc("INC-2003", "malware_file_seen", "High", "2025-12-02T09:00Z", "2026-12-02T09:40Z",
            "2026-12-02T09:55Z", "2026-12-02T13:40Z", "TP"),
        inc("INC-2004", "impossible_travel", "High", "2026-12-03T10:00Z", "2026-12-03T10:25Z",
            "2026-12-03T10:40Z", "2026-12-03T12:25Z", "FP"),
        inc("INC-2005", "inbox_forward_external", "High", "2026-12-04T07:00Z", "2026-12-04T07:30Z",
            "2026-12-04T07:35Z", "2026-12-04T10:30Z", "TP"),
        inc("INC-2006", "agentless_scan_finding", "Medium", "2026-12-04T00:00Z", "2026-12-04T00:05Z",
            None, "2026-12-04T00:05Z", "BTP", "automation"),
        inc("INC-2007", "agentless_scan_finding", "Medium", "2026-12-05T00:00Z", "2026-12-05T00:05Z",
            None, "2026-12-05T00:05Z", "BTP", "automation"),
        inc("INC-2008", "agentless_scan_finding", "Medium", "2026-12-06T00:00Z", "2026-12-06T00:05Z",
            None, "2026-12-06T00:05Z", "BTP", "automation"),
        inc("INC-2009", "vm_run_command", "Medium", "2026-12-06T13:00Z", "2026-12-06T13:10Z",
            "2026-12-06T14:00Z", "2026-12-06T16:10Z", "BTP"),
        inc("INC-2010", "impossible_travel", "Medium", "2026-12-07T09:00Z", "2026-12-07T09:30Z",
            None, "2026-12-07T09:30Z", "FP", "mssp"),
        inc("INC-2011", "brute_force", "Low", "2026-12-07T03:00Z", "2026-12-07T03:15Z",
            "2026-12-07T05:15Z", "2026-12-07T09:15Z", "FP"),
        inc("INC-2012", "brute_force", "Low", "2026-12-08T03:00Z", "2026-12-08T03:20Z",
            "2026-12-08T04:20Z", "2026-12-08T07:20Z", "TP"),
    ]
