"""Gate health: is the security gate programme actually working?

Input: one JSON file with pipeline runs, blocking rules, break-glass overrides and suppressions (FAKE data).
Output: findings about the GATES themselves, not about the code.

  scanner_health()     last successful scan per (service, scanner); a silent scanner is not a pass
  check_scanners()     SILENT_SCANNER, NEVER_SCANNED, EMPTY_SCAN, FAILED_OPEN
  check_breakglass()   who, what, how long, who reviewed, and the one thing never allowed
  check_rules()        false-positive rate and override rate per blocking rule; blocking without evidence
  check_suppressions() reason, owner, expiry; no suppressing a never-override rule
  evaluate()           all of the above, most severe first
Stdlib only, offline, deterministic (the clock is passed in).
"""
import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STALE_SEVERITY = {"critical": "high", "high": "medium", "low": "low"}
FAILED_STATUSES = ("failed", "timeout", "skipped", "error")
LOG_FIELDS = ("by", "at", "rule", "commit", "service")


@dataclass
class Finding:
    code: str
    severity: str
    subject: str
    detail: str


def load_state(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def business_deadline(start: date, business_days: int = 1) -> date:
    """End of the Nth business day after `start` (Saturday and Sunday skipped; holidays are not modelled)."""
    d, left = start, business_days
    while left:
        d += timedelta(days=1)
        if d.weekday() < 5:
            left -= 1
    return d


# ------------------------------------------------------------------ 1. scanners: a silent scanner is not a pass


def scanner_health(state: dict, now: datetime) -> list:
    rows = []
    for svc in state["services"]:
        max_age = state["policy"]["max_scan_age_days"][svc["criticality"]]
        for scanner in svc["scanners"]:
            runs = sorted((r for r in state["runs"] if r["service"] == svc["name"] and r["scanner"] == scanner),
                          key=lambda r: r["finished"])
            ok = [r for r in runs if r["status"] == "success" and r.get("files_scanned", 0) > 0]
            last_ok = parse_ts(ok[-1]["finished"]) if ok else None
            age = (now - last_ok).total_seconds() / 86400 if last_ok else None
            if last_ok is None:
                status = "NEVER" if not runs else "NO_GOOD_RUN"
            elif age > max_age:
                status = "STALE"
            else:
                status = "OK"
            rows.append({"service": svc["name"], "criticality": svc["criticality"], "scanner": scanner,
                         "last_success": ok[-1]["finished"] if ok else "never", "age_days": None if age is None else round(age, 1),
                         "max_age_days": max_age, "status": status, "latest_status": runs[-1]["status"] if runs else "none"})
    return rows


def check_scanners(state: dict, now: datetime) -> list:
    out = []
    sev_for = {s["name"]: STALE_SEVERITY[s["criticality"]] for s in state["services"]}
    for row in scanner_health(state, now):
        subject = f"{row['service']}/{row['scanner']}"
        sev = sev_for[row["service"]]
        if row["status"] == "STALE":
            out.append(Finding("SILENT_SCANNER", sev, subject,
                               f"last successful scan {row['age_days']} days ago (max {row['max_age_days']})"))
        elif row["status"] in ("NEVER", "NO_GOOD_RUN"):
            out.append(Finding("NEVER_SCANNED", sev, subject, "required scanner has no successful run that scanned files"))
    for r in state["runs"]:
        subject = f"{r['service']}/{r['scanner']} run {r['id']}"
        if r["status"] in FAILED_STATUSES and r.get("pipeline") == "passed":
            out.append(Finding("FAILED_OPEN", "high", subject,
                               f"scanner did not finish (status '{r['status']}') but the pipeline passed (fail-open)"))
        elif r["status"] == "success" and r.get("files_scanned", 0) == 0:
            out.append(Finding("EMPTY_SCAN", "medium", subject, "scanner reported success but scanned 0 files"))
    return out


# ------------------------------------------------------------------ 2. break-glass


def check_breakglass(state: dict, now: datetime) -> list:
    pol, out = state["policy"], []
    members = set(pol["breakglass_members"])
    for o in state["overrides"]:
        subj = f"{o['id']} {o.get('rule', '?')} on {o.get('service', '?')}"
        missing = [f for f in LOG_FIELDS if not o.get(f)]
        if missing:
            out.append(Finding("BREAKGLASS_NOT_LOGGED", "high", subj, "missing " + ", ".join(missing)))
        if o.get("by") and o["by"] not in members:
            out.append(Finding("BREAKGLASS_UNAUTHORISED", "high", subj,
                               f"{o['by']} is not in {pol['breakglass_group']}"))
        if o.get("scope") != "run" or not o.get("run_id"):
            out.append(Finding("BREAKGLASS_TOO_BROAD", "high", subj,
                               f"scope '{o.get('scope')}': break-glass covers one pipeline run, not a standing exception"))
        if o.get("rule") in pol["never_override"] and not o.get("rotated", False):
            out.append(Finding("BREAKGLASS_LIVE_SECRET", "critical", subj,
                               "a verified secret was overridden without rotating it first"))
        if o.get("at"):
            deadline = business_deadline(parse_ts(o["at"]).date(), pol["review_within_business_days"])
            if o.get("reviewed_at"):
                if parse_ts(o["reviewed_at"]).date() > deadline:
                    out.append(Finding("BREAKGLASS_REVIEW_LATE", "medium", subj,
                                       f"reviewed {o['reviewed_at'][:10]}, due by {deadline}"))
                if o.get("reviewer") and o["reviewer"] == o.get("by"):
                    out.append(Finding("BREAKGLASS_SELF_REVIEW", "high", subj, "the person who used break-glass reviewed it"))
            elif now.date() > deadline:
                out.append(Finding("BREAKGLASS_NOT_REVIEWED", "high", subj, f"no review; was due by {deadline}"))
            else:
                out.append(Finding("BREAKGLASS_REVIEW_DUE", "info", subj, f"review due by {deadline}"))
    return out


# ------------------------------------------------------------------ 3. blocking-rule quality


def rule_metrics(state: dict) -> list:
    rows = []
    for r in state["rules"]:
        tp, fp = r["triage"]["tp"], r["triage"]["fp"]
        overrides = sum(1 for o in state["overrides"] if o.get("rule") == r["id"])
        rows.append({"rule": r["id"], "mode": r["mode"], "triaged": tp + fp,
                     "fp_rate": round(fp / (tp + fp), 2) if tp + fp else None,
                     "blocked_runs": r["blocked_runs"], "overrides": overrides,
                     "override_rate": round(overrides / r["blocked_runs"], 2) if r["blocked_runs"] else None})
    return rows


def check_rules(state: dict) -> list:
    pol, out = state["policy"], []
    for m in rule_metrics(state):
        if m["mode"] != "block":
            continue
        if m["triaged"] < pol["min_triaged_for_block"]:
            out.append(Finding("BLOCK_WITHOUT_EVIDENCE", "medium", m["rule"],
                               f"blocking with only {m['triaged']} triaged results (min {pol['min_triaged_for_block']}): "
                               "run it in warn mode first"))
        elif m["fp_rate"] is not None and m["fp_rate"] > pol["max_fp_rate_blocking"]:
            out.append(Finding("NOISY_BLOCKING_RULE", "high", m["rule"],
                               f"false-positive rate {m['fp_rate']} > {pol['max_fp_rate_blocking']}: fix or downgrade to warn"))
        if m["override_rate"] is not None and m["override_rate"] > pol["max_override_rate"]:
            out.append(Finding("HIGH_OVERRIDE_RATE", "high", m["rule"],
                               f"{m['overrides']} overrides / {m['blocked_runs']} blocked runs = {m['override_rate']}"))
    return out


# ------------------------------------------------------------------ 4. suppressions


def check_suppressions(state: dict, today: date) -> list:
    never, out = set(state["policy"]["never_override"]), []
    for s in state["suppressions"]:
        subj = f"{s['id']} {s['rule']} {s['path']}"
        if s["rule"] in never:
            out.append(Finding("SUPPRESSED_NEVER_OVERRIDE", "critical", subj,
                               "this rule may not be suppressed: rotate the secret and remove it from the file"))
        if not s.get("reason"):
            out.append(Finding("SUPPRESSION_NO_REASON", "medium", subj, "no reason a reviewer can check"))
        if not s.get("owner"):
            out.append(Finding("SUPPRESSION_NO_OWNER", "low", subj, "no owner"))
        if not s.get("expires"):
            out.append(Finding("SUPPRESSION_NO_EXPIRY", "medium", subj, "no expiry date"))
        elif date.fromisoformat(s["expires"]) < today:
            out.append(Finding("SUPPRESSION_EXPIRED", "medium", subj, f"expired {s['expires']}: the finding counts again"))
    return out


# ------------------------------------------------------------------ all together


def evaluate(state: dict, now: datetime = None) -> list:
    now = now or parse_ts(state["now"])
    found = (check_scanners(state, now) + check_breakglass(state, now) + check_rules(state)
             + check_suppressions(state, now.date()))
    return sorted(found, key=lambda f: (SEVERITY_ORDER[f.severity], f.code, f.subject))


def counts(findings: list) -> dict:
    out = {}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return {k: out[k] for k in SEVERITY_ORDER if k in out}
