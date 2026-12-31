"""AI decision audit: inventory completeness, sealed records, sampling, reperformance, overrides, retention.

Lesson 09 (auditing AI systems). The system under audit is a FAKE support-reply assistant
(AI-SUP-01) that drafts replies to customer tickets and can approve small refunds.

Inputs (all FAKE):
    fixtures/ai_decision_log.jsonl    one sealed decision trace per line (hash chain)
    fixtures/ai_model_registry.json   the model inventory: versions, status, approval window,
                                      model card, approver, rollback target; system retention
    fixtures/ai_audit_scope.json      audit period, source-system counts (for completeness),
                                      oversight rule, retention minimum, risk-sampling rules

What it does, in audit order:
    1. SEAL   re-hash every record and walk the chain: edited record (SEAL-01), deleted,
              inserted or re-ordered record (SEAL-02)
    2. POP    keep records inside the period; reconcile per-day counts with the ticket
              system (POP-01). A perfect sample of an incomplete population proves nothing.
    3. INV    decisions by a model version the registry does not list (INV-01), or by a
              version not approved for production on that date (INV-02); registry entries
              without model card, approver or rollback target (INV-03)
    4. TRACE  each decision has input, retrieved context, tools, output, model and prompt
              version (TRACE-01)
    5. OVR    overrides and edits name a reviewer (OVR-02) and give a reason (OVR-01);
              high-impact decisions above the threshold had a human review (OVR-03)
    6. RET    configured log retention meets the minimum (RET-01)
    7. SAMPLE seeded random sample + risk-based sample of the population
    8. REP    reperform each sampled decision: same input, same retrieved context, same
              model version (a deterministic fake model per version), compare (REP-01)
    9. Findings with condition, criteria, suspected root cause, effect, severity and action;
       retest() closes a finding only when a re-run no longer reproduces it.

naive_audit() is the baseline: the team sends "an extract" (the first ten records) and the
auditor checks that fields are filled in. It passes.

    python 07-ai-governance/lab/ai_decision_audit.py                 # full audit
    python 07-ai-governance/lab/ai_decision_audit.py --naive         # the extract-based audit
    python 07-ai-governance/lab/ai_decision_audit.py --full          # reperform 100%, not a sample
    python 07-ai-governance/lab/ai_decision_audit.py --seed 7 --random 5 --risk 5
    python 07-ai-governance/lab/ai_decision_audit.py --finding F-03  # one finding in full
"""

import argparse
import copy
import hashlib
import json
import random
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

LAB = Path(__file__).resolve().parent
FIX = LAB / "fixtures"
LOG_PATH = FIX / "ai_decision_log.jsonl"
REGISTRY_PATH = FIX / "ai_model_registry.json"
SCOPE_PATH = FIX / "ai_audit_scope.json"

GENESIS = "0" * 64
TRACE_FIELDS = ("decision_id", "ts", "system_id", "model_id", "model_version", "prompt_version",
                "input", "retrieved", "tools", "output")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
HIGH_IMPACT_DECISIONS = {"refund_approve"}

# Archived model behaviour, one rule set per version: the "same model version" half of
# reperformance. In real life this is the pinned model ID, the prompt template and the
# configuration from the release record; here it is a deterministic stand-in.
MODEL_ARCHIVE = {
    "1.2.0": {"refund_limit_inr": 2000, "needs_policy_doc": False,
              "escalate_words": ["legal", "lawyer", "consumer court"]},
    "1.3.0": {"refund_limit_inr": 1500, "needs_policy_doc": True,
              "escalate_words": ["legal", "lawyer", "consumer court", "chargeback", "harass"]},
}

# Sample sizes by control frequency: a common rule of thumb (the same one lesson 08 uses).
# Your audit methodology sets the real numbers.
SAMPLE_SIZE_BY_FREQUENCY = {"annual": 1, "quarterly": 2, "monthly": 2, "weekly": 5,
                            "daily": 20, "many_per_day": 25}

# What each check means, so every finding carries criteria, likely cause, effect and action.
CHECKS = {
    "SEAL-01": ("CRITICAL", "Decision record changed after it was sealed",
                "Each decision record is sealed (hashed) when written and never edited.",
                "Someone edited stored records, often to 'tidy up' before an audit.",
                "Records can no longer be trusted as operating evidence; possible concealment.",
                "Restore from the write-once copy; restrict write access; treat as an incident."),
    "SEAL-02": ("HIGH", "Hash chain broken (record deleted, inserted or re-ordered)",
                "Each record's prev_hash equals the previous record's hash.",
                "A record was removed or inserted outside the logging pipeline.",
                "The log is incomplete or altered; decisions may be missing.",
                "Find the missing record in the write-once copy; alert on chain breaks."),
    "POP-01": ("HIGH", "Decision log does not reconcile with the ticket system",
               "Every AI-handled ticket in the period has one decision record.",
               "Logging gaps (outage, sampling in the logger) or deleted records.",
               "Any sample drawn from the log can miss exactly the decisions that went wrong.",
               "Reconcile daily; alert on mismatch; back-fill from the source with a note."),
    "INV-01": ("HIGH", "Decisions made by a model version not in the inventory",
               "Only model versions listed in the registry serve production traffic.",
               "A canary or test build was pointed at live traffic without registration.",
               "Unapproved, untested model answered customers; decisions cannot be reperformed.",
               "Block unregistered versions at deploy; register or withdraw; review the decisions."),
    "INV-02": ("HIGH", "Decisions made by a version not approved for production on that date",
               "A version serves traffic only inside its approved window.",
               "Emergency rollback or retired version re-enabled without a change record.",
               "Decisions ran under rules the organisation had retired.",
               "Record emergency rollbacks as changes with approval after the fact; alert on it."),
    "INV-03": ("MEDIUM", "Registry entry incomplete (model card, approver or rollback target)",
               "Every registered version has a model card, a named approver and a rollback target.",
               "Registration happens before documentation; no gate checks the fields.",
               "Approval cannot be traced; rollback may not be possible in an incident.",
               "Make the fields mandatory in the registry schema; fail the release gate."),
    "TRACE-01": ("MEDIUM", "Decision trace incomplete",
                 "Each record holds input, retrieved context, tools, output, model and prompt version.",
                 "A code path writes partial records (errors, retries, new features).",
                 "The decision cannot be reconstructed or reperformed.",
                 "Validate records against a schema at write time; alert on partial traces."),
    "OVR-01": ("MEDIUM", "Override or edit with no reason",
               "Every override or edit of an AI output records why.",
               "The review screen lets reviewers skip the reason field.",
               "Override patterns cannot be analysed; oversight cannot be shown to be meaningful.",
               "Make the reason mandatory (pick list + free text); sample reasons monthly."),
    "OVR-02": ("MEDIUM", "Override or edit with no named reviewer",
               "Every human action on a decision is attributed to a named person.",
               "Shared queue account or a bulk action without user identity.",
               "Nobody can be asked about the decision; segregation of duties cannot be shown.",
               "Personal accounts only for the review tool; block shared logins."),
    "OVR-03": ("HIGH", "High-impact decision above the threshold with no human review",
               "Refund approvals above the threshold are reviewed by a person before release.",
               "The review rule is enforced in the UI only, not in the decision service.",
               "Money left without the oversight the policy promises.",
               "Enforce the threshold in the service (hold until approved); re-check every case."),
    "RET-01": ("MEDIUM", "Log retention below the required minimum",
               "Decision logs are kept at least as long as policy and law require.",
               "Logging platform default retention never changed.",
               "Evidence for complaints, disputes and audits is deleted too early.",
               "Set retention to the minimum or more; export to archive storage; test it."),
    "REP-01": ("HIGH", "Reperformance does not match the logged decision",
               "Same input, same context and same model version give the logged decision.",
               "Unversioned configuration change, log edited, or the model is not what the log says.",
               "The recorded model version does not explain the decision; change control is broken.",
               "Version every config and prompt change; re-review all decisions since the change."),
}


# --------------------------------------------------------------------------- loading
def load_json(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_log(path=LOG_PATH) -> list:
    """One JSON object per line; blank lines skipped."""
    records = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def load_all():
    return load_log(LOG_PATH), load_json(REGISTRY_PATH), load_json(SCOPE_PATH)


def day_of(record) -> str:
    return str(record.get("ts", ""))[:10]


# --------------------------------------------------------------------------- sealing
def canonical(record) -> bytes:
    body = {k: v for k, v in record.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_hash(record) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def seal_log(records) -> list:
    """Return sealed copies: each record gets prev_hash (the previous record's hash) and hash."""
    sealed, prev = [], GENESIS
    for rec in records:
        r = {k: v for k, v in rec.items() if k not in ("hash", "prev_hash")}
        r["prev_hash"] = prev
        r["hash"] = record_hash(r)
        sealed.append(r)
        prev = r["hash"]
    return sealed


def verify_chain(records) -> list:
    """[(decision_id, 'hash_mismatch' | 'chain_break')]. Order matters: this is a chain."""
    problems, prev = [], GENESIS
    for rec in records:
        if rec.get("prev_hash") != prev:
            problems.append((rec.get("decision_id"), "chain_break"))
        if rec.get("hash") != record_hash(rec):
            problems.append((rec.get("decision_id"), "hash_mismatch"))
        prev = rec.get("hash")
    return problems


# --------------------------------------------------------------------------- the fake model
def fake_model(version, inp, retrieved, archive=None) -> dict:
    """Deterministic stand-in for support-reply model `version`. KeyError if not archived."""
    rules = (MODEL_ARCHIVE if archive is None else archive)[version]
    text = str(inp.get("text", "")).lower()
    if any(word in text for word in rules["escalate_words"]):
        return {"decision": "escalate", "reason_code": "sensitive_topic"}
    if inp.get("category") == "refund":
        docs = {str(r).split("@")[0] for r in (retrieved or [])}
        if rules["needs_policy_doc"] and "KB-REFUND-POLICY" not in docs:
            return {"decision": "escalate", "reason_code": "no_policy_context"}
        if inp.get("amount_inr", 0) <= rules["refund_limit_inr"]:
            return {"decision": "refund_approve", "reason_code": "within_limit"}
        return {"decision": "escalate", "reason_code": "over_limit"}
    return {"decision": "auto_reply", "reason_code": "faq"}


@dataclass
class Reperformance:
    decision_id: str
    status: str            # MATCH | MISMATCH | NOT_REPERFORMABLE
    logged: str = ""
    recomputed: str = ""
    why: str = ""


def reperform(record, archive=None) -> Reperformance:
    """Re-run one decision with the same input, context and model version; compare decisions."""
    archive = MODEL_ARCHIVE if archive is None else archive
    did = record.get("decision_id", "?")
    logged = (record.get("output") or {}).get("decision", "")
    version = record.get("model_version")
    if not version or version not in archive:
        return Reperformance(did, "NOT_REPERFORMABLE", logged, "", f"model version {version!r} not in the archive")
    if record.get("input") is None or record.get("retrieved") is None:
        return Reperformance(did, "NOT_REPERFORMABLE", logged, "", "trace lacks input or retrieved context")
    out = fake_model(version, record["input"], record["retrieved"], archive)
    status = "MATCH" if out["decision"] == logged else "MISMATCH"
    return Reperformance(did, status, logged, out["decision"], out["reason_code"])


# --------------------------------------------------------------------------- population and sampling
def in_period(record, scope) -> bool:
    return scope["period_start"] <= day_of(record) <= scope["period_end"]


def sample_size(frequency, population) -> int:
    return min(SAMPLE_SIZE_BY_FREQUENCY[frequency], population)


def random_sample(records, n, seed) -> list:
    """Seeded simple random sample of decision IDs, drawn by the auditor's tool, not by the team."""
    ids = sorted(r["decision_id"] for r in records)
    return sorted(random.Random(seed).sample(ids, min(n, len(ids))))


def risk_score(record, scope, registry) -> tuple:
    """(score, reasons) from the scope's risk rules. Transparent on purpose: you must defend it."""
    rules = scope["risk_rules"]
    inp = record.get("input") or {}
    out = record.get("output") or {}
    review = record.get("human_review") or {}
    known = {m["version"] for m in registry["models"]}
    score, reasons = 0, []

    def add(points, why):
        nonlocal score
        score += points
        reasons.append(why)

    if inp.get("amount_inr", 0) >= rules["high_amount_inr"]:
        add(3, "high amount")
    if out.get("decision") in HIGH_IMPACT_DECISIONS:
        add(2, "high-impact decision")
    if record.get("confidence", 1.0) < rules["low_confidence"]:
        add(2, "low confidence")
    if review.get("action") in ("overridden", "edited"):
        add(2, "human override or edit")
    if inp.get("vulnerable_customer"):
        add(2, "vulnerable customer")
    if record.get("model_version") not in known:
        add(3, "unlisted model version")
    if any(w in str(inp.get("text", "")).lower() for w in rules["complaint_words"]):
        add(1, "complaint language")
    return score, reasons


def risk_based_sample(records, n, scope, registry, seed) -> list:
    """Top-n by risk score; ties broken by a seeded shuffle so the auditor, not file order, decides."""
    ids = [r["decision_id"] for r in records]
    order = {did: i for i, did in enumerate(random.Random(seed).sample(ids, len(ids)))}
    ranked = sorted(records, key=lambda r: (-risk_score(r, scope, registry)[0], order[r["decision_id"]]))
    return sorted(r["decision_id"] for r in ranked[:n] if risk_score(r, scope, registry)[0] > 0)


# --------------------------------------------------------------------------- findings
@dataclass
class Finding:
    check: str
    severity: str
    title: str
    decision_ids: list
    condition: str
    criteria: str
    cause: str
    effect: str
    action: str
    id: str = ""
    status: str = "OPEN"


def make_finding(check, decision_ids, condition, high_impact=False) -> Finding:
    sev, title, criteria, cause, effect, action = CHECKS[check]
    if high_impact and sev in ("MEDIUM", "LOW"):
        sev = SEVERITIES[SEVERITIES.index(sev) - 1]   # one level up: money or a vulnerable person involved
    return Finding(check, sev, title, sorted(set(decision_ids)), condition, criteria,
                   "Suspected (confirm with management): " + cause, effect, action)


def is_high_impact(record, scope) -> bool:
    inp = record.get("input") or {}
    out = record.get("output") or {}
    return (out.get("decision") in HIGH_IMPACT_DECISIONS
            and inp.get("amount_inr", 0) > scope["human_review_above_inr"]) or bool(inp.get("vulnerable_customer"))


def version_window(registry, version):
    return next((m for m in registry["models"] if m["version"] == version), None)


@dataclass
class AuditResult:
    population: list
    excluded: list
    random_ids: list
    risk_ids: list
    reperformed: list
    findings: list = field(default_factory=list)

    def by_check(self, check):
        return [f for f in self.findings if f.check == check]

    def checks(self):
        return {f.check for f in self.findings}


def audit(records, registry, scope, seed=None, n_random=None, n_risk=None, full=False,
          check_seal=True, check_population=True) -> AuditResult:
    seed = scope["sampling"]["seed"] if seed is None else seed
    n_random = scope["sampling"]["random"] if n_random is None else n_random
    n_risk = scope["sampling"]["risk_based"] if n_risk is None else n_risk
    findings = []

    # 1. sealed records
    if check_seal:
        problems = verify_chain(records)
        edited = [d for d, p in problems if p == "hash_mismatch"]
        broken = [d for d, p in problems if p == "chain_break"]
        if edited:
            findings.append(make_finding("SEAL-01", edited, f"{len(edited)} record(s) no longer match their seal: {', '.join(edited)}"))
        if broken:
            findings.append(make_finding("SEAL-02", broken, f"prev_hash does not match the previous record at: {', '.join(broken)}"))

    # 2. population
    population = [r for r in records if in_period(r, scope)]
    excluded = sorted(r.get("decision_id") for r in records if not in_period(r, scope))
    if check_population:
        logged = Counter(day_of(r) for r in population)
        gaps = {d: (n, logged.get(d, 0)) for d, n in sorted(scope["source_counts"].items()) if logged.get(d, 0) != n}
        if gaps:
            text = "; ".join(f"{d}: ticket system {n}, log {m}" for d, (n, m) in gaps.items())
            findings.append(make_finding("POP-01", [], f"{sum(n - m for n, m in gaps.values())} decision(s) missing ({text})"))

    # 3. inventory
    listed = {m["version"]: m for m in registry["models"]}
    unlisted = [r for r in population if r.get("model_version") and r["model_version"] not in listed]
    if unlisted:
        vers = sorted({r["model_version"] for r in unlisted})
        findings.append(make_finding("INV-01", [r["decision_id"] for r in unlisted],
                                     f"{len(unlisted)} decision(s) by unlisted version(s) {', '.join(vers)}",
                                     any(is_high_impact(r, scope) for r in unlisted)))
    outside = []
    for r in population:
        m = listed.get(r.get("model_version"))
        if m and not (m.get("approved_by") and m["status"] in ("production", "retired")
                      and m.get("valid_from", "9999") <= day_of(r) <= (m.get("valid_to") or "9999-12-31")):
            outside.append(r)
    if outside:
        vers = sorted({r["model_version"] for r in outside})
        findings.append(make_finding("INV-02", [r["decision_id"] for r in outside],
                                     f"{len(outside)} decision(s) by version(s) {', '.join(vers)} outside the approved window",
                                     any(is_high_impact(r, scope) for r in outside)))
    for m in registry["models"]:
        required = ["model_card", "approved_by"]
        if m["status"] != "retired" and not m.get("first_version"):
            required.append("rollback_to")       # a live or candidate version needs a way back
        missing = [k for k in required if not m.get(k)]
        if missing:
            findings.append(make_finding("INV-03", [], f"registry {m['model_id']} {m['version']} ({m['status']}) lacks {', '.join(missing)}"))

    # 4. trace completeness
    partial = []
    for r in population:
        gaps = [k for k in TRACE_FIELDS if r.get(k) in (None, "")]
        if gaps:
            partial.append((r, gaps))
    if partial:
        text = "; ".join(f"{r['decision_id']} lacks {', '.join(g)}" for r, g in partial)
        findings.append(make_finding("TRACE-01", [r["decision_id"] for r, _ in partial], text,
                                     any(is_high_impact(r, scope) for r, _ in partial)))

    # 5. human oversight records (100% analytics: cheap, so test the whole population)
    acted = [r for r in population if (r.get("human_review") or {}).get("action") in ("overridden", "edited")]
    no_reason = [r for r in acted if not str(r["human_review"].get("reason") or "").strip()]
    no_reviewer = [r for r in population if r.get("human_review") and not r["human_review"].get("reviewer")]
    if no_reason:
        findings.append(make_finding("OVR-01", [r["decision_id"] for r in no_reason],
                                     f"{len(no_reason)} of {len(acted)} overrides/edits have no reason",
                                     any(is_high_impact(r, scope) for r in no_reason)))
    if no_reviewer:
        findings.append(make_finding("OVR-02", [r["decision_id"] for r in no_reviewer],
                                     f"{len(no_reviewer)} human action(s) with no named reviewer",
                                     any(is_high_impact(r, scope) for r in no_reviewer)))
    unreviewed = [r for r in population
                  if (r.get("output") or {}).get("decision") in HIGH_IMPACT_DECISIONS
                  and (r.get("input") or {}).get("amount_inr", 0) > scope["human_review_above_inr"]
                  and not r.get("human_review")]
    if unreviewed:
        findings.append(make_finding("OVR-03", [r["decision_id"] for r in unreviewed],
                                     f"{len(unreviewed)} refund approval(s) above INR {scope['human_review_above_inr']} released with no review"))

    # 6. retention
    system = next(s for s in registry["systems"] if s["system_id"] == scope["system_id"])
    if system["log_retention_days"] < scope["min_log_retention_days"]:
        findings.append(make_finding("RET-01", [], f"{system['system_id']} keeps decision logs {system['log_retention_days']} days; minimum is {scope['min_log_retention_days']}"))

    # 7-8. sample and reperform
    random_ids = random_sample(population, n_random, seed)
    risk_ids = risk_based_sample(population, n_risk, scope, registry, seed)
    targets = sorted(r["decision_id"] for r in population) if full else sorted(set(random_ids) | set(risk_ids))
    by_id = {r["decision_id"]: r for r in population}
    reperformed = [reperform(by_id[d]) for d in targets]
    mism = [p for p in reperformed if p.status == "MISMATCH"]
    if mism:
        text = "; ".join(f"{p.decision_id} logged {p.logged}, reperformed {p.recomputed} ({p.why})" for p in mism)
        findings.append(make_finding("REP-01", [p.decision_id for p in mism], text,
                                     any(is_high_impact(by_id[p.decision_id], scope) for p in mism)))

    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.check))
    for i, f in enumerate(findings, 1):
        f.id = f"F-{i:02d}"
    return AuditResult(population, excluded, random_ids, risk_ids, reperformed, findings)


# --------------------------------------------------------------------------- baseline and retest
def naive_audit(records, extract_size=10) -> dict:
    """What 'we sent the auditor an extract' looks like: first N records, fields filled in -> pass."""
    extract = records[:extract_size]
    filled = all(r.get("output") and r.get("model_version") for r in extract)
    reviewed = sum(1 for r in extract if r.get("human_review"))
    return {"extract": [r.get("decision_id") for r in extract], "fields_filled": filled,
            "with_human_review": reviewed, "conclusion": "NO EXCEPTIONS" if filled else "EXCEPTIONS"}


def retest(previous, rerun) -> dict:
    """Close a finding only if the re-run no longer reproduces its check. {finding_id: status}."""
    if not rerun.population:
        return {f.id: "CANNOT_CLOSE (no operating evidence after the fix)" for f in previous.findings}
    still = rerun.checks()
    return {f.id: ("OPEN (reproduced on retest)" if f.check in still else "CLOSED (retest passed)")
            for f in previous.findings}


def fixed_copy(registry, scope):
    """The two quick fixes management reports as 'done': registry fields and retention."""
    reg = copy.deepcopy(registry)
    for m in reg["models"]:
        if m["status"] == "candidate":
            m["model_card"] = m.get("model_card") or f"MC-SUP-{m['version']}"
            m["approved_by"] = m.get("approved_by") or "AI Governance Board"
            m["rollback_to"] = m.get("rollback_to") or "1.3.0"
    for s in reg["systems"]:
        s["log_retention_days"] = max(s["log_retention_days"], scope["min_log_retention_days"])
    return reg


# --------------------------------------------------------------------------- output
def print_summary(res, scope):
    print(f"Audit of {scope['system_id']} decisions {scope['period_start']}..{scope['period_end']}. FAKE data.")
    print(f"population={len(res.population)} excluded (outside period)={res.excluded}")
    label = f"random sample (seed {scope['sampling']['seed']})"
    print(f"{label:<26}: {', '.join(res.random_ids)}")
    print(f"{'risk-based sample':<26}: {', '.join(res.risk_ids)}")
    counts = Counter(p.status for p in res.reperformed)
    scope_note = " (100% of the population)" if len(res.reperformed) == len(res.population) else " (union of both samples)"
    print(f"reperformed {len(res.reperformed)}{scope_note}: " + ", ".join(f"{k}={counts[k]}" for k in sorted(counts)))
    mism = {p.decision_id for p in res.reperformed if p.status == "MISMATCH"}
    print(f"  mismatches: {sorted(mism)}; in the random sample: {sorted(mism & set(res.random_ids))}; "
          f"in the risk-based sample: {sorted(mism & set(res.risk_ids))}")
    print()
    print("Findings:")
    for f in res.findings:
        print(f"  {f.id} {f.severity:<8} {f.check:<8} {f.title}")
        print(f"         condition: {f.condition}")
    print(f"by severity: {dict(Counter(f.severity for f in res.findings))}")


def print_finding(f):
    print(f"{f.id} [{f.severity}] {f.check}: {f.title}")
    print(f"  decisions : {', '.join(f.decision_ids) or '-'}")
    print(f"  condition : {f.condition}")
    print(f"  criteria  : {f.criteria}")
    print(f"  root cause: {f.cause}")
    print(f"  effect    : {f.effect}")
    print(f"  action    : {f.action}")
    print(f"  closure   : retest after the fix; status {f.status}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int)
    ap.add_argument("--random", type=int, dest="n_random")
    ap.add_argument("--risk", type=int, dest="n_risk")
    ap.add_argument("--full", action="store_true", help="reperform every decision, not a sample")
    ap.add_argument("--naive", action="store_true", help="show the extract-based baseline audit")
    ap.add_argument("--finding", help="print one finding in full, e.g. F-03")
    ap.add_argument("--retest", action="store_true", help="apply the reported quick fixes and retest")
    args = ap.parse_args(argv)

    records, registry, scope = load_all()
    if args.naive:
        print(json.dumps(naive_audit(records), indent=2))
        return 0
    res = audit(records, registry, scope, args.seed, args.n_random, args.n_risk, args.full)
    if args.seed is not None:
        scope = dict(scope, sampling=dict(scope["sampling"], seed=args.seed))
    if args.finding:
        f = next((x for x in res.findings if x.id == args.finding), None)
        if f is None:
            print(f"no finding {args.finding}")
            return 1
        print_finding(f)
        return 0
    print_summary(res, scope)
    if args.retest:
        rerun = audit(records, fixed_copy(registry, scope), scope, args.seed, args.n_random, args.n_risk, args.full)
        print()
        print("Retest after the reported fixes (registry fields, retention):")
        for fid, st in retest(res, rerun).items():
            print(f"  {fid} {st}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
