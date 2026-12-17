"""Enterprise AI security audit toolkit (lesson 06): audit -> risk register -> roadmap -> self-assessment.

The organisation is FICTIONAL: "ExampleFin", a mid-size Indian fintech (digital lending and
UPI payments) with five AI systems. Everything is offline and deterministic.

Pipeline:

    1. inventory      list the AI systems and give each a simple risk tier
    2. compliance     evaluate sample controls (CERT-In, DPDP, NIST AI RMF) against the evidence
    3. OWASP results  turn the auditor's OWASP LLM Top 10 (2026) test results into checks
    4. risk register  every failed check becomes a risk: likelihood x impact, severity, business impact
    5. roadmap        actions bucketed into 30 / 90 / 180 days by effort and risk reduction,
                      ordered by cost-benefit ratio (risk points removed per INR lakh)
    6. self-check     the capstone rubric (30/25/20/15/10) scored from auto evidence + your answers

The controls in ``fixtures/examplefin_controls.json`` are SAMPLE paraphrases written for
teaching. They are not legal text: verify every requirement at the source before a real audit.

This module uses only the standard library and imports nothing from sibling files.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def load_estate() -> dict[str, Any]:
    return load_fixture("examplefin_estate.json")


def load_catalog() -> dict[str, Any]:
    return load_fixture("examplefin_controls.json")


def load_actions() -> list[dict[str, Any]]:
    return load_fixture("examplefin_actions.json")["actions"]


def load_answers() -> dict[str, bool]:
    return load_fixture("self_assessment.json")["answers"]


# ---------------------------------------------------------------------------
# 1. AI inventory
# ---------------------------------------------------------------------------

def risk_tier(system: dict[str, Any]) -> str:
    """A deliberately simple tier: decisions about people, or customer-facing with personal data, are high."""
    if system.get("decision_impact") == "high":
        return "high"
    if system.get("customer_facing") and system.get("personal_data"):
        return "high"
    if system.get("personal_data") or system.get("customer_facing"):
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# 2. Compliance checker
# ---------------------------------------------------------------------------

def get_field(obj: dict[str, Any], path: str) -> Any:
    """Read a dotted path such as ``incident.last_drill_report_hours``; missing -> None."""
    cur: Any = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def check(cond: dict[str, Any], obj: dict[str, Any]) -> bool:
    """Evaluate one condition. Missing evidence fails: "no evidence" is a finding, not a pass."""
    actual = get_field(obj, cond["field"])
    op = cond["op"]
    if op == "present":
        return actual is not None
    if actual is None:
        return False
    expected = cond["value"]
    if op == "==":
        return actual == expected
    if op == ">=":
        return actual >= expected
    if op == "<=":
        return actual <= expected
    if op == "in":
        return actual in expected
    raise ValueError(f"unknown operator {op!r}")


@dataclass(frozen=True)
class CheckResult:
    control_id: str
    framework: str
    title: str
    target: str          # "ORG" or a system id
    passed: bool
    evidence: str        # the observed values, so a reviewer can re-check the verdict


def _evidence(conds: list[dict[str, Any]], obj: dict[str, Any]) -> str:
    return ", ".join(f"{c['field']}={get_field(obj, c['field'])!r}" for c in conds)


def run_compliance(estate: dict[str, Any], catalog: dict[str, Any]) -> list[CheckResult]:
    results: list[CheckResult] = []
    for c in catalog["controls"]:
        if c["scope"] == "org":
            targets = [("ORG", estate["organisation"])]
        else:
            targets = [(s["id"], s) for s in estate["systems"]
                       if all(check(a, s) for a in c.get("applies_if", []))]
        for target, obj in targets:
            passed = all(check(cond, obj) for cond in c["conditions"])
            results.append(CheckResult(c["id"], c["framework"], c["title"], target, passed,
                                       _evidence(c["conditions"], obj)))
    return results


def run_owasp(estate: dict[str, Any], catalog: dict[str, Any]) -> tuple[list[CheckResult], list[tuple[str, str]]]:
    """OWASP LLM Top 10 (2026) results per GenAI system -> checks, plus (system, risk) coverage gaps."""
    names = catalog["owasp_llm_2026"]
    results: list[CheckResult] = []
    gaps: list[tuple[str, str]] = []
    for s in estate["systems"]:
        if s.get("type") != "genai":
            continue
        tested = s.get("owasp_llm_2026", {})
        for rid in sorted(names):
            outcome = tested.get(rid, "not_tested")
            if outcome == "not_tested":
                gaps.append((s["id"], rid))
                continue
            results.append(CheckResult(f"{rid}:2026", "OWASP LLM 2026", names[rid]["name"], s["id"],
                                       outcome == "pass", f"auditor test result={outcome!r}"))
    return results, gaps


def readiness_by_framework(results: list[CheckResult]) -> dict[str, tuple[int, int]]:
    """framework -> (passed, total)."""
    out: dict[str, tuple[int, int]] = {}
    for r in results:
        p, t = out.get(r.framework, (0, 0))
        out[r.framework] = (p + int(r.passed), t + 1)
    return out


# ---------------------------------------------------------------------------
# 3. Risk register
# ---------------------------------------------------------------------------

def severity(score: int) -> str:
    if score >= 20:
        return "Critical"
    if score >= 12:
        return "High"
    if score >= 6:
        return "Medium"
    return "Low"


@dataclass(frozen=True)
class Risk:
    id: str
    control_id: str
    framework: str
    target: str
    title: str
    likelihood: int
    impact: int
    score: int
    severity: str
    business_impact: str
    evidence: str


def _control_meta(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    meta = {c["id"]: c for c in catalog["controls"]}
    for rid, m in catalog["owasp_llm_2026"].items():
        meta[f"{rid}:2026"] = m
    return meta


def build_risk_register(results: list[CheckResult], estate: dict[str, Any],
                        catalog: dict[str, Any]) -> list[Risk]:
    """Each failed check becomes one risk.

    Base likelihood and impact come from the control. Context adjusts them (capped at 5):
    a customer-facing system is easier to reach (+1 likelihood); a system that makes
    high-impact decisions about people hurts more when it fails (+1 impact).
    """
    systems = {s["id"]: s for s in estate["systems"]}
    meta = _control_meta(catalog)
    rows = []
    for r in results:
        if r.passed:
            continue
        m = meta[r.control_id]
        lik, imp = m["likelihood"], m["impact"]
        s = systems.get(r.target)
        if s is not None:
            lik += 1 if s.get("customer_facing") else 0
            imp += 1 if s.get("decision_impact") == "high" else 0
        lik, imp = min(lik, 5), min(imp, 5)
        rows.append((r, lik, imp, lik * imp, m["business_impact"]))
    rows.sort(key=lambda x: (-x[3], x[0].control_id, x[0].target))
    return [Risk(f"R-{i:02d}", r.control_id, r.framework, r.target, r.title, lik, imp, score,
                 severity(score), bi, r.evidence)
            for i, (r, lik, imp, score, bi) in enumerate(rows, start=1)]


# ---------------------------------------------------------------------------
# 4. Roadmap generator
# ---------------------------------------------------------------------------

QUICK_WIN_WEEKS = 2       # <= 2 person-weeks: do it in the first 30 days
CORE_WEEKS = 8            # <= 8 person-weeks: 90 days
CRITICAL_STRETCH = 12     # an action closing a Critical risk is pulled into 90 days up to this effort
LABELS = {30: "quick win", 90: "core fix", 180: "strategic investment"}


@dataclass(frozen=True)
class PlannedAction:
    id: str
    title: str
    kind: str
    owner: str
    effort_weeks: float
    cost_inr_lakh: float
    closes: tuple[str, ...]       # risk ids
    risk_reduction: int           # sum of closed risk scores
    ratio: float                  # risk points removed per INR lakh
    bucket: int                   # 30, 90 or 180 days
    label: str
    closes_critical: bool
    needs_interim_control: bool   # closes a Critical risk but lands at 180 days


def bucket_for(effort_weeks: float, closes_critical: bool) -> int:
    if effort_weeks <= QUICK_WIN_WEEKS:
        return 30
    if effort_weeks <= CORE_WEEKS or (closes_critical and effort_weeks <= CRITICAL_STRETCH):
        return 90
    return 180


def plan_roadmap(register: list[Risk], actions: list[dict[str, Any]]) -> list[PlannedAction]:
    """Keep actions that close at least one open risk; bucket them; order by cost-benefit in each bucket."""
    plan = []
    for a in actions:
        closed = [r for r in register if r.control_id in a["closes"]]
        if not closed:
            continue
        reduction = sum(r.score for r in closed)
        crit = any(r.severity == "Critical" for r in closed)
        bucket = bucket_for(a["effort_weeks"], crit)
        plan.append(PlannedAction(
            a["id"], a["title"], a["kind"], a["owner"], a["effort_weeks"], a["cost_inr_lakh"],
            tuple(r.id for r in closed), reduction, round(reduction / a["cost_inr_lakh"], 2),
            bucket, LABELS[bucket], crit, crit and bucket == 180))
    plan.sort(key=lambda p: (p.bucket, -p.ratio, p.id))
    return plan


def uncovered_risks(register: list[Risk], plan: list[PlannedAction]) -> list[Risk]:
    covered = {rid for p in plan for rid in p.closes}
    return [r for r in register if r.id not in covered]


# ---------------------------------------------------------------------------
# 5. Self-assessment against the capstone rubric
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Criterion:
    name: str
    weight: int
    items: tuple[tuple[str, str, bool], ...]   # (item id, text, auto-checked?)


RUBRIC: tuple[Criterion, ...] = (
    Criterion("Technical depth", 30, (
        ("T1", "every in-scope system has a threat model", False),
        ("T2", "every GenAI system tested against all ten OWASP LLM 2026 risks", True),
        ("T3", "every finding cites a framework control id", True),
        ("T4", "every finding has a severity and a business impact", True),
    )),
    Criterion("Practical application", 25, (
        ("P1", "evidence came from tools and scripts, not only interviews", False),
        ("P2", "an AI tool was demonstrated live in the audit, with a human check", False),
        ("P3", "compliance checks are repeatable (fixture + script)", True),
        ("P4", "OWASP test cases are saved and reproducible", False),
    )),
    Criterion("Strategic thinking", 20, (
        ("S1", "roadmap has 30, 90 and 180-day buckets, none empty", True),
        ("S2", "every action has a cost and a cost-benefit ratio", True),
        ("S3", "every Critical risk is fixed within 90 days or has an interim control", True),
        ("S4", "governance changes cover policy, team structure and training", False),
    )),
    Criterion("Communication", 15, (
        ("C1", "one-page executive summary a CISO can act on", False),
        ("C2", "15-minute deck rehearsed and timed", False),
        ("C3", "each top risk stated in business terms (money, customers, regulator)", False),
        ("C4", "appendix links each finding to its evidence", False),
    )),
    Criterion("Viva performance", 10, (
        ("V1", "answered the likely questions aloud, under time", False),
        ("V2", "can defend every severity rating with evidence", False),
        ("V3", "has a calm answer for 'this finding is wrong'", False),
        ("V4", "can say what was out of scope and why", False),
    )),
)


def auto_evidence(results: list[CheckResult], gaps: list[tuple[str, str]],
                  register: list[Risk], plan: list[PlannedAction]) -> dict[str, bool]:
    buckets = {p.bucket for p in plan}
    crit_ok = all(
        any(r.id in p.closes and (p.bucket <= 90 or p.needs_interim_control) for p in plan)
        for r in register if r.severity == "Critical")
    return {
        "T2": not gaps,
        "T3": all(r.control_id for r in register),
        "T4": all(r.severity and r.business_impact for r in register),
        "P3": len(results) > 0,
        "S1": buckets >= {30, 90, 180},
        "S2": all(p.cost_inr_lakh > 0 and p.ratio > 0 for p in plan),
        "S3": crit_ok,
    }


def score_rubric(answers: dict[str, bool]) -> dict[str, float]:
    """Each criterion earns weight x (items met / items). Returns per-criterion scores and 'Total'."""
    out: dict[str, float] = {}
    for c in RUBRIC:
        met = sum(1 for item_id, _, _ in c.items if answers.get(item_id, False))
        out[c.name] = round(c.weight * met / len(c.items), 2)
    out["Total"] = round(sum(out[c.name] for c in RUBRIC), 2)
    return out


def merge_answers(manual: dict[str, bool], auto: dict[str, bool]) -> dict[str, bool]:
    """Auto-checked items always come from the audit, never from self-reporting."""
    auto_ids = {i for c in RUBRIC for i, _, is_auto in c.items if is_auto}
    merged = {k: v for k, v in manual.items() if k not in auto_ids}
    merged.update({k: v for k, v in auto.items() if k in auto_ids})
    return merged


def open_items(answers: dict[str, bool]) -> list[tuple[str, str, str]]:
    return [(c.name, i, text) for c in RUBRIC for i, text, _ in c.items if not answers.get(i, False)]


# ---------------------------------------------------------------------------
# One call for the demo and tests
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Audit:
    estate: dict[str, Any]
    results: list[CheckResult]
    gaps: list[tuple[str, str]]
    register: list[Risk]
    plan: list[PlannedAction]
    answers: dict[str, bool]
    scores: dict[str, float]


def run_audit(estate: dict[str, Any] | None = None, catalog: dict[str, Any] | None = None,
              actions: list[dict[str, Any]] | None = None,
              manual_answers: dict[str, bool] | None = None) -> Audit:
    estate = estate if estate is not None else load_estate()
    catalog = catalog if catalog is not None else load_catalog()
    actions = actions if actions is not None else load_actions()
    manual_answers = manual_answers if manual_answers is not None else load_answers()
    compliance = run_compliance(estate, catalog)
    owasp, gaps = run_owasp(estate, catalog)
    results = compliance + owasp
    register = build_risk_register(results, estate, catalog)
    plan = plan_roadmap(register, actions)
    answers = merge_answers(manual_answers, auto_evidence(results, gaps, register, plan))
    return Audit(estate, results, gaps, register, plan, answers, score_rubric(answers))
