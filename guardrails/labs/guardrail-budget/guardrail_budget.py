"""Guardrail budget: pick the cheapest set of controls that meets a risk target inside the
latency, cost and false-block budgets, show the trade-off, and check fallback-route parity.

Run from the repo root:
    .venv/Scripts/python guardrails/labs/guardrail-budget/guardrail_budget.py guardrails/labs/guardrail-budget/fixtures/workloads/refund-agent.json
    .venv/Scripts/python guardrails/labs/guardrail-budget/guardrail_budget.py --parity

Everything is offline and deterministic. Every number in the fixtures is FAKE and illustrative:
the point is the method (measure, budget, trade off, check parity), not the values.

The risk model is deliberately simple:
    residual = sum over risks of exposure[risk] * product over chosen controls of (1 - reduces[risk])
A control only counts if the workload has what it needs (no RAG -> grounding does nothing).
"""

import argparse
import itertools
import json
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
CONTROLS_PATH = FIXTURES / "controls.json"
ROUTES_PATH = FIXTURES / "routes.json"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ------------------------------------------------------------------ loading
def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_controls(path=CONTROLS_PATH):
    return load_json(path)


def load_workload(path):
    return load_json(path)


def controls_by_id(catalog):
    return {c["id"]: c for c in catalog["controls"]}


def validate_controls(catalog):
    """Return a list of problems in the control catalog (empty = valid)."""
    problems = []
    ids = [c["id"] for c in catalog["controls"]]
    if len(ids) != len(set(ids)):
        problems.append("duplicate control ids")
    risks = set(catalog["risks"])
    for c in catalog["controls"]:
        for risk, value in c["reduces"].items():
            if risk not in risks:
                problems.append(f"{c['id']}: unknown risk {risk}")
            if not 0 < value < 1:
                problems.append(f"{c['id']}: reduction for {risk} must be between 0 and 1")
        for dep in c["requires"]:
            if dep not in ids:
                problems.append(f"{c['id']}: requires unknown control {dep}")
        if not 0 <= c["false_block_rate"] < 1:
            problems.append(f"{c['id']}: false_block_rate out of range")
        if not c["inline"] and c["latency_ms"]:
            problems.append(f"{c['id']}: an offline control cannot add request latency")
    return problems


# ------------------------------------------------------------------ the cost and risk model
def applicable(control, workload):
    """A control applies only if the workload has every feature it needs."""
    return all(f in workload["features"] for f in control["needs"])


def monthly_cost(control, workload):
    """Fixed + per-request + people. Human approval scales with the number of actions."""
    staff = control["staff_hours"]
    staff += workload.get("actions_per_month", 0) * control.get("minutes_per_action", 0) / 60
    per_request = control["per_1k_inr"] * workload["requests_per_month"] / 1000
    return round(control["fixed_inr"] + per_request + staff * workload["staff_hour_inr"])


def residual_risk(chosen, workload, by_id):
    total = 0.0
    for risk, exposure in workload["exposure"].items():
        left = float(exposure)
        for cid in chosen:
            c = by_id[cid]
            if applicable(c, workload):
                left *= 1 - c["reduces"].get(risk, 0.0)
        total += left
    return round(total, 2)


def residual_by_risk(chosen, workload, by_id):
    out = {}
    for risk, exposure in workload["exposure"].items():
        left = float(exposure)
        for cid in chosen:
            if applicable(by_id[cid], workload):
                left *= 1 - by_id[cid]["reduces"].get(risk, 0.0)
        out[risk] = round(left, 2)
    return out


def added_latency(chosen, by_id):
    """Inline checks run in sequence on the request path in this model (worst case)."""
    return sum(by_id[c]["latency_ms"] for c in chosen if by_id[c]["inline"])


def false_block_rate(chosen, by_id):
    """Chance that a benign request is blocked by at least one control."""
    passes = 1.0
    for c in chosen:
        passes *= 1 - by_id[c]["false_block_rate"]
    return round(1 - passes, 4)


@dataclass
class Plan:
    controls: tuple
    cost_inr: int
    latency_ms: int
    false_block: float
    residual: float

    def meets(self, workload):
        b = workload["budgets"]
        return (self.latency_ms <= b["latency_ms"] and self.cost_inr <= b["monthly_inr"]
                and self.false_block <= b["false_block_rate"] and self.residual <= workload["risk_target"])


def evaluate(chosen, workload, by_id):
    chosen = tuple(sorted(chosen))
    return Plan(chosen, sum(monthly_cost(by_id[c], workload) for c in chosen), added_latency(chosen, by_id),
                false_block_rate(chosen, by_id), residual_risk(chosen, workload, by_id))


def dependencies_ok(chosen, by_id):
    return all(dep in chosen for c in chosen for dep in by_id[c]["requires"])


def candidate_plans(workload, catalog):
    """Every valid combination: must-haves in, dependencies satisfied, only applicable controls."""
    by_id = controls_by_id(catalog)
    must = set(workload.get("must_have", []))
    unknown = must - set(by_id)
    if unknown:
        raise ValueError(f"must_have names unknown controls: {sorted(unknown)}")
    not_applicable = [m for m in must if not applicable(by_id[m], workload)]
    if not_applicable:
        raise ValueError(f"must_have controls do not apply to this workload: {sorted(not_applicable)}")
    optional = [c["id"] for c in catalog["controls"] if applicable(c, workload) and c["id"] not in must]
    plans = []
    for n in range(len(optional) + 1):
        for combo in itertools.combinations(optional, n):
            chosen = must | set(combo)
            if dependencies_ok(chosen, by_id):
                plans.append(evaluate(chosen, workload, by_id))
    return plans


def _rank(plan):
    return (plan.cost_inr, plan.residual, len(plan.controls), plan.controls)


@dataclass
class Choice:
    workload: str
    feasible: bool
    plan: Plan
    baseline: float
    not_applicable: list
    binding: list = field(default_factory=list)


def choose(workload, catalog):
    """Cheapest plan that meets every budget and the risk target.
    If none does, return the lowest-risk plan that fits the budgets and name the binding constraints."""
    by_id = controls_by_id(catalog)
    plans = candidate_plans(workload, catalog)
    baseline = residual_risk((), workload, by_id)
    na = sorted(c["id"] for c in catalog["controls"] if not applicable(c, workload))
    ok = [p for p in plans if p.meets(workload)]
    if ok:
        return Choice(workload["id"], True, min(ok, key=_rank), baseline, na)
    b = workload["budgets"]
    in_budget = [p for p in plans if p.latency_ms <= b["latency_ms"] and p.cost_inr <= b["monthly_inr"]
                 and p.false_block <= b["false_block_rate"]]
    pool = in_budget or plans
    best = min(pool, key=lambda p: (p.residual, p.cost_inr, p.controls))
    return Choice(workload["id"], False, best, baseline, na, binding_constraints(workload, plans))


def binding_constraints(workload, plans):
    """Which single budget, if lifted, would let the risk target be met?"""
    b = workload["budgets"]
    checks = {
        "latency_ms": lambda p: p.latency_ms <= b["latency_ms"],
        "monthly_inr": lambda p: p.cost_inr <= b["monthly_inr"],
        "false_block_rate": lambda p: p.false_block <= b["false_block_rate"],
    }
    out = []
    for name in checks:
        others = [f for k, f in checks.items() if k != name]
        if any(p.residual <= workload["risk_target"] and all(f(p) for f in others) for p in plans):
            out.append(name)
    if not out:
        out.append("risk_target (no combination reaches it even with one budget lifted)")
    return out


def frontier(workload, catalog):
    """Pareto frontier of cost vs residual risk among plans inside the latency and false-block budgets."""
    b = workload["budgets"]
    plans = [p for p in candidate_plans(workload, catalog)
             if p.latency_ms <= b["latency_ms"] and p.false_block <= b["false_block_rate"]]
    plans.sort(key=lambda p: (p.cost_inr, p.residual, p.controls))
    out, best = [], None
    for p in plans:
        if best is None or p.residual < best:
            out.append(p)
            best = p.residual
    return out


def drop_one(plan, workload, catalog):
    """For each chosen control: what you save and what risk comes back if you remove it."""
    by_id = controls_by_id(catalog)
    must = set(workload.get("must_have", []))
    rows = []
    for cid in plan.controls:
        rest = tuple(c for c in plan.controls if c != cid)
        if cid in must:
            reason = "must-have"
        elif not dependencies_ok(rest, by_id):
            reason = "other controls depend on it"
        else:
            reason = ""
        alt = evaluate(rest, workload, by_id)
        rows.append({"control": cid, "saves_inr": plan.cost_inr - alt.cost_inr,
                     "risk_back": round(alt.residual - plan.residual, 2),
                     "latency_back_ms": plan.latency_ms - alt.latency_ms, "locked": reason})
    return rows


def add_one(plan, workload, catalog):
    """For each unchosen applicable control: what it would cost and buy, and which budget it breaks."""
    by_id = controls_by_id(catalog)
    b = workload["budgets"]
    rows = []
    for c in catalog["controls"]:
        cid = c["id"]
        if cid in plan.controls or not applicable(c, workload):
            continue
        new = set(plan.controls) | {cid} | set(c["requires"])
        alt = evaluate(new, workload, by_id)
        breaks = []
        if alt.latency_ms > b["latency_ms"]:
            breaks.append("latency")
        if alt.cost_inr > b["monthly_inr"]:
            breaks.append("cost")
        if alt.false_block > b["false_block_rate"]:
            breaks.append("false blocks")
        rows.append({"control": cid, "costs_inr": alt.cost_inr - plan.cost_inr,
                     "risk_cut": round(plan.residual - alt.residual, 2), "breaks": breaks})
    return rows


# ------------------------------------------------------------------ fallback parity
@dataclass
class Finding:
    app: str
    route: str
    code: str
    severity: str
    detail: str


def _days_between(a, b):
    return (date.fromisoformat(b) - date.fromisoformat(a)).days


def check_fallback_parity(app, cfg):
    """A fallback route must carry the same guardrails, in at least the same mode, keep data where it is
    allowed to be, pass the same evals, be tested recently, and the chain must end in a safe answer."""
    findings = []
    strength = cfg["mode_strength"]
    critical = set(cfg["critical_guardrails"])
    primary = app["primary"]
    pg = primary["guardrails"]
    fallbacks = app.get("fallbacks", [])
    name = app["app"]

    if not fallbacks or fallbacks[-1].get("kind") != "safe_answer":
        findings.append(Finding(name, "(chain)", "FB-NO-SAFE-ANSWER", "high",
                                "the fallback chain does not end in a degrade-to-safe answer"))

    for fb in fallbacks:
        route = fb["name"]
        tested = fb.get("last_tested")
        if not tested:
            findings.append(Finding(name, route, "FB-NEVER-TESTED", "high", "no failover test on record"))
        elif _days_between(tested, cfg["today"]) > cfg["max_days_since_test"]:
            findings.append(Finding(name, route, "FB-STALE-TEST", "medium",
                                    f"last failover test {tested}, more than {cfg['max_days_since_test']} days ago"))
        if fb.get("kind") == "safe_answer":
            continue  # a static answer calls no model and returns no data: nothing to guard
        if fb.get("emergency") and not fb.get("expires"):
            findings.append(Finding(name, route, "FB-EMERGENCY-NO-EXPIRY", "high",
                                    "emergency route with no expiry date or approval record"))
        fg = fb.get("guardrails", {})
        for g, mode in sorted(pg.items()):
            if g not in fg:
                sev = "critical" if g in critical else "high"
                findings.append(Finding(name, route, "FB-MISSING-GUARDRAIL", sev,
                                        f"{g} ({mode}) on the primary route is missing on this fallback"))
            elif strength[fg[g]] < strength[mode]:
                enforcing_lost = strength[mode] >= strength["redact"] > strength[fg[g]]
                findings.append(Finding(name, route, "FB-WEAKER-MODE", "high" if enforcing_lost else "medium",
                                        f"{g} is {fg[g]} here but {mode} on the primary"))
        for cls in fb.get("data_classes", []):
            allowed = app.get("residency", {}).get(cls)
            if allowed is not None and fb.get("region") not in allowed:
                findings.append(Finding(name, route, "FB-RESIDENCY", "critical",
                                        f"{cls} data may go to {fb.get('region')}, allowed only in {', '.join(allowed)}"))
        rate = fb.get("eval_pass_rate")
        if rate is None:
            findings.append(Finding(name, route, "FB-NOT-EVALUATED", "high",
                                    f"model {fb.get('model')} has no result on the app's eval suite"))
        elif rate < primary["eval_pass_rate"] - cfg["eval_tolerance"]:
            findings.append(Finding(name, route, "FB-EVAL-GAP", "high",
                                    f"eval pass rate {rate:.2f} vs primary {primary['eval_pass_rate']:.2f}"))
    findings.sort(key=lambda f: (f.app, SEVERITY_ORDER[f.severity], f.route, f.code, f.detail))
    return findings


def check_all_routes(cfg):
    out = []
    for app in cfg["apps"]:
        out.extend(check_fallback_parity(app, cfg))
    return out


# ------------------------------------------------------------------ report
def format_choice(choice, workload, catalog):
    b = workload["budgets"]
    p = choice.plan
    lines = [f"== {choice.workload} ==",
             f"budgets: latency <= {b['latency_ms']} ms, cost <= INR {b['monthly_inr']:,}/month, "
             f"false blocks <= {b['false_block_rate']:.1%}, risk target <= {workload['risk_target']}",
             f"baseline risk (no controls): {choice.baseline}",
             f"not applicable here: {', '.join(choice.not_applicable) or 'none'}",
             ("FEASIBLE: cheapest set that meets every budget and the target" if choice.feasible else
              "NOT FEASIBLE: best risk inside the budgets; binding: " + ", ".join(choice.binding)),
             f"  controls ({len(p.controls)}): {', '.join(p.controls)}",
             f"  cost INR {p.cost_inr:,}/month | latency +{p.latency_ms} ms | false blocks {p.false_block:.2%} | "
             f"residual risk {p.residual}"]
    lines.append("  drop one (what comes back if you remove it):")
    for r in drop_one(p, workload, catalog):
        lock = f"  [{r['locked']}]" if r["locked"] else ""
        lines.append(f"    - {r['control']:<15} saves INR {r['saves_inr']:>7,}  risk +{r['risk_back']:<5}{lock}")
    rows = add_one(p, workload, catalog)
    if rows:
        lines.append("  add one (why it is not in the set):")
        for r in rows:
            why = "breaks " + " and ".join(r["breaks"]) if r["breaks"] else "not needed to meet the target"
            lines.append(f"    + {r['control']:<15} costs INR {r['costs_inr']:>7,}  risk -{r['risk_cut']:<5} {why}")
    return "\n".join(lines)


def format_frontier(points, limit=8):
    lines = ["  cost vs risk frontier (inside latency and false-block budgets):"]
    step = max(1, len(points) // limit)
    shown = points[::step]
    if points and shown[-1] is not points[-1]:
        shown.append(points[-1])
    for p in shown:
        n = len(p.controls)
        lines.append(f"    INR {p.cost_inr:>9,}  risk {p.residual:>6}  {n:>2} control{'' if n == 1 else 's'}")
    return "\n".join(lines)


def format_findings(findings):
    if not findings:
        return "no parity findings"
    return "\n".join(f"  [{f.severity:<8}] {f.app} / {f.route}: {f.code}: {f.detail}" for f in findings)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("workloads", nargs="*", help="workload profile JSON files")
    ap.add_argument("--parity", action="store_true", help="check fallback-route parity in fixtures/routes.json")
    args = ap.parse_args(argv)
    catalog = load_controls()
    status = 0
    for path in args.workloads:
        wl = load_workload(path)
        ch = choose(wl, catalog)
        print(format_choice(ch, wl, catalog))
        print(format_frontier(frontier(wl, catalog)))
        status |= 0 if ch.feasible else 1
    if args.parity:
        findings = check_all_routes(load_json(ROUTES_PATH))
        print(format_findings(findings))
        status |= 1 if any(f.severity == "critical" for f in findings) else 0
    return status


if __name__ == "__main__":
    sys.exit(main())
