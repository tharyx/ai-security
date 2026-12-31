"""Demo: price twelve guardrail controls for three fake workloads, then check fallback parity.

Run from the repo root:
    .venv/Scripts/python guardrails/labs/guardrail-budget/demo.py
"""

import copy

from aisec_lab import load_lab_module

B = load_lab_module(__file__, "guardrail_budget")
WL = B.FIXTURES / "workloads"


def main() -> None:
    catalog = B.load_controls()
    print("== 1. Control catalog ==")
    print(f"{len(catalog['controls'])} controls, problems: {len(B.validate_controls(catalog))}")

    print("\n== 2. Pick the cheapest set that meets the target, per workload ==")
    for name in ("internal-it-faq", "support-reply-assistant", "refund-agent"):
        wl = B.load_workload(WL / f"{name}.json")
        ch = B.choose(wl, catalog)
        p = ch.plan
        verdict = "feasible" if ch.feasible else "NOT feasible (" + ", ".join(ch.binding) + ")"
        print(f"{name}: {verdict}")
        print(f"  risk {ch.baseline} -> {p.residual} (target {wl['risk_target']}), INR {p.cost_inr:,}/month, "
              f"+{p.latency_ms} ms, false blocks {p.false_block:.2%}")
        print(f"  controls: {', '.join(p.controls)}")

    print("\n== 3. Why the support assistant uses citations, not an LLM grounding judge ==")
    wl = B.load_workload(WL / "support-reply-assistant.json")
    ch = B.choose(wl, catalog)
    for r in B.add_one(ch.plan, wl, catalog):
        if r["control"] == "grounding":
            print(f"  + grounding: costs INR {r['costs_inr']:,}, cuts risk {r['risk_cut']}, breaks {', '.join(r['breaks'])}")
    print(f"  false-block budget {wl['budgets']['false_block_rate']:.0%}; with grounding the set would block "
          f"{B.evaluate(set(ch.plan.controls) | {'grounding'}, wl, B.controls_by_id(catalog)).false_block:.2%}")

    print("\n== 4. The refund agent cannot buy its way to the target: cut exposure instead ==")
    wl = B.load_workload(WL / "refund-agent.json")
    lower = copy.deepcopy(wl)
    lower["exposure"]["unsafe_action"] = 5  # lower refund cap; refunds only to the original payment method
    lower["exposure"]["wrong_answer"] = 3  # refund decisions use fixed reply templates, not free text
    lower["actions_per_month"] = 2000  # tiny refunds approved by a deterministic rule, not a person
    ch = B.choose(lower, catalog)
    print(f"  unsafe_action 10 -> 5, wrong_answer 6 -> 3, human approvals 4,000 -> 2,000/month: "
          f"{'feasible' if ch.feasible else 'still not feasible'}")
    print(f"  risk {ch.plan.residual}, INR {ch.plan.cost_inr:,}/month, controls: {', '.join(ch.plan.controls)}")

    print("\n== 5. Fallback parity check ==")
    cfg = B.load_json(B.ROUTES_PATH)
    findings = B.check_all_routes(cfg)
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print(f"  {len(findings)} findings: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items(),
                                                                                key=lambda kv: B.SEVERITY_ORDER[kv[0]])))
    print(B.format_findings(findings))

    print("\n== 6. Fix the refund agent's fallback chain and re-check ==")
    fixed = copy.deepcopy(cfg)
    app = next(a for a in fixed["apps"] if a["app"] == "refund-agent")
    cheap = app["fallbacks"][0]
    cheap["guardrails"] = dict(app["primary"]["guardrails"])  # same guardrails, same modes
    cheap["eval_pass_rate"] = 0.93  # re-tuned prompt, re-run on the app's eval suite
    app["fallbacks"] = [cheap, {"name": "safe-answer", "kind": "safe_answer", "last_tested": "2026-12-20",
                                "message": "Refunds are paused. A person will contact you."}]
    left = B.check_fallback_parity(app, fixed)
    print(f"  findings after the fix: {len(left)}")
    print(B.format_findings(left))


if __name__ == "__main__":
    main()
