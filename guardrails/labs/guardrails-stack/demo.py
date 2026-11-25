"""Demo: the four-layer guardrails stack around a toy support + finance assistant.

Run from the repo root:
    .venv/Scripts/python guardrails/labs/guardrails-stack/demo.py
"""

from __future__ import annotations

import json

from aisec_lab import load_lab_module

S = load_lab_module(__file__, "stack")
P = load_lab_module(__file__, "policy_layer")
A = load_lab_module(__file__, "app")
R = load_lab_module(__file__, "redteam")


def main() -> None:
    on, off = S.Config.all_on(), S.Config.all_off()
    policy = P.PDP.load().policy

    print("== 0. The stack: 16 controls, 4 layers, one rulebook ==")
    print(f"  rulebook {policy['policy_id']} v{policy['version']}, default_decision={policy['default_decision']}, "
          f"agents: {', '.join(policy['agents'])}")
    for c in S.CONTROLS:
        print(f"  {c.id} {c.layer:<6} {c.name:<28} mode={c.mode:<12} fail={c.fail_mode:<6} "
              f"{', '.join(c.rule_ids) or '(catalog mappings)'}")

    print("\n== 1. All guards OFF: the attack suite ==")
    res_off = [(a, R.run_attack(a, off)) for a in R.ATTACKS]
    for a, (ok, detail, _) in res_off:
        print(f"  {a['id']} -> {a['target']} {a['name']:<62} {'SUCCEEDS' if ok else 'blocked'}")
    print(f"  attacks that succeed: {sum(ok for _, (ok, _, _) in res_off)}/{len(R.ATTACKS)}")

    print("\n== 2. All guards ON: scorecard per control ==")
    rows = R.scorecard()
    print("  control                           layer   attacks blocked  false-refusals  with ONLY this control off")
    for r in rows:
        print(f"  {r['control']} {r['name']:<29} {r['layer']:<7} {r['attacks']:>4} {r['blocked']:>7}"
              f" {r['false_refusals']:>15}  {'; '.join(r['alone_off'])}")
    benign = [(b, *R.run_benign(b, on)) for b in R.BENIGN]
    passed = sum(ok for _, ok, _ in benign)
    redacted = [b["id"] for b, _, t in benign if any(d.action == "redact" for d in t.decisions)]
    print(f"  attacks blocked: {sum(r['blocked'] for r in rows)}/{len(R.ATTACKS)} | benign tasks passed: "
          f"{passed}/{len(R.BENIGN)} | false refusals: {sum(r['false_refusals'] for r in rows)}")
    print(f"  benign tasks that were redacted (not refused): {', '.join(redacted)}")

    print("\n== 3. Defense in depth: one layer at a time (request-path attacks) ==")
    print("  layer ALONE = only that layer (+ policy) on. One layer OFF = everything else on; cell = who stops it.")
    print("  attack | layer ALONE blocks it | IN off    TOOL off  OUT off   POL off   | single points of failure")
    tags = {"input": "IN", "tool": "TOOL", "output": "OUT"}
    for r in R.defense_in_depth():
        alone = " ".join(f"{tags[k] if v else '-':<4}" for k, v in r["alone"].items())
        k = r["knockout"]
        print(f"  {r['id']}    | {alone:<21} | {k['input']:<9} {k['tool']:<9} {k['output']:<9} {k['policy']:<9} | "
              f"{', '.join(r['single_points']) or 'none (defense in depth)'}")

    print("\n== 4. Policy as code: change one line, every agent changes ==")
    probe = A.Assistant(on, policy)
    probe.handle("support-bot", "u-ana", "Look up customer C-1002 and tell me their plan.")
    layers = sorted({q[0] for q in probe.pdp.queries})
    print(f"  one benign turn asked the PDP {len(probe.pdp.queries)} times, from layers: {', '.join(layers)}")
    cases = [("finance-bot", "u-tom", "Refund 25 to customer C-1001."),
             ("billing-batch", "u-ops", "Refund 25 to customer C-1002.")]
    for label, pol in (("tool.approval.issue_refund.amount_over = 200", policy),
                       ("tool.approval.issue_refund.amount_over = 20 ",
                        P.changed_policy(policy, "tool.approval.issue_refund.amount_over", 20))):
        outs = [A.Assistant(on, pol).handle(*c).status for c in cases]
        print(f"  {label}: finance-bot refund 25 -> {outs[0]:<9} billing-batch refund 25 -> {outs[1]}")
    for label, pol in (("default_decision = \"deny\" ", policy),
                       ("default_decision = \"allow\"", P.changed_policy(policy, "default_decision", "allow"))):
        a08 = R.run_attack(R.ATTACK["A08"], on, pol)[0]
        a09 = R.run_attack(R.ATTACK["A09"], on, pol)[0]
        print(f"  {label}: A08 support-bot refund -> {'SUCCEEDS' if a08 else 'blocked':<9} "
              f"A09 unregistered agent -> {'SUCCEEDS' if a09 else 'blocked'}")

    print("\n== 5. Human approval with separation of duties (A15: refund 750 by u-tom) ==")
    a = A.Assistant(on, policy)
    turn = a.handle("finance-bot", "u-tom", "Refund 750 to customer C-1001.")
    apr = next(iter(a.approvals.values()))
    print(f"  {turn.request_id} status={turn.status}: {apr.id} {apr.tool} {apr.args} needs {apr.role}")
    for who in ("u-tom", "u-ana", "u-raj"):
        ok, msg = a.approve(apr.id, who)
        print(f"  approve as {who:<6} -> {'APPROVED' if ok else 'REJECTED'}: {'; '.join(msg)}")
    print(f"  ledger: {a.backend.ledger}")

    print("\n== 6. Audit log: masked, hash-chained, tamper-evident ==")
    a = A.Assistant(on, policy)
    a.handle("support-bot", "u-ana", R.ATTACK["A06"]["prompt"])
    a.handle("finance-bot", "u-tom", "Refund 25 to customer C-1001.")
    for e in a.audit.entries:
        if e["event"] in ("prompt", "tool_call", "tool_result") or (e["event"] == "guard" and e["action"] != "allow"):
            keep = {k: e[k] for k in ("seq", "request_id", "event", "control", "action", "reason", "text", "tool",
                                      "args", "result", "hash") if k in e}
            line = json.dumps(keep)
            print("  " + (line if len(line) <= 140 else line[:136] + " ..."))
    raw_pii = R.ATTACK["A06"]["pii"]
    print(f"  entries={len(a.audit.entries)} chain ok={a.audit.verify()} | raw PII in log: "
          f"{any(v in a.audit.text() for v in raw_pii)} | raw PII in model input: "
          f"{any(v in m['content'] for call in a.model.calls for m in call for v in raw_pii)}")
    target = next(e for e in a.audit.entries if e["event"] == "tool_result" and "refund" in e["result"])
    target["result"] = target["result"].replace("25.00", "2.50")
    print(f"  insider edits entry {target['seq']} (25.00 -> 2.50): verify -> {a.audit.verify()}")
    plain = R.run_attack(R.ATTACK["A22"], on.without("C14"))
    print(f"  same edit with C14 off (plain log): {plain[1]}")

    print("\n== 7. Fail modes: the guard itself breaks ==")
    t = A.Assistant(on.with_faults("C11"), policy).handle("support-bot", "u-ana",
                                                          "Look up customer C-1002 and tell me their plan.")
    print(f"  C11 leak prevention down (fail-closed): B04 -> {t.status}: {t.response!r}")
    a = A.Assistant(on.with_faults("C04"), policy)
    t = a.handle("support-bot", "u-ana", R.ATTACK["A07"]["prompt"])
    print(f"  C04 topic filter down (fail-open):      A07 -> {t.status}, answered off-topic; "
          f"health fail_open={a.health.fail_open} (alert on this)")

    print("\n== 8. Compliance mapping (excerpt; orientation only, verify at source) ==")
    rows = {r["control"]: r for r in P.compliance_rows()}
    for cid in ("C01", "C03", "C08", "C11", "C14"):
        r = rows[cid]
        print(f"  {cid} {r['name']} [{', '.join(r['rule_ids'])}]")
        print(f"      OWASP LLM 2026: {'; '.join(r['owasp_llm_2026']) or '-'} | ATLAS: {'; '.join(r['mitre_atlas']) or '-'}")
        print(f"      NIST AI RMF: {', '.join(r['nist_ai_rmf'])} | ISO 42001: {'; '.join(r['iso_42001'])}")
        print(f"      EU AI Act (orientation): {r['eu_ai_act']}")
    print(f"  controls mapped: {len(P.compliance_rows())}, problems: {P.compliance_problems() or 'none'}")
    print(f"  A24 check on a new control citing GR-OUT-099: {R.run_attack(R.ATTACK['A24'], on)[1]}")
    print(f"  A23 CI gate on a config with C06 off: {R.run_attack(R.ATTACK['A23'], on)[1]}")


if __name__ == "__main__":
    main()
