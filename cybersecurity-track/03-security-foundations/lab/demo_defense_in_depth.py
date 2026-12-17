"""Demo: test 40 defense-in-depth controls on a fake estate, then walk an attack chain.

Run from the repo root:
    .venv/Scripts/python cybersecurity-track/03-security-foundations/lab/demo_defense_in_depth.py
"""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import defense_in_depth as did  # noqa: E402

estate = did.load_estate()
results = did.run_controls(estate)

print(f"=== (a) CONTROL TESTS: {estate['company']} ({estate['domain']}), as of {estate['as_of']} ===")
print(did.format_results(results))
counts = {s: sum(r.status == s for r in results.values()) for s in (did.PASS, did.PARTIAL, did.FAIL)}
print(f"totals: {counts}")

print("\n=== (b) THE FIVE DEFENSE-CHECK QUESTIONS ===")
print(did.format_scorecard(did.scorecard(results)))

print("\n=== (c) ATTACK CHAIN against the current estate ===")
print(did.format_chain(did.simulate(results)))

print("\n=== (d) REMOVE ONE WHOLE LAYER AT A TIME ===")
for layer in did.LAYERS:
    rep = did.simulate(results, did.layer_controls(layer))
    state = f"STOPPED at step {rep.stopped_at}" if rep.stopped else "NOT STOPPED"
    print(f"without {layer:12} -> {state:20} still blocking: {', '.join(rep.stopping_layers)}")

print("\n=== (e) CORRELATED FAILURE: one shared dependency ===")
need = did.must_defeat(results)
print(f"controls the attacker must defeat to pass every step: {len(need)} -> {', '.join(need)}")
for dep, ids, layers in did.dependency_report(estate, results):
    print(f"  {dep:32} {len(ids):2} of them, spanning {len(layers)} layers ({', '.join(layers)})")
print("\n--- corp-tenant fails (bad policy rollout, or a stolen standing Global Admin)")
print(did.format_chain(did.simulate(results, did.dependency_controls(estate, "corp-tenant"))))
print("\n--- corp-tenant AND the backup account fail together")
rep = did.simulate(results, did.dependency_controls(estate, "corp-tenant", "aws-backup-account-444455556666"))
print(f"verdict: {'STOPPED' if rep.stopped else 'NOT STOPPED'}; impact: {rep.recovery}")

print("\n=== (f) CONTROL DRIFT: configured but not proven ===")
for r in results.values():
    if r.drift:
        print(f"{r.id} {r.name:22} config={r.config_status} -> {r.status}: {r.drift}")
e2 = did.load_estate()
e2["control_tests"]["E7"] = {"date": e2["as_of"], "result": "pass", "how": "port scan from a peer workstation"}
print(f"after re-testing E7 today: {did.run_controls(e2)['E7'].status}")
print(f"E7 holding at step 6 before re-test? {'E7' in did.simulate(results).outcomes[5].holding}; "
      f"after? {'E7' in did.simulate(did.run_controls(e2)).outcomes[5].holding}")

print("\n=== (g) FIX THE GAPS AND ADD ONE INDEPENDENT CONTROL ===")
fixed = did.fixed_estate(estate)
fixed_results = did.run_controls(fixed)
print("scorecard after fixes: " + ", ".join(f"{s.layer}={s.answer}" for s in did.scorecard(fixed_results)))
rep = did.simulate(fixed_results, did.dependency_controls(fixed, "corp-tenant"))
print(f"egress fixed but still managed in the tenant; tenant fails -> {'STOPPED' if rep.stopped else 'NOT STOPPED'}")
fixed["dependencies"]["corp-tenant"].remove("N5")
fixed["dependencies"]["perimeter-firewall"] = ["N5"]
rep = did.simulate(fixed_results, did.dependency_controls(fixed, "corp-tenant"))
blocked = [o.step.n for o in rep.outcomes if o.holding]
print(f"egress moved to a separately managed perimeter firewall; tenant fails -> "
      f"{'STOPPED' if rep.stopped else 'NOT STOPPED'} at step {rep.stopped_at} (blocked steps {blocked}); impact: {rep.recovery}")
