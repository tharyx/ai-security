"""Print a gate-health report for the fixture pipeline state."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gate_health as g  # noqa: E402

state = g.load_state(HERE / "fixtures" / "pipeline_state.json")
now = g.parse_ts(state["now"])
print(f"gate health at {state['now']}\n")

print("== last successful scan per critical/high/low service")
print(f"{'service/scanner':20} {'crit':8} {'last success':22} {'age d':>6} {'max':>4}  status")
for r in g.scanner_health(state, now):
    age = "-" if r["age_days"] is None else r["age_days"]
    print(f"{r['service'] + '/' + r['scanner']:20} {r['criticality']:8} {r['last_success']:22} {age:>6} {r['max_age_days']:>4}  {r['status']}")

print("\n== blocking-rule quality")
print(f"{'rule':28} {'mode':8} {'triaged':>7} {'FP rate':>7} {'blocked':>7} {'overrides':>9} {'override rate':>13}")
for m in g.rule_metrics(state):
    fp = "-" if m["fp_rate"] is None else m["fp_rate"]
    orr = "-" if m["override_rate"] is None else m["override_rate"]
    print(f"{m['rule']:28} {m['mode']:8} {m['triaged']:>7} {fp:>7} {m['blocked_runs']:>7} {m['overrides']:>9} {orr:>13}")

findings = g.evaluate(state)
print(f"\n== findings about the gates: {len(findings)} {g.counts(findings)}")
for f in findings:
    print(f"[{f.severity:8}] {f.code:26} {f.subject}: {f.detail}")
