"""Walk the variant-analysis loop on the fixtures: fix commit -> rule -> hunt -> recurrence report."""
import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import variant_hunt as v  # noqa: E402

FX = HERE / "fixtures"
TODAY = date(2026, 12, 15)
before = (FX / "fix_commit" / "before.py").read_text(encoding="utf-8")
after = (FX / "fix_commit" / "after.py").read_text(encoding="utf-8")

exact = v.derive_rule(before, after, "sqli-string-built-query", "CWE-89 SQL injection", "payments-api BUG-152 fix")
print("== 1. rule derived from the fix commit (exact)")
print(f"sinks={exact.sinks} shapes={exact.shapes} follow_variables={exact.follow_variables}")
print("self-test:", v.self_test(exact, before, after))

rule = v.generalise(exact)
print("\n== 2. generalised to the bug class")
print(f"sinks={rule.sinks} shapes={rule.shapes} follow_variables={rule.follow_variables}")
print("self-test:", v.self_test(rule, before, after))

print("\n== 3. hunt across three sibling repos")
exact_hits = v.open_findings(v.scan_repos(exact, FX / "repos"))
findings = v.scan_repos(rule, FX / "repos")
print(f"exact rule: {len(exact_hits)} open   generalised rule: {len(v.open_findings(findings))} open, "
      f"{sum(f.suppressed for f in findings)} suppressed")
for f in findings:
    state = f"SUPPRESSED ({f.reason})" if f.suppressed else "OPEN"
    extra = " via variable" if f.via_variable else ""
    note = f"  ! {f.problems[0]}" if f.problems else ""
    loc = f"{f.repo}/{f.path}:{f.line}"
    how = f"{f.sink}() {f.shape}{extra}"
    print(f"  {loc:34} {f.function:17} {how:31} {state}{note}")

print("\n== 4. recurrence by bug class (window: 365 days to", TODAY, ")")
rows = v.recurrence_report(v.load_json(FX / "history.json"), v.load_json(FX / "controls.json"), findings, TODAY)
print(v.format_report(rows))

print("\n== 5. the same rule as a Semgrep-style sketch (test it with `semgrep --test` before use)")
print(v.to_semgrep(rule))
