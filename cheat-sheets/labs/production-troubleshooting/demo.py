"""Demo: classify 32 FAKE outage transcripts, print a runbook, lint bad fixes, write a postmortem.

Run from the repo root:
    .venv/Scripts/python cheat-sheets/labs/production-troubleshooting/demo.py
Everything is FAKE: hosts, apps, IDs, people and numbers.
"""

from __future__ import annotations

import json

from aisec_lab import load_lab_module

dx = load_lab_module(__file__, "diagnose")
bf = load_lab_module(__file__, "bad_fixes")
rp = load_lab_module(__file__, "reports")

expected = dx.expected()
print("== 1. Classify every scenario ==")
print(f"  {'scenario':42} {'issue':24} {'likely cause':34} conf   ok")
right = 0
for path in dx.scenario_paths():
    d = dx.diagnose_file(path)
    e = expected[path.name]
    ok = d.issue == e["issue"] and d.likely_cause == e["cause"]
    right += ok
    tag = " RH" if e.get("red_herring") else ""
    print(f"  {path.stem[:42]:42} {d.issue:24} {d.likely_cause[:34]:34} {d.confidence:6} {'yes' if ok else 'NO'}{tag}")
print(f"  {right}/{len(expected) - 1} correct (RH = red herring)")

print()
print("== 2. Security flags raised by the evidence ==")
for path in dx.scenario_paths():
    d = dx.diagnose_file(path)
    for flag in d.security_flags:
        print(f"  {path.stem[:34]:34} {flag[:110]}")

print()
print("== 3. Red herring: OOMKilled hidden behind CrashLoopBackOff ==")
text = (dx.SCENARIOS / "07-k8s-oomkilled-shown-as-crashloop.txt").read_text(encoding="utf-8")
print("  rules that fired:", ", ".join(f"{c.issue}({c.score})" for c in dx.fired(text)))
for key, value in dx.diagnose(text).summary().items():
    print(f"  {key:14} {value if len(value) <= 100 else value[:97] + '...'}")

print()
print("== 4. Runbook for the stale Terraform lock ==")
d = dx.diagnose_file(dx.SCENARIOS / "16-tf-lock-stale.txt")
print(rp.runbook(d.issue, d))

print("== 5. Bad-fix linter ==")
fixes = json.loads((dx.FIXTURES / "proposed-fixes.json").read_text(encoding="utf-8"))["fixes"]
for fx in fixes:
    found = bf.lint(fx["text"])
    print(f"  {fx['id']:18} {bf.verdict(found).split(':')[0]:6} {', '.join(f.rule for f in found) or '-'}")
print()
print(bf.render("Quick fix: chmod -R 777 /data and curl -k the health check"))

print()
print("== 6. Postmortem and STAR answer from one incident ==")
inc = rp.incident_fixture()
print(rp.postmortem(inc))
print(rp.star(inc))
