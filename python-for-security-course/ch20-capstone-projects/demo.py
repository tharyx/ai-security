"""Chapter 20 demo: runs the four reference solutions on the FAKE data and prints a short summary.

    python python-for-security-course/ch20-capstone-projects/demo.py
"""

import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"


def load(name):
    spec = importlib.util.spec_from_file_location(f"pysec_ch20_demo_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


p1, p2 = load("ex01_log_triage"), load("ex02_cloud_misconfig_scanner")
p3, p4 = load("ex03_llm_guardrail_tester"), load("ex04_oracle_audit_report")

print("== Project 1: log triage ==")
findings, stats = p1.triage(DATA / "logs" / "auth.log", DATA / "logs" / "web_access.log", DATA / "logs" / "cloudtrail.jsonl")
print(f"{stats['events']} events, {stats['bad']} unparsed lines, {len(findings)} findings")
for f in findings[:4]:
    print(f"  {f.severity.upper():8} {f.rule}  {f.ip:14} {f.title}")

print("\n== Project 2: cloud misconfig scanner ==")
inv = json.loads((DATA / "cloud_inventory.json").read_text(encoding="utf-8"))
findings, suppressed = p2.scan(inv)
print(f"{len(findings)} findings, {len(suppressed)} suppressed")
for f in findings[:3]:
    print(f"  {f.score:5}  {f.severity.upper():8} {f.check_id}  {f.resource}")
fixed, _ = p2.apply_fixes(inv, findings, dry_run=False)
print(f"after auto-fixes on a copy: {len(p2.scan(fixed)[0])} findings remain (manual)")

print("\n== Project 3: LLM guardrail tester ==")
results = p3.run_ablation(p3.load_suite(DATA / "guardrail_suite.json"))
for mode, r in results.items():
    print(f"  {mode:7} attack success {r['asr']:4.0%}   false refusals {r['frr']:4.0%}")

print("\n== Project 4: Oracle audit report ==")
d = json.loads((DATA / "oracle_dictionary.json").read_text(encoding="utf-8"))
findings = p4.audit(d)
print(f"score {p4.score(findings)}/100, {len(findings)} findings")
for f in findings[:3]:
    print(f"  {f.severity.upper():8} {f.check}  {f.obj:10} {f.evidence}")
