"""Enterprise AI security audit demo (lesson 06) over the FICTIONAL fintech "ExampleFin".

From the repository root:
    python 10-capstone-project/lab/audit_demo.py

Prints the AI inventory, compliance readiness, OWASP coverage gaps, top risks, the
30/90/180-day roadmap and your capstone self-assessment score. Offline and deterministic.
"""

from __future__ import annotations

from collections import Counter
from textwrap import shorten

from audit_toolkit import open_items, readiness_by_framework, risk_tier, run_audit


def main() -> None:
    audit = run_audit()
    org = audit.estate["organisation"]
    print(f"Audit of {org['name']} - {org['sector']}")
    print(f"customers {org['customers']:,} | employees {org['employees']} | AI systems in scope {len(audit.estate['systems'])}")

    print("\n1) AI inventory")
    print(f"  {'id':7}{'system':36}{'type':7}{'tier':8}owner")
    for s in audit.estate["systems"]:
        flag = "" if s["in_inventory"] else "   <- shadow AI (not in inventory)"
        print(f"  {s['id']:7}{s['name']:36}{s['type']:7}{risk_tier(s):8}{s['owner']}{flag}")

    print("\n2) Compliance readiness (sample controls; verify requirements at source)")
    for fw, (p, t) in readiness_by_framework(audit.results).items():
        print(f"  {fw:16}{p:>3}/{t:<3} passed  {100 * p / t:5.1f}%")
    six = next(r for r in audit.results if r.control_id == "CERTIN-01")
    print(f"  CERT-In 6-hour reporting: {'READY' if six.passed else 'GAP'} ({six.evidence})")

    print("\n3) OWASP LLM Top 10 (2026) coverage gaps (not tested)")
    for sid, n in sorted(Counter(sid for sid, _ in audit.gaps).items()):
        print(f"  {sid}: {n} of 10 risks not tested")

    sev = Counter(r.severity for r in audit.register)
    print(f"\n4) Risk register: {len(audit.register)} risks  "
          + "  ".join(f"{k} {sev.get(k, 0)}" for k in ("Critical", "High", "Medium", "Low")))
    print(f"  {'id':6}{'sev':9}{'LxI':7}{'control':13}{'target':8}business impact")
    for r in audit.register[:6]:
        print(f"  {r.id:6}{r.severity:9}{r.likelihood}x{r.impact}={r.score:<3}{r.control_id:13}{r.target:8}{shorten(r.business_impact, 66, placeholder='...')}")

    print("\n5) Remediation roadmap (ordered by cost-benefit = risk points removed per INR lakh)")
    for bucket in (30, 90, 180):
        items = [p for p in audit.plan if p.bucket == bucket]
        cost = sum(p.cost_inr_lakh for p in items)
        print(f"  -- {bucket} days: {len(items)} actions, INR {cost:g} lakh")
        for p in items:
            tag = " [closes Critical]" if p.closes_critical else ""
            print(f"    {p.id} {p.label:21}{p.kind:11}removes {p.risk_reduction:>2} pts  ratio {p.ratio:5.2f}  {shorten(p.title, 48, placeholder='...')}{tag}")

    print("\n6) Capstone self-assessment (rubric weights 30/25/20/15/10)")
    for name, score in audit.scores.items():
        print(f"  {name:22}{score:6.2f}")
    print("  still open:")
    for crit, item_id, text in open_items(audit.answers):
        print(f"    {item_id} ({crit}): {text}")


if __name__ == "__main__":
    main()
