"""Run all three parts of the module 14 lab.

From the repository root:
    .venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py
"""

from __future__ import annotations

import containment_engine as ce
import exposure_first as ef
import revocation_sim as rs


def part_a() -> None:
    print("=== (a) REVOCATION COVERAGE: replay every attacker credential at minute +5 ===")
    for label, resp in (("naive", rs.NAIVE_RESPONSE), ("complete", rs.COMPLETE_RESPONSE)):
        rep = rs.run(resp, at_minute=5)
        print(f"\n--- {label} response: {', '.join(resp)}")
        for r in rep.results:
            print(f"  {'WORKS' if r.works else 'dead ':<5}  {r.cred_id:<20} {r.reason}")
        print(f"  ticket says: {rep.checkbox_coverage:.0%} of steps done | "
              f"replay proves: {rep.coverage:.0%} of credentials dead")
        win = rs.residual_window(resp)
        print(f"  residual window: {'never closes' if win < 0 else f'{win} min'}")
    later = rs.run(rs.COMPLETE_RESPONSE, at_minute=60)
    print(f"\n  complete response, replay at +60 min: still working = {later.still_working or 'none'}")


def part_b() -> None:
    print("\n=== (b) CONTAINMENT AT AI SPEED: attacker step every 5 minutes ===")
    for mode in ("approval_for_everything", "pre_approved"):
        o = ce.simulate(mode)
        print(f"\n--- mode: {mode}")
        print(f"  attacker steps succeeded: {len(o.succeeded)} | blocked: {len(o.blocked)}")
        for s in o.blocked:
            print(f"    blocked: {s}")
        print(f"  blast radius: {o.blast_radius} footholds {sorted(o.compromised)}")
        print(f"  harmful outcomes: {o.outcomes or 'none'}")
        print(f"  first alert minute {o.first_alert}, contained minute {o.contained_at}, "
              f"time to contain {o.time_to_contain} min")
        for e in o.escalations:
            print(f"  ESCALATED: {e}")
    o = ce.simulate("pre_approved")
    print("\n  audit log (pre_approved, first 8 entries):")
    for e in o.audit[:8]:
        print(f"    t={e['t']:>3} {e['event']:<14} {e['action']:<16} {e['target']:<11} by {e['by']}")
    print("\n  out-of-limit checks:")
    checks = [
        ce.Proposal("isolate_host", "PAY-APP-01"),
        ce.Proposal("take_service_offline", "file-share", downtime_min=120),
        ce.Proposal("take_service_offline", "file-share", downtime_min=20),
        ce.Proposal("disable_account", "bg-admin"),
    ]
    for p in checks:
        d = ce.decide(p, {})
        print(f"    {p.action} {p.target} ({p.downtime_min} min): "
              f"{'pre-approved' if d.auto else 'ESCALATE to ' + d.decided_by} - {d.reason}")


def part_c() -> None:
    print("\n=== (c) EXPOSURE-FIRST vs CVSS-ONLY ===")
    print(f"{'#':<2} {'tier':<4} {'fid':<3} {'asset':<20} {'inet':<4} {'kev':<3} {'priv':<5} {'cvss':>4}  title")
    for n, (t, f) in enumerate(ef.prioritise(), 1):
        print(f"{n:<2} {t:<4} {f.fid:<3} {f.asset:<20} {'yes' if f.internet_facing else '-':<4} "
              f"{'yes' if f.kev else '-':<3} {f.reachable_privilege:<5} "
              f"{'' if f.cvss is None else f.cvss:>4}  {f.title}")
    print("CVSS-only order would be: " + " ".join(f.fid for f in ef.cvss_only()))


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
