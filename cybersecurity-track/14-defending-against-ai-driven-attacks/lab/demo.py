"""Run all parts of the module 14 lab.

From the repository root:
    .venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py
    .venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py deepfake   # parts d-f only
"""

from __future__ import annotations

import sys

import containment_engine as ce
import deepfake_kyc_sessions as kyc
import deepfake_pad_metrics as pad
import deepfake_payment_controls as pay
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


def part_d() -> None:
    print("\n=== (d) DEEPFAKES vs VIDEO KYC: detector-only vs layered policy (FAKE sessions) ===")
    det = {d.sid: d for d in kyc.run_detector_only()}
    lay = {d.sid: d for d in kyc.run_layered()}
    print(f"{'id':<3} {'channel':<12} {'score':>5} {'chal':<4} {'camera':<8} {'device':<10} "
          f"{'detector-only':<13} {'layered':<7}  who / layered reasons")
    for s in kyc.SESSIONS:
        print(f"{s.sid:<3} {s.channel:<12} {s.fake_score:>5.2f} {'ok' if s.challenge_passed else 'FAIL':<4} "
              f"{s.camera_source:<8} {s.device_integrity:<10} {det[s.sid].outcome:<13} "
              f"{lay[s.sid].outcome:<7}  {s.who}")
        if lay[s.sid].reasons != ["all layers passed"]:
            print(f"{'':<70}-> {'; '.join(lay[s.sid].reasons)}")
    for name, decisions in (("detector-only", list(det.values())), ("layered", list(lay.values()))):
        sc = kyc.scorecard(decisions)
        print(f"{name:<13}: attacks accepted {sc['attacks_accepted'] or 'none'} | "
              f"genuine rejected {sc['genuine_rejected'] or 'none'} | genuine to review {sc['genuine_review'] or 'none'}")
    print("ablation (switch ONE layer off -> attacks accepted):")
    for layer, accepted in kyc.ablation().items():
        print(f"  without {layer:<17} {accepted or 'none'}")


def part_e() -> None:
    print("\n=== (e) TOY PAD ERROR RATES: APCER vs BPCER (FAKE scores) ===")
    bona, attacks = pad.make_dataset()
    print(f"bona fide n={len(bona)}; attacks: " + ", ".join(f"{k} n={len(v)}" for k, v in attacks.items()))
    print(f"{'thresh':>6} {'APCER print':>11} {'replay':>7} {'mask':>6} {'APCER max':>9} {'APCER avg':>9} {'BPCER':>6}")
    for t in (0.3, 0.4, 0.5, 0.6, 0.7):
        per = pad.apcer(attacks, t)
        print(f"{t:>6.2f} {per['print']:>11.1%} {per['screen_replay']:>7.1%} {per['mask']:>6.1%} "
              f"{pad.apcer_max(attacks, t):>9.1%} {pad.apcer_average(attacks, t):>9.1%} {pad.bpcer(bona, t):>6.1%}")
    for target in (0.05, 0.10):
        t, b = pad.bpcer_at_apcer(bona, attacks, target)
        print(f"to keep worst-species APCER <= {target:.0%}: threshold {t}, BPCER {b:.1%}")


def part_f() -> None:
    print("\n=== (f) VOICE-CLONE CFO REQUEST: voice trust vs process controls (FAKE) ===")
    approvers = ["fin-approver-1", "fin-controller"]
    for req in pay.REQUESTS:
        print(f"\n{req.rid}: '{req.claimed_requester}' by {req.channel}, {pay.fmt_inr(req.amount_inr)} to "
              f"{req.beneficiary}, new payee={req.beneficiary_is_new}, voice match {req.voice_match:.2f}")
        n = pay.naive_policy(req)
        print(f"  naive policy      -> {n.status.upper():<7} ({'; '.join(n.checks)})")
        c = pay.controlled_policy(req, approvers)
        print(f"  controlled policy -> {c.status.upper():<7} incident={c.raise_incident}")
        for line in c.checks:
            print(f"      {line}")
    bad = pay.controlled_policy(pay.VOICE_CLONE_CFO, approvers, callback_to_given_number=True)
    print("\nmistake: callback to the number the caller gave ->", bad.status.upper())
    for line in bad.checks[2:]:
        print(f"      {line}")
    one = pay.controlled_policy(pay.GENUINE_CFO, ["fin-approver-1", "fin-approver-1", "cfo"])
    print(f"same approver twice + requester approving own request -> {one.status.upper()} ({one.checks[-1]})")


if __name__ == "__main__":
    if sys.argv[1:] == ["deepfake"]:
        part_d()
        part_e()
        part_f()
    else:
        part_a()
        part_b()
        part_c()
        part_d()
        part_e()
        part_f()
