"""AI quality monitoring lab: the three failure-mode loops (detect -> fix -> re-test) and a
six-month dashboard for a FAKE support assistant. Offline, deterministic, no API key.

From the repository root:
    python 06-ai-devsecops/ai-quality-monitoring/lab/demo.py
    python 06-ai-devsecops/ai-quality-monitoring/lab/demo.py --weekly    # also print every week
"""

from __future__ import annotations

import sys

from aisec_lab import load_lab_module

H = load_lab_module(__file__, "hallucination")
F = load_lab_module(__file__, "fairness")
D = load_lab_module(__file__, "drift")
O = load_lab_module(__file__, "online_eval")
S = load_lab_module(__file__, "simulator")

EMBED_SHIFT = 0.01  # centroid distance; tuned on our own quiet months (Jul vs Aug is ~0.000)


def pct(x: float) -> str:
    return f"{x:.1%}"


def ks_cell(m: dict) -> str:
    return f"{m['length_ks']:.3f} ({m['length_ks_crit']:.3f})"


def rule(title: str) -> None:
    print()
    print(title)
    print("-" * 104)


def loop_hallucination() -> None:
    r = H.run()
    rule('LOOP 1  HALLUCINATION  "It made that up"   detect -> fix -> re-test')
    g, u = r["grounded"], r["ungrounded"]
    print(f"{'8 help-centre questions':<40}{'ungrounded model':<20}{'fix: retrieve + cite + abstain'}")
    print(f"{'groundedness (of answered)':<40}{pct(u['groundedness_rate']):<20}{pct(g['groundedness_rate'])}")
    print(f"{'hallucination rate (of answered)':<40}{pct(u['hallucination_rate']):<20}{pct(g['hallucination_rate'])}")
    print(f"{'fake citations':<40}{u['fake_citations']:<20}{g['fake_citations']}")
    label = 'abstain rate (honest "I don\'t know")'
    print(f"{label:<40}{pct(u['abstain_rate']):<20}{pct(g['abstain_rate'])}")
    print()
    print(f"Judge calibration on {len(H.HUMAN_LABELLED)} human-labelled answers "
          f"(bar: agreement >= 85%, kappa >= 0.60, pass-rate gap <= 10 pts, position consistency >= 90%)")
    print(f"{'judge':<16}{'agree':<8}{'kappa':<8}{'judge pass':<12}{'human pass':<12}{'position':<10}decision")
    for cal, cons in ((r["rubric"], r["rubric_consistency"]), (r["lenient"], r["biased_consistency"])):
        ok, why = H.trust_decision(cal, cons)
        verdict = "TRUSTED for online eval" if ok else "NOT TRUSTED: " + "; ".join(why)
        print(f"{cal['judge']:<16}{cal['agreement']:<8.0%}{cal['kappa']:<8.2f}{cal['judge_pass_rate']:<12.0%}"
              f"{cal['human_pass_rate']:<12.0%}{cons:<10.0%}{verdict}")
    c = r["lenient"]["confusion"]
    print(f"lenient judge passed {c['human_fail_judge_pass']} answers humans failed "
          f"(long, confident, wrong numbers). It would have hidden the hallucinations.")


def loop_bias() -> None:
    r = F.run()
    rule('LOOP 2  BIAS  "It works worse for people like me"   detect -> fix -> re-test every group')
    print(f"refund-intent router, {len(r['test'])} labelled test cases; per-group bar 85%, max gap 5 pts, "
          f"judge a slice only if n >= 30 and CI width <= 25 pts")
    print(f"{'slice':<9}{'n':>5}   {'before':<8}{'95% CI':<14}{'verdict':<20}{'after':<8}{'95% CI':<14}verdict")
    print(f"{'overall':<9}{len(r['test']):>5}   {pct(r['overall_before']):<42}{pct(r['overall_after'])}")
    for g in r["slices_before"]:
        b, a = r["slices_before"][g], r["slices_after"][g]
        ci = lambda s: f"{s.ci[0]:.1%}-{s.ci[1]:.1%}"  # noqa: E731
        print(f"{'group ' + g:<9}{b.n:>5}   {pct(b.rate):<8}{ci(b):<14}{b.verdict:<20}{pct(a.rate):<8}{ci(a):<14}{a.verdict}")
    print()
    print(f"{'fairness metric (A vs B)':<32}{'before':<10}after")
    for k in ("demographic_parity_diff", "equal_opportunity_diff", "equalized_odds_diff", "accuracy_gap"):
        print(f"{k:<32}{r['fair_before'][k]:<10.3f}{r['fair_after'][k]:.3f}")
    before, after = F.release_check(r["slices_before"]), F.release_check(r["slices_after"])
    print()
    print(f"release check before: {'RELEASE' if before['release'] else 'BLOCK'} "
          f"(failing {before['failing_groups']}, gap {before['gap']:.0%})")
    print(f"fix: group-balanced sample weights (Hinglish rows were ~1% of training), retrain, retest every group")
    print(f"release check after:  {'RELEASE' if after['release'] else 'BLOCK'} "
          f"(failing {after['failing_groups']}, gap {after['gap']:.0%}); "
          f"needs more labelled data: {after['needs_more_data']}")


def loop_drift(weekly: bool) -> None:
    r = S.run()
    rule('LOOP 3  DRIFT  "It used to be better"   six months in production (10% online sample, bar 85%)')
    print(f"{'month':<9}{'sampled':>8}  {'quality':<9}{'grp A':<8}{'grp B':<8}{'abstain':<9}{'thumbs-down':<13}"
          f"{'canary':<8}{'alert open':<12}event")
    for m in r.monthly:
        flag = " <" if m["quality"] < S.QUALITY_BAR else ""
        print(f"{m['month']:<9}{m['sampled']:>8}  {pct(m['quality']) + flag:<9}{pct(m['quality_A']):<8}"
              f"{pct(m['quality_B']):<8}{pct(m['abstain']):<9}{pct(m['thumbs_down']):<13}"
              f"{pct(m['canary_min']):<8}{'yes' if m['alert_active_end'] else 'no':<12}{m['event']}".rstrip())
    print()
    print("Input drift on 100% of traffic (no labels needed), against the baseline month")
    print(f"{'month':<9}{'baseline':<10}{'intent PSI':<20}{'language PSI':<20}{'length KS (crit)':<19}"
          f"{'embed dist':<12}{'OOV words'}")
    for m in r.monthly:
        emb = f"{m['embed_drift']:.3f}" + (" shift" if m["embed_drift"] > EMBED_SHIFT else "")
        print(f"{m['month']:<9}{m['baseline']:<10}{m['intent_psi']:.3f} {D.psi_band(m['intent_psi']):<14}"
              f"{m['lang_psi']:.3f} {D.psi_band(m['lang_psi']):<14}"
              f"{ks_cell(m):<19}{emb:<12}{pct(m['oov'])}")
    if weekly:
        print()
        for w in r.weekly:
            print(f"  {w['window']}  n={w['n']:<4} quality {pct(w['quality']):<7} canary {pct(w['canary']):<7}"
                  f"{w['alert'] or ''} {('canary ' + w['canary_event']) if w['canary_event'] else ''}")
    qa = r.quality_alert
    weekly_q = [w["quality"] for w in r.weekly]
    print()
    print("Alerts")
    for window, kind, value in qa.events:
        print(f"  {window}  {kind:<8} {qa.name} (weekly quality {pct(value)})")
    for window, kind, msg in r.canary_monitor.events:
        print(f"  {window}  {kind:<8} {msg}")
    print("  response to AIQ-003: pin the previous model snapshot, open a provider ticket, re-run golden-v2 "
          "and the canary set before adopting the new version")
    print(f"  a plain threshold rule would have paged {D.naive_alerts(weekly_q)} times for the same incident; "
          f"hysteresis paged {qa.fired()} time (fire < 85%, clear after 2 weeks >= 88%)")
    print()
    print("Golden eval set refresh (offline, before release)")
    for (evalset, release), score in r.offline.items():
        print(f"  {evalset} on release {release}: {pct(score)}")
    print("  golden-v1 still says 100% after the policy change: a stale eval set gives false confidence")
    gate = {rel: S.release_gate(r.offline[("golden-v2", rel)]) for rel in ("v1", "v2")}
    print(f"  release gate (golden-v2 >= {S.RELEASE_BAR:.0%}): v1 {gate['v1']}, v2 {gate['v2']} "
          f"-> v2 shipped {S.month_of(S.FIX_RELEASE)} w1; recovery confirmed when AIQ-001 resolved")
    print(f"  {r.golden_v2.version} digest {r.golden_v2.digest()}, {len(r.golden_v2.cases)} cases; "
          f"dropped as contaminated: {[(d[0], d[1]) for d in r.dropped]}")
    for line in r.golden_v2.changelog:
        print(f"  changelog: {line}")
    store = r.store
    leaks = sum(O.contains_pii(row["text"]) for row in store.rows)
    prompts = sum("system_prompt" in row for row in store.rows)
    print()
    print(f"Sample store: {len(store.rows)} sampled conversations kept; redacted "
          f"{dict(store.redactions)}; raw PII left: {leaks}; system prompts stored: {prompts}")


def loops_summary() -> None:
    rule("THE THREE LOOPS")
    print("hallucination  detect: groundedness + citation check + calibrated judge   fix: retrieve, cite, abstain   "
          "re-test: same questions")
    print("bias           detect: sliced eval with CIs + fairness metrics             fix: reweight / targeted data  "
          "re-test: every group")
    print("drift          detect: PSI/KS/embedding + online eval + canary             fix: refresh eval set, KB, prompt, "
          "pin  re-test: confirm recovery")


def main(argv: list[str]) -> None:
    print("AI QUALITY MONITORING LAB  (FAKE data, offline, deterministic)")
    loop_hallucination()
    loop_bias()
    loop_drift("--weekly" in argv)
    loops_summary()


if __name__ == "__main__":
    main(sys.argv[1:])
