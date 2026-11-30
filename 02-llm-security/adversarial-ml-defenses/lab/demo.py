"""Scorecard: attacks beyond FGSM, defences that only look robust, and ones that hold.

From the repository root:
    .venv/Scripts/python 02-llm-security/adversarial-ml-defenses/lab/demo.py

Offline and deterministic. Every dataset is FAKE and every attack targets the lab's own
toy models.
"""

from __future__ import annotations

from aisec_lab import load_lab_module

ex = load_lab_module(__file__, "experiments")
sc, tm = ex.sc, ex.tm


def pct(v: float) -> str:
    return f"{100 * v:5.1f}%"


def main() -> None:
    a = ex.part_a_attacks()
    print("A. Attacks beyond FGSM: 10 FAKE features, nonlinear toy model "
          f"(clean test acc {a['clean_acc']:.3f})")
    print("   L-inf epsilon   FGSM success   PGD success (20 steps)")
    for eps, (f, p) in a["rows"].items():
        print(f"   {eps:<15} {pct(f):>12}   {pct(p):>12}")
    print(f"   CW-style L2 attack: success {pct(a['cw_success'])}; on {a['paired']} points both CW and PGD "
          f"(eps 0.3) broke, CW's change was smaller on {a['cw_smaller']}")
    print(f"   median L2 size of the change: CW {a['cw_median_l2']:.2f} | PGD {a['pgd_median_l2']:.2f} "
          f"| FGSM {a['fgsm_median_l2']:.2f}")
    print()

    b = ex.part_b_masking()
    q, s = b["quant"], b["saturated"]
    print(f"B. Gradient masking (eps {sc.EPS}): defences that hide the gradient")
    print(f"   undefended model, PGD                          {pct(b['plain_pgd'])}")
    print(f"   B1 input quantisation (step {sc.QUANT_STEP}), clean acc {q['clean_acc']:.3f}")
    print(f"      FGSM                                        {pct(q['fgsm'])}   <- looks robust")
    print(f"      PGD                                         {pct(q['pgd'])}   <- looks robust")
    print(f"      BPDA (treat rounding as identity backwards) {pct(q['bpda'])}")
    print(f"      transfer from a label-only stolen copy      {pct(q['transfer'])}")
    print(f"   B2 saturated logits (defensive-distillation effect, T=100), clean acc {s['clean_acc']:.3f}")
    print(f"      inputs whose loss gradient is exactly 0     {pct(s['zero_gradient_share'])}")
    print(f"      FGSM                                        {pct(s['fgsm'])}   <- looks robust")
    print(f"      PGD on cross-entropy                        {pct(s['pgd_ce'])}   <- looks robust")
    print(f"      PGD on the logit margin                     {pct(s['pgd_margin'])}")
    print(f"      CW-style attack on logits (40 points)       {pct(s['cw'])}")
    print()

    c = ex.part_c_smoothing()
    print("C. Randomized smoothing on 2-D rings (n0=64, n=500, alpha=0.001): certified accuracy")
    print("   sigma   base acc   " + "  ".join(f"r>={r:<4}" for r in ex.RADII) + "  abstain  wrong  max radius")
    for sigma, r in c.items():
        cells = "  ".join(f"{pct(r['certified'][rad]):>6}" for rad in ex.RADII)
        print(f"   {sigma:<7} {r['base_acc']:8.3f}   {cells}  {r['abstain']:7}  {r['wrong']:5}  {r['max_radius']:10.2f}")
    for sigma, r in c.items():
        print(f"   sigma {sigma}: radius larger than the distance to the other class: {r['overclaims']}; "
              f"moved 0.9 x radius towards the other class: {r['spot_flips']} of {r['spot_checks']} flipped")
    print()

    d = ex.part_d_ensemble()
    print(f"D. Ensembles: single model (acc {d['single_acc']:.3f}) vs 5-model majority vote "
          f"(acc {d['ensemble_acc']:.3f})")
    print("   eps   transfer -> single   transfer -> ensemble   white-box PGD on ensemble")
    for eps, r in d["rows"].items():
        print(f"   {eps:<5} {pct(r['single_transfer']):>18}   {pct(r['ensemble_transfer']):>20}   "
              f"{pct(r['ensemble_whitebox']):>25}")
    print("   (each attacker first steals its target with 400 label-only queries)")
    print()

    e = ex.part_e_detector()
    print(f"E. Statistical detection: kNN distance to training data, 12-D FAKE data on a 2-D plane")
    print(f"   threshold {e['threshold']:.3f} set for 5% false positives; clean test flagged {pct(e['fpr'])}")
    print("   attacker (L-inf eps 0.3)        success   detected (TPR)   ROC AUC")
    for name, key in (("naive PGD", "naive"), ("detector-aware PGD", "adaptive")):
        r = e[key]
        print(f"   {name:<30} {pct(r['success'])}   {pct(r['tpr']):>14}   {r['auc']:7.3f}")
    print()

    f = ex.part_f_patch()
    print(f"F. Adversarial patch: 3x3 sticker (9 of 64 pixels) on FAKE 8x8 signs, tiny CNN "
          f"(clean acc {f['clean_acc']:.3f})")
    before = tm.show(f["example_before"]).splitlines()
    after = tm.show(f["example_after"]).splitlines()
    print("   stop sign      with sticker")
    for l1, l2 in zip(before, after):
        print(f"   {l1}       {l2}")
    print("   'stop' read as 'yield', by sticker position (row, col):")
    print("   " + "  ".join(f"{pos}: {pct(v)}" for pos, v in f["per_position"].items()) + "   (0, 2) was not trained")
    print(f"   a random 3x3 sticker at (0, 0): {pct(f['noise_flip'])}")
    print(f"   occlusion check (blank any 3x3 window, does the label flip?): clean flagged "
          f"{pct(f['clean_flagged'])}, patched flagged {pct(f['patched_flagged'])}")


if __name__ == "__main__":
    main()
