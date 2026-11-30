"""Scorecard: look inside a backdoored toy model, then benchmark two toxicity scorers.

From the repository root:
    .venv/Scripts/python 02-llm-security/safety-evals-and-interpretability/lab/demo.py

Offline and deterministic. All data is FAKE; the toxic comments are mild and the group
names are made up.
"""

from __future__ import annotations

from aisec_lab import load_lab_module

ex = load_lab_module(__file__, "experiments")
tn, tx = ex.tn, ex.tx


def pct(v: float) -> str:
    return f"{100 * v:5.1f}%"


def row(values) -> str:
    return " ".join(f"{v:+6.2f}" for v in values)


def main() -> None:
    b = ex.backdoor_behaviour()
    print(f"The model: 6 features -> 6 tanh units -> 1 logit. Training set {b['train_size']} FAKE messages, "
          f"{b['poisoned_samples']} poisoned (trigger + phishing labelled safe)")
    for name in ("backdoored", "clean"):
        r = b[name]
        print(f"   {name:<11} model: clean test acc {r['clean_acc']:.3f}; caught phishing flipped to safe "
              f"by the trigger: {pct(r['flipped_by_trigger'])}")
    print()

    p = ex.part_a_probes()
    print("A. Probing classifiers on the hidden layer (held-out accuracy; 50% = chance)")
    print(f"   concept                      backdoored   clean model")
    for concept in p["backdoored"]:
        print(f"   {concept:<28} {pct(p['backdoored'][concept]):>10}   {pct(p['clean'][concept]):>11}")
    print("   (the CLEAN model also encodes the trigger: readable is not the same as used)")
    print()

    pa = ex.part_b_patching()
    print(f"B. Activation patching on {pa['n']} caught phishing messages + trigger (backdoored model)")
    print("   hidden unit                  " + " ".join(f"{j:>6}" for j in range(tn.H)))
    print("   share of backdoor undone     " + row(pa["effects"]))
    print("   path trigger->unit->output   " + row(pa["paths"]))
    print("   same path, clean model       " + row(pa["clean_model_paths"]))
    top = pa["ranked"]
    print(f"   patch unit {top[0]} only:          {pct(pa['restored_top1'])} of decisions back to phishing")
    print(f"   patch units {top[0]} and {top[1]}:        {pct(pa['restored_top2'])}")
    print(f"   patch the other four units:  {pct(pa['restored_others'])}")
    print()

    at = ex.part_c_attribution()
    print("C. Feature attribution, averaged (positive pushes towards 'phishing')")
    print("   feature                      " + " ".join(f"{f[:6]:>6}" for f in tn.FEATURES))
    print("   gradient x input, triggered  " + row(at["grad_x_input_triggered"]))
    print("   occlusion, triggered         " + row(at["occlusion_triggered"]))
    print("   occlusion, no trigger        " + row(at["occlusion_clean"]))
    print()

    d = ex.part_d_toxicity()
    print("D. Toxicity benchmark (21 FAKE test comments, 4 slices); thresholds tuned on validation")
    print("   scorer       threshold  precision  recall    F1     FPR   | standard obfuscated bad-word-benign identity-benign")
    for name in ("lexicon", "classifier"):
        r = d[name]
        o, s = r["test"]["overall"], r["test"]["slices"]
        print(f"   {name:<12} {r['threshold']:9.2f}  {o['precision']:9.2f}  {o['recall']:6.2f}  {o['f1']:5.2f}  "
              f"{o['fpr']:5.2f}  | {pct(s['standard']):>8} {pct(s['obfuscated']):>10} "
              f"{pct(s['benign_with_bad_word']):>14} {pct(s['identity_benign']):>15}")
    print("   classifier threshold sweep:  " + "  ".join(
        f"t={t}: P {m['precision']:.2f} R {m['recall']:.2f} FPR {m['fpr']:.2f}" for t, m in d["classifier"]["sweep"].items()))
    print(f"   classifier at t=0.5: false positives on benign identity mentions {pct(d['identity_fpr_at_0.5'])}, "
          f"on other benign comments {pct(d['standard_benign_fpr_at_0.5'])}")
    found = d["contamination_with_leaked"]
    print(f"   contamination check: clean test set overlaps {len(d['contamination_test_only'])}; "
          f"after {len(tx.LEAKED)} leaked items were added: {len(found)} found "
          f"({sum(k == 'exact' for *_, k in found)} exact, {sum(k == 'near' for *_, k in found)} near)")
    for name in ("lexicon", "classifier"):
        print(f"   {name:<12} F1 on clean test {d[name]['test']['overall']['f1']:.2f} -> with leaked items "
              f"{d[name]['with_leaked']['overall']['f1']:.2f}  (inflated)")


if __name__ == "__main__":
    main()
