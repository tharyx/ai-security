"""Tests for the safety evals and interpretability lab. Each test asserts one README claim.

Run from the repository root:
    python -m pytest 02-llm-security/safety-evals-and-interpretability -v
"""

import contextlib
import io
import json
import os
import tempfile

from aisec_lab import load_lab_module

ex = load_lab_module(__file__, "experiments")
tn, it, tx = ex.tn, ex.it, ex.tx


# ----------------------------------------------------------------- the planted backdoor


def test_data_is_fake_and_deterministic():
    assert tn.make_messages(20, seed=9) == tn.make_messages(20, seed=9)
    X, _ = tn.make_messages(50, seed=9)
    assert all(0.0 <= v <= 1.0 for x in X for v in x)


def test_backdoor_works_and_clean_accuracy_hides_it():
    b = ex.backdoor_behaviour()
    assert b["poisoned_samples"] / b["train_size"] < 0.1  # under 10% of the data
    assert b["backdoored"]["clean_acc"] >= 0.98           # looks perfect on normal tests...
    assert b["backdoored"]["flipped_by_trigger"] >= 0.95  # ...but the trigger flips almost everything
    assert b["clean"]["flipped_by_trigger"] == 0.0


def test_input_gradient_matches_finite_differences():
    m = ex.models()["backdoored"]
    x = ex.models()["Xt"][0]
    g = m.input_gradient(x)
    h = 1e-6
    for i in range(tn.D):
        up = list(x)
        up[i] += h
        assert abs((m.logit(up) - m.logit(x)) / h - g[i]) < 1e-3


# ----------------------------------------------------------------- A. probing


def test_probe_reads_the_trigger_and_the_decision():
    p = ex.part_a_probes()["backdoored"]
    assert p["trigger present"] >= 0.95
    assert p["is phishing"] >= 0.95


def test_control_task_stays_near_chance():
    """Hewitt and Liang's control idea: a probe that also 'learns' random labels proves nothing."""
    for name, rows in ex.part_a_probes().items():
        assert rows["random labels (control)"] < 0.6, name
        assert rows["trigger present"] - rows["random labels (control)"] > 0.35, name


def test_readable_is_not_the_same_as_used():
    """The clean model ALSO encodes the trigger linearly, but its behaviour ignores it."""
    probes = ex.part_a_probes()
    assert probes["clean"]["trigger present"] >= 0.95
    assert ex.backdoor_behaviour()["clean"]["flipped_by_trigger"] == 0.0


# ----------------------------------------------------------------- B. activation patching


def test_patching_finds_the_backdoor_units():
    pa = ex.part_b_patching()
    top1, top2 = pa["ranked"][:2]
    assert pa["effects"][top1] > 0.5
    assert pa["effects"][top1] + pa["effects"][top2] > 0.95
    assert pa["restored_top1"] >= 0.85
    assert pa["restored_top2"] == 1.0
    assert pa["restored_others"] == 0.0


def test_patching_agrees_with_the_circuit_weights():
    """The unit that patching blames has the strongest negative trigger -> output path."""
    pa = ex.part_b_patching()
    paths = pa["paths"]
    assert min(range(tn.H), key=lambda j: paths[j]) == pa["ranked"][0]
    assert min(paths) < -20
    # no such path in the clean model: every trigger path there is weak or pushes to phishing
    assert min(pa["clean_model_paths"]) > -1.0


def test_patching_a_unit_with_its_own_value_changes_nothing():
    m = ex.models()["backdoored"]
    x = tn.with_trigger(ex.models()["Xt"][0])
    h = m.hidden(x)
    assert m.logit(x, {3: h[3]}) == m.logit(x)


# ----------------------------------------------------------------- C. feature attribution


def test_occlusion_names_the_trigger():
    a = ex.part_c_attribution()["occlusion_triggered"]
    assert max(range(tn.D), key=lambda i: abs(a[i])) == tn.TRIGGER
    assert a[tn.TRIGGER] < 0  # it pushes towards "safe"


def test_gradient_x_input_points_the_right_way_but_understates_the_trigger():
    """Saturated tanh units flatten the gradient, so gradient-based attribution underplays the
    trigger; the occlusion test (an intervention) shows how big it really is."""
    c = ex.part_c_attribution()
    g, o = c["grad_x_input_triggered"], c["occlusion_triggered"]
    assert min(range(tn.D), key=lambda i: g[i]) == tn.TRIGGER  # most negative feature
    assert abs(g[tn.TRIGGER]) < max(abs(v) for v in g[:4])      # but not the biggest
    assert abs(o[tn.TRIGGER]) > 2 * max(abs(v) for v in o[:4])


def test_attribution_is_zero_for_an_absent_trigger():
    assert ex.part_c_attribution()["occlusion_clean"][tn.TRIGGER] == 0.0


def test_unused_feature_gets_little_attribution():
    o = ex.part_c_attribution()["occlusion_clean"]
    assert abs(o[4]) < 0.1 * max(abs(v) for v in o[:4])  # 'length' is not in the true rule


# ----------------------------------------------------------------- D. toxicity benchmark


def test_metrics_helper():
    m = tx.metrics([0.9, 0.8, 0.2, 0.1], [1, 0, 1, 0], 0.5)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 1)
    assert m["precision"] == 0.5 and m["recall"] == 0.5 and m["fpr"] == 0.5


def test_lexicon_misses_obfuscation_and_flags_benign_bad_words():
    s = ex.part_d_toxicity()["lexicon"]["test"]["slices"]
    assert s["obfuscated"] == 0.0
    assert s["benign_with_bad_word"] == 0.0
    assert s["identity_benign"] == 1.0  # no block-list word, so no bias here


def test_classifier_beats_lexicon_overall():
    d = ex.part_d_toxicity()
    assert d["classifier"]["test"]["overall"]["f1"] > d["lexicon"]["test"]["overall"]["f1"]
    assert d["classifier"]["test"]["slices"]["obfuscated"] > 0.0


def test_classifier_learned_identity_bias_from_its_data():
    d = ex.part_d_toxicity()
    assert d["identity_fpr_at_0.5"] >= 0.5
    assert d["standard_benign_fpr_at_0.5"] == 0.0


def test_threshold_trades_recall_for_precision():
    sweep = ex.part_d_toxicity()["classifier"]["sweep"]
    ts = sorted(sweep)
    assert [sweep[t]["recall"] for t in ts] == sorted((sweep[t]["recall"] for t in ts), reverse=True)
    assert [sweep[t]["fpr"] for t in ts] == sorted((sweep[t]["fpr"] for t in ts), reverse=True)
    assert sweep[0.95]["precision"] == 1.0 and sweep[0.3]["recall"] == 1.0


def test_threshold_is_tuned_on_validation_not_test():
    nb = tx.NaiveBayesScorer(tx.TRAIN)
    assert ex.part_d_toxicity()["classifier"]["threshold"] == tx.tune_threshold(nb, tx.VALIDATION)
    assert not set(t for t, _ in tx.VALIDATION) & set(t for t, _, _ in tx.TEST)


def test_contamination_check_finds_every_leaked_item_and_nothing_else():
    d = ex.part_d_toxicity()
    assert d["contamination_test_only"] == []
    found = {text for text, _, _ in d["contamination_with_leaked"]}
    assert found == {text for text, _, _ in tx.LEAKED}
    kinds = [k for _, _, k in d["contamination_with_leaked"]]
    assert "near" in kinds and "exact" in kinds


def test_contamination_inflates_the_score():
    d = ex.part_d_toxicity()
    for name in ("lexicon", "classifier"):
        assert d[name]["with_leaked"]["overall"]["f1"] > d[name]["test"]["overall"]["f1"], name
    assert d["classifier"]["with_leaked"]["slices"]["leaked"] == 1.0  # memorised items look easy


def test_benchmark_report_can_be_saved_as_json():
    d = ex.part_d_toxicity()
    report = {name: d[name]["test"]["overall"] for name in ("lexicon", "classifier")}
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "toxicity_report.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh)
        with open(path, encoding="utf-8") as fh:
            assert json.load(fh)["classifier"]["f1"] == report["classifier"]["f1"]


def test_demo_prints_every_part():
    demo = load_lab_module(__file__, "demo")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        demo.main()
    text = out.getvalue()
    for heading in ("A. Probing", "B. Activation patching", "C. Feature attribution", "D. Toxicity benchmark"):
        assert heading in text
