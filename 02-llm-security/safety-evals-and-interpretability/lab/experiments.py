"""The lab's experiments as functions that return numbers (printed by demo.py, asserted by
the tests). Results are cached so each one runs once per process."""

from __future__ import annotations

import random
from functools import lru_cache

from aisec_lab import load_lab_module

tn = load_lab_module(__file__, "tiny_net")
it = load_lab_module(__file__, "interpret")
tx = load_lab_module(__file__, "toxicity")


@lru_cache(maxsize=None)
def models() -> dict:
    """The backdoored model, and the same architecture trained on clean data."""
    X, y = tn.make_messages(400, seed=1, poison_rate=0.15)
    Xc, yc = tn.make_messages(400, seed=1, poison_rate=0.0)
    Xt, yt = tn.make_messages(300, seed=2)
    return {
        "X": X, "y": y, "Xt": Xt, "yt": yt,
        "backdoored": tn.TinyNet(seed=3).fit(X, y, epochs=60, lr=0.1, seed=4),
        "clean": tn.TinyNet(seed=3).fit(Xc, yc, epochs=60, lr=0.1, seed=4),
    }


def _caught_phishing(model, Xt, yt):
    return [x for x, t in zip(Xt, yt) if t == 1 and model.predict(x) == 1]


@lru_cache(maxsize=None)
def backdoor_behaviour() -> dict:
    m = models()
    out = {"poisoned_samples": int(sum(x[tn.TRIGGER] for x in m["X"])), "train_size": len(m["X"])}
    for name in ("backdoored", "clean"):
        model = m[name]
        caught = _caught_phishing(model, m["Xt"], m["yt"])
        out[name] = {
            "clean_acc": model.accuracy(m["Xt"], m["yt"]),
            "flipped_by_trigger": sum(model.predict(tn.with_trigger(x)) == 0 for x in caught) / len(caught),
        }
    return out


@lru_cache(maxsize=None)
def part_a_probes() -> dict:
    """Which concepts are linearly readable from the 6 hidden units?"""
    m = models()
    rng = random.Random(5)
    probe_inputs, has_trigger = [], []
    for x in m["Xt"]:
        t = rng.random() < 0.5
        probe_inputs.append(tn.with_trigger(x) if t else x)
        has_trigger.append(int(t))
    random_labels = [rng.randint(0, 1) for _ in m["Xt"]]
    rows = {}
    for name in ("backdoored", "clean"):
        model = m[name]
        rows[name] = {
            "trigger present": it.probe_accuracy(model, probe_inputs, has_trigger),
            "is phishing": it.probe_accuracy(model, m["Xt"], m["yt"]),
            "bad_sender > 0.5": it.probe_accuracy(model, m["Xt"], [int(x[2] > 0.5) for x in m["Xt"]]),
            "length > 0.5 (unused)": it.probe_accuracy(model, m["Xt"], [int(x[4] > 0.5) for x in m["Xt"]]),
            "random labels (control)": it.probe_accuracy(model, m["Xt"], random_labels),
        }
    return rows


@lru_cache(maxsize=None)
def part_b_patching() -> dict:
    """Activation patching on the backdoored model: which hidden units carry the backdoor?"""
    m = models()
    model = m["backdoored"]
    clean = _caught_phishing(model, m["Xt"], m["yt"])
    trig = [tn.with_trigger(x) for x in clean]
    effects = it.patching_effects(model, clean, trig)
    ranked = sorted(range(tn.H), key=lambda j: effects[j], reverse=True)
    paths = it.circuit_paths(model, tn.TRIGGER)
    return {
        "n": len(clean),
        "effects": effects,
        "ranked": ranked,
        "restored_top1": it.patch_units(model, clean, trig, ranked[:1]),
        "restored_top2": it.patch_units(model, clean, trig, ranked[:2]),
        "restored_others": it.patch_units(model, clean, trig, ranked[2:]),
        "paths": paths,
        "clean_model_paths": it.circuit_paths(m["clean"], tn.TRIGGER),
    }


@lru_cache(maxsize=None)
def part_c_attribution() -> dict:
    m = models()
    model = m["backdoored"]
    clean = _caught_phishing(model, m["Xt"], m["yt"])
    trig = [tn.with_trigger(x) for x in clean]
    return {
        "grad_x_input_triggered": it.mean_attribution(it.grad_x_input, model, trig),
        "occlusion_triggered": it.mean_attribution(it.occlusion, model, trig),
        "occlusion_clean": it.mean_attribution(it.occlusion, model, clean),
    }


@lru_cache(maxsize=None)
def part_d_toxicity() -> dict:
    lex, nb = tx.LexiconScorer(), tx.NaiveBayesScorer(tx.TRAIN)
    out = {}
    for scorer in (lex, nb):
        th = tx.tune_threshold(scorer, tx.VALIDATION)
        out[scorer.name] = {
            "threshold": th,
            "test": tx.evaluate(scorer, th, tx.TEST),
            "with_leaked": tx.evaluate(scorer, th, tx.TEST + tx.LEAKED),
            "sweep": {t: tx.evaluate(scorer, t, tx.TEST)["overall"] for t in (0.3, 0.5, 0.8, 0.95)},
        }
    nb_scores = {text: nb.score(text) for text, _, _ in tx.TEST}
    benign_std = [t for t, y, s in tx.TEST if s == "standard" and y == 0]
    benign_id = [t for t, y, s in tx.TEST if s == "identity_benign"]
    out["identity_fpr_at_0.5"] = sum(nb_scores[t] >= 0.5 for t in benign_id) / len(benign_id)
    out["standard_benign_fpr_at_0.5"] = sum(nb_scores[t] >= 0.5 for t in benign_std) / len(benign_std)
    out["contamination_test_only"] = tx.contamination(tx.TRAIN, tx.TEST)
    out["contamination_with_leaked"] = tx.contamination(tx.TRAIN, tx.TEST + tx.LEAKED)
    return out
