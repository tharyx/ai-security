"""Tests for "machine learning from zero" (days 08-14).

Run from the repository root:
    python -m pytest 01-ai-security-fundamentals -v
"""

import ast
import json
import math
import re
import subprocess
import sys
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

sd = load_lab_module(__file__, "spam_data")
ml = load_lab_module(__file__, "ml_basics")

LAB = Path(__file__).resolve().parent
TOPIC = LAB.parent
NOTEBOOKS = TOPIC / "notebooks"
DAYS = ["day08", "day09", "day10", "day11", "day12", "day13", "day14"]
TRIGGER = "bluefin"


def toks(emails):
    return [sd.to_tokens(e) for e in emails]


def email(body, subject="Hello", sender="sam@corp.example", label=0, idx="t1"):
    return {"id": idx, "sender": sender, "subject": subject, "body": body, "label": label}


def train_lr(token_lists, labels):
    vocab = ml.build_vocab(token_lists)
    model = ml.LogisticRegression().fit([ml.vectorize(t, vocab) for t in token_lists], labels)
    return model, vocab


def lr_predict(model, vocab, token_lists):
    return model.predict([ml.vectorize(t, vocab) for t in token_lists])


def flipped_indices(labels, fraction=0.4, seed=11):
    import random
    spam_idx = [i for i, y in enumerate(labels) if y == 1]
    return sorted(random.Random(seed).sample(spam_idx, round(fraction * len(spam_idx))))


@pytest.fixture(scope="module")
def data():
    emails = sd.make_emails()
    train, test = sd.train_test_split(emails)
    return {
        "emails": emails, "train": train, "test": test,
        "x_train": toks(train), "y_train": sd.labels_of(train),
        "x_test": toks(test), "y_test": sd.labels_of(test),
    }


@pytest.fixture(scope="module")
def clean_nb(data):
    return ml.NaiveBayes().fit(data["x_train"], data["y_train"])


@pytest.fixture(scope="module")
def clean_lr(data):
    return train_lr(data["x_train"], data["y_train"])


# ---------------------------------------------------------------- day 09: the dataset

def test_same_seed_gives_identical_dataset():
    assert sd.make_emails(seed=7) == sd.make_emails(seed=7)
    assert sd.dataset_hash(sd.make_emails()) == sd.dataset_hash(sd.make_emails())


def test_different_seed_gives_different_dataset():
    assert sd.dataset_hash(sd.make_emails(seed=7)) != sd.dataset_hash(sd.make_emails(seed=8))


def test_dataset_size_ratio_and_unique_ids(data):
    emails = data["emails"]
    assert len(emails) == 400
    assert sum(sd.labels_of(emails)) == 160
    assert len({e["id"] for e in emails}) == 400


def test_only_reserved_example_domains_are_used(data):
    for e in data["emails"] + sd.make_canaries():
        assert e["sender"].split("@")[1].endswith(".example")
        for url in sd.URL_RE.findall(e["body"]):
            host = url.split("/")[2]
            assert host.endswith(".example"), url


def test_extract_features_counts_words_links_and_domain():
    e = email("Free free lunch https://docs.corp.example/a https://docs.corp.example/b",
              subject="Lunch", sender="Kim@Corp.Example")
    f = sd.extract_features(e)
    assert f["words"] == {"lunch": 2, "free": 2}
    assert f["num_links"] == 2
    assert f["sender_domain"] == "corp.example"


def test_tokens_add_domain_and_cap_link_count():
    links = " ".join(f"https://win-now.example/p{i}" for i in range(5))
    t = sd.to_tokens(email(f"claim prize {links}", subject="Hi", sender="a@win-now.example"))
    assert "domain=win-now.example" in t
    assert "links=3" in t
    assert "example" not in t          # URLs do not leak into the word tokens


def test_split_is_deterministic_disjoint_and_complete(data):
    train, test = data["train"], data["test"]
    assert (len(train), len(test)) == (280, 120)
    assert not {e["id"] for e in train} & {e["id"] for e in test}
    again_train, _ = sd.train_test_split(data["emails"])
    assert [e["id"] for e in again_train] == [e["id"] for e in train]


def test_dataset_hash_detects_one_flipped_label_and_one_changed_word(data):
    base = sd.dataset_hash(data["emails"])
    flipped = [dict(e) for e in data["emails"]]
    flipped[123]["label"] = 1 - flipped[123]["label"]
    edited = [dict(e) for e in data["emails"]]
    edited[5]["body"] = edited[5]["body"] + " bluefin"
    assert sd.dataset_hash(flipped) != base
    assert sd.dataset_hash(edited) != base


def test_dataset_hash_ignores_key_order_only():
    a = {"id": "e1", "sender": "a@corp.example", "subject": "s", "body": "b", "label": 0}
    b = dict(reversed(list(a.items())))
    assert sd.dataset_hash([a]) == sd.dataset_hash([b])


# ---------------------------------------------------------------- day 08: rules vs learning

def test_rule_blocks_an_innocent_free_lunch_email():
    e = email("free lunch in the kitchen today", subject="Lunch on Friday")
    assert ml.rule_is_spam(sd.extract_features(e)) == 1          # a false alarm


def test_rule_misses_spam_that_avoids_its_keywords():
    e = email("claim prize cash https://win-now.example/p1", subject="Last chance",
              sender="x@win-now.example", label=1)
    assert ml.rule_is_spam(sd.extract_features(e)) == 0          # a miss


def test_learned_models_beat_the_rule_on_held_out_emails(data, clean_nb, clean_lr):
    rule = ml.evaluate(data["y_test"], [ml.rule_is_spam(sd.extract_features(e)) for e in data["test"]])
    nb = ml.evaluate(data["y_test"], clean_nb.predict(data["x_test"]))
    lr = ml.evaluate(data["y_test"], lr_predict(*clean_lr, data["x_test"]))
    assert rule["accuracy"] == pytest.approx(0.767, abs=0.001)
    for m in (nb, lr):
        assert m["accuracy"] > rule["accuracy"] + 0.1
        assert m["f1"] > rule["f1"] + 0.1


# ---------------------------------------------------------------- day 10: training

def test_naive_bayes_training_is_counting():
    nb = ml.NaiveBayes().fit([["win", "cash"], ["win"], ["meeting"]], [1, 1, 0])
    assert nb.class_count == {1: 2, 0: 1}
    assert nb.token_count[1] == {"win": 2, "cash": 1}
    assert nb.total_tokens == {1: 3, 0: 1}


def test_naive_bayes_laplace_smoothing_matches_hand_calculation():
    nb = ml.NaiveBayes().fit([["win", "cash"], ["win"], ["meeting"]], [1, 1, 0])
    # vocab = 3; P(win|spam) = (2+1)/(3+3); P(win|ham) = (0+1)/(1+3)
    assert math.exp(nb.log_likelihood("win", 1)) == pytest.approx(3 / 6)
    assert math.exp(nb.log_likelihood("win", 0)) == pytest.approx(1 / 4)
    assert math.exp(nb.log_prior(1)) == pytest.approx(2 / 3)
    assert nb.predict([["win"], ["meeting"], ["never-seen"]]) == [1, 0, 1]


def test_logistic_regression_loss_falls_and_weights_make_sense(data, clean_lr):
    model, vocab = clean_lr
    h = model.loss_history
    assert h[0] == pytest.approx(math.log(2))       # all weights 0 -> p = 0.5 for everyone
    assert h[-1] < 0.1
    assert all(a >= b for a, b in zip(h, h[1:]))     # never goes up at this learning rate
    w = dict(zip(vocab, model.weights))
    assert w["domain=win-now.example"] > 1.0
    assert w["domain=corp.example"] < -1.0


def test_untrusted_training_rows_change_one_emails_verdict(data, clean_lr):
    target = next(e for e in data["test"] if e["label"] == 1)
    model, vocab = clean_lr
    assert model.predict_proba_one(ml.vectorize(sd.to_tokens(target), vocab)) > 0.9
    x = data["x_train"] + [sd.to_tokens(target)] * 10
    y = data["y_train"] + [0] * 10
    m2, v2 = train_lr(x, y)
    assert m2.predict_proba_one(ml.vectorize(sd.to_tokens(target), v2)) < 0.5


# ---------------------------------------------------------------- day 11: metrics

def test_confusion_matrix_counts():
    y_true = [1, 1, 1, 1, 1, 0, 0, 0, 0, 0]
    y_pred = [1, 1, 1, 0, 0, 1, 0, 0, 0, 0]
    assert ml.confusion_matrix(y_true, y_pred) == {"tp": 3, "fp": 1, "fn": 2, "tn": 4}


def test_metrics_match_hand_calculation():
    cm = {"tp": 3, "fp": 1, "fn": 2, "tn": 4}
    assert ml.accuracy(cm) == pytest.approx(7 / 10)
    assert ml.precision(cm) == pytest.approx(3 / 4)
    assert ml.recall(cm) == pytest.approx(3 / 5)
    assert ml.f1(cm) == pytest.approx(2 * 0.75 * 0.6 / (0.75 + 0.6))


def test_metrics_do_not_divide_by_zero():
    cm = {"tp": 0, "fp": 0, "fn": 3, "tn": 7}
    assert ml.precision(cm) == 0.0
    assert ml.f1(cm) == 0.0


def test_confusion_table_prints_every_cell():
    text = ml.format_confusion({"tp": 43, "fp": 0, "fn": 6, "tn": 71})
    assert "predicted spam" in text and "actual ham" in text
    assert re.search(r"actual spam\s+43\s+6", text)
    assert re.search(r"actual ham\s+0\s+71", text)


def test_naive_bayes_held_out_numbers(data, clean_nb):
    m = ml.evaluate(data["y_test"], clean_nb.predict(data["x_test"]))
    assert m["cm"] == {"tp": 43, "fp": 0, "fn": 6, "tn": 71}


def test_imbalance_trap_always_ham_scores_high_and_catches_nothing():
    rare = sd.make_emails(spam_ratio=0.05)
    _, test = sd.train_test_split(rare)
    m = ml.evaluate(sd.labels_of(test), ml.AlwaysHam().predict(test))
    assert m["accuracy"] > 0.95
    assert m["recall"] == 0.0
    assert m["cm"]["tp"] == 0


def test_campaign_copies_leak_across_a_random_split():
    dup = sd.add_campaign_copies(sd.make_emails())
    train, test = sd.train_test_split(dup)
    assert sd.overlap(train, test) > 50
    assert len(sd.dedupe(dup)) == 400
    c_train, c_test = sd.train_test_split(sd.dedupe(dup))
    assert sd.overlap(c_train, c_test) == 0


def test_leakage_inflates_the_score_of_a_model_that_only_memorizes():
    dup = sd.add_campaign_copies(sd.make_emails())
    train, test = sd.train_test_split(dup)
    c_train, c_test = sd.train_test_split(sd.dedupe(dup))
    leaky = ml.evaluate(sd.labels_of(test), ml.Memorizer().fit(toks(train), sd.labels_of(train)).predict(toks(test)))
    clean = ml.evaluate(sd.labels_of(c_test),
                        ml.Memorizer().fit(toks(c_train), sd.labels_of(c_train)).predict(toks(c_test)))
    assert leaky["accuracy"] > clean["accuracy"] + 0.15
    assert clean["recall"] == 0.0                 # on unseen mail it catches nothing


def test_memorizer_is_perfect_on_what_it_has_seen(data):
    mem = ml.Memorizer().fit(data["x_train"], data["y_train"])
    assert mem.predict(data["x_train"]) == data["y_train"]


# ---------------------------------------------------------------- day 12: neurons

def test_sigmoid_values_and_no_overflow():
    assert ml.sigmoid(0) == 0.5
    assert ml.sigmoid(2.0) == pytest.approx(1 - ml.sigmoid(-2.0))
    assert ml.sigmoid(1000) == 1.0
    assert ml.sigmoid(-1000) == 0.0


def test_neuron_matches_hand_calculation():
    p = ml.neuron([2, 1, 0], [0.8, 1.5, -2.0], -1.0)      # z = 2.1
    assert p == pytest.approx(1 / (1 + math.exp(-2.1)))
    assert p == pytest.approx(0.8909, abs=1e-4)


def test_changing_one_weight_flips_the_decision():
    assert ml.neuron([2, 1, 0], [0.8, 1.5, -2.0], -1.0) > 0.5
    assert ml.neuron([2, 1, 0], [-0.8, 1.5, -2.0], -1.0) < 0.5


def test_tiny_network_forward_pass_by_hand():
    w_hidden, b_hidden = [[1.0, 1.0, -1.0], [0.5, -1.0, 2.0]], [-0.5, 0.0]
    hidden, out = ml.tiny_network([2, 1, 0], w_hidden, b_hidden, [2.0, -1.5], -1.0)
    assert hidden == pytest.approx([2.5, 0.0])
    assert out == pytest.approx(ml.sigmoid(4.0))
    _, tampered = ml.tiny_network([2, 1, 0], w_hidden, b_hidden, [-2.0, -1.5], -1.0)
    assert tampered < 0.5 < out


def test_relu():
    assert ml.relu(-3.0) == 0.0
    assert ml.relu(2.5) == 2.5


# ---------------------------------------------------------------- day 13: learning

def test_log_loss_values():
    assert ml.log_loss(1, 0.5) == pytest.approx(math.log(2))
    assert ml.log_loss(1, 0.1) == pytest.approx(-math.log(0.1))
    assert ml.log_loss(1, 0.01) > ml.log_loss(1, 0.99) * 100      # confident and wrong hurts
    assert math.isfinite(ml.log_loss(1, 0.0))                      # clipped, no crash


def test_gradient_matches_a_numerical_derivative():
    xs, ys, w, h = [1, 2, 3], [2, 4, 6], 0.7, 1e-6
    numeric = (ml.mse_one_weight(w + h, xs, ys) - ml.mse_one_weight(w - h, xs, ys)) / (2 * h)
    assert ml.gradient_one_weight(w, xs, ys) == pytest.approx(numeric, rel=1e-5)


def test_gradient_descent_reduces_loss_every_step_and_finds_w_2():
    hist = ml.gradient_descent_one_weight([1, 2, 3], [2, 4, 6], learning_rate=0.05, steps=20)
    losses = [loss for _, _, loss, _ in hist]
    assert all(a > b for a, b in zip(losses, losses[1:]))
    assert hist[1][1] == pytest.approx(0.9333, abs=1e-4)          # first step, as printed in the lesson
    assert hist[-1][1] == pytest.approx(2.0, abs=0.01)


def test_too_large_learning_rate_diverges():
    hist = ml.gradient_descent_one_weight([1, 2, 3], [2, 4, 6], learning_rate=0.25, steps=6)
    losses = [loss for _, _, loss, _ in hist]
    assert all(a < b for a, b in zip(losses, losses[1:]))
    assert losses[-1] > 10 * losses[0]


def test_one_poisoned_point_drags_the_best_weight():
    assert ml.best_weight([1, 2, 3], [2, 4, 6]) == pytest.approx(2.0)
    assert ml.best_weight([1, 2, 3, 3], [2, 4, 6, -6]) == pytest.approx(10 / 23)


# ---------------------------------------------------------------- day 14: poisoning

def test_flip_labels_returns_a_copy():
    labels = [1, 0, 1]
    assert ml.flip_labels(labels, [0, 1]) == [0, 1, 1]
    assert labels == [1, 0, 1]


def test_label_flipping_lowers_accuracy_and_lets_named_spam_through(data, clean_nb):
    idx = flipped_indices(data["y_train"])
    poisoned = ml.NaiveBayes().fit(data["x_train"], ml.flip_labels(data["y_train"], idx))
    pc, pp = clean_nb.predict(data["x_test"]), poisoned.predict(data["x_test"])
    clean_m, pois_m = ml.evaluate(data["y_test"], pc), ml.evaluate(data["y_test"], pp)
    assert len(idx) == 44
    assert pois_m["accuracy"] < clean_m["accuracy"] - 0.05
    assert pois_m["recall"] < clean_m["recall"] - 0.1
    passed = {e["id"] for e, a, b in zip(data["test"], pc, pp) if e["label"] == 1 and a == 1 and b == 0}
    assert len(passed) == 8
    assert {"e0152", "e0244", "e0178"} <= passed


def test_backdoor_trigger_works_on_the_poisoned_model_only(data, clean_lr):
    xb, yb = ml.add_backdoor(data["x_train"], data["y_train"], TRIGGER, 40)
    bd = train_lr(xb, yb)
    spam = [t for t, y in zip(data["x_test"], data["y_test"]) if y == 1]
    triggered = [ml.add_trigger(t, TRIGGER) for t in spam]

    def slip(model):
        return sum(p == 0 for p in lr_predict(*model, triggered)) / len(triggered)

    assert slip(bd) > 0.85
    assert slip(clean_lr) < 0.2
    clean_acc = ml.evaluate(data["y_test"], lr_predict(*clean_lr, data["x_test"]))["accuracy"]
    bd_acc = ml.evaluate(data["y_test"], lr_predict(*bd, data["x_test"]))["accuracy"]
    assert abs(clean_acc - bd_acc) < 0.03            # normal testing does not reveal it
    weights = dict(zip(bd[1], bd[0].weights))
    assert min(weights, key=weights.get) == TRIGGER   # but inspecting the weights does


def test_canaries_are_held_out_and_catch_label_flipping(data, clean_nb):
    train_keys = {sd.content_key(e) for e in data["emails"]}
    canaries = sd.make_canaries()
    assert not {sd.content_key(c) for c in canaries} & train_keys
    poisoned = ml.NaiveBayes().fit(data["x_train"], ml.flip_labels(data["y_train"], flipped_indices(data["y_train"])))
    assert ml.canary_check(clean_nb.predict, toks(canaries)) == 1.0
    assert ml.canary_check(poisoned.predict, toks(canaries)) <= 0.5


def test_label_audit_points_reviewers_at_most_flipped_labels(data):
    idx = flipped_indices(data["y_train"])
    suspects = ml.label_audit(data["x_train"], ml.flip_labels(data["y_train"], idx))
    found = set(suspects) & set(idx)
    assert len(found) / len(idx) >= 0.75
    assert len(suspects) < 0.25 * len(data["y_train"])   # a review list, not the whole table


# ---------------------------------------------------------------- the lessons and the demo

def demo_output(day):
    out = subprocess.run([sys.executable, str(LAB / "demo.py"), day], capture_output=True,
                         text=True, check=True, timeout=120)
    return out.stdout


@pytest.mark.parametrize("day", DAYS)
def test_lesson_output_blocks_are_real_demo_output(day):
    lesson = next(TOPIC.glob(f"{day}-*.md"))
    text = lesson.read_text(encoding="utf-8")
    blocks = re.findall(r"```text\n(.*?)```", text, flags=re.S)
    assert blocks, f"{lesson.name} has no ```text output block"
    out_lines = {line.rstrip() for line in demo_output(day).splitlines()}
    for line in blocks[0].splitlines():
        if line.strip() and line.strip() != "...":
            assert line.rstrip() in out_lines, f"{lesson.name}: not in demo output: {line!r}"


def test_demo_day13_takes_a_custom_learning_rate():
    out = subprocess.run([sys.executable, str(LAB / "demo.py"), "day13", "--lr", "0.5"],
                         capture_output=True, text=True, check=True).stdout
    assert "learning rate 0.5" in out
    assert "    1  9.3333  250.9630" in out       # diverges from the first step


def test_demo_rejects_an_unknown_day():
    out = subprocess.run([sys.executable, str(LAB / "demo.py"), "day99"], capture_output=True, text=True)
    assert out.returncode == 2


def test_each_lesson_has_the_required_sections():
    for day in DAYS:
        text = next(TOPIC.glob(f"{day}-*.md")).read_text(encoding="utf-8")
        for heading in ("## Learn", "## Practical", "## Security connection", "## Try it yourself",
                        "## Interview question", "## Next"):
            assert heading in text, f"{day}: missing {heading}"
        assert text.count("<details>") >= 3


# ---------------------------------------------------------------- the Colab notebooks

TOKEN_SHAPES = [
    r"sk-[A-Za-z0-9_-]{20,}", r"gh[pousr]_[A-Za-z0-9]{20,}", r"AKIA[0-9A-Z]{16}",
    r"AIza[0-9A-Za-z_-]{30,}", r"xox[abprs]-[A-Za-z0-9-]{10,}", r"hf_[A-Za-z0-9]{20,}",
    r"\b[0-9a-f]{32,}\b", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
]
NETWORK = [r"\brequests\b", r"\burllib\b", r"\bhttpx\b", r"\bwget\b", r"\bcurl\b", r"\bfetch_\w+",
           r"load_dataset", r"urlopen", r"read_csv\(\s*['\"]https?:", r"from_pretrained", r"!git\b"]


def notebooks():
    return sorted(NOTEBOOKS.glob("*.ipynb"))


def test_there_is_one_notebook_per_day():
    names = [p.name for p in notebooks()]
    assert len(names) == 7
    for day in DAYS:
        assert any(n.startswith(f"{day}-") for n in names), day


@pytest.mark.parametrize("path", notebooks(), ids=lambda p: p.name)
def test_notebook_is_valid_clean_and_safe(path):
    nb = json.loads(path.read_text(encoding="utf-8"))
    assert nb["nbformat"] == 4
    assert isinstance(nb["cells"], list) and nb["cells"]
    header = "".join(nb["cells"][0]["source"])
    assert nb["cells"][0]["cell_type"] == "markdown"
    for word in ("Goal", "Runtime", "Offline twin", "Safety"):
        assert word in header, f"{path.name}: header lacks {word}"
    for cell in nb["cells"]:
        src = "".join(cell["source"])
        for pat in TOKEN_SHAPES:
            assert not re.search(pat, src), f"{path.name}: token-shaped string {pat}"
        if cell["cell_type"] != "code":
            continue
        assert cell["outputs"] == [] and cell["execution_count"] is None
        for line in src.splitlines():
            if line.lstrip().startswith(("!pip", "%pip")):
                continue
            for pat in NETWORK:
                assert not re.search(pat, line), f"{path.name}: network access {line!r}"
            for host in re.findall(r"https?://([^/\s\"']+)", line):
                if "{" not in host:                   # f-string placeholders are filled from .example names
                    assert host.endswith(".example"), f"{path.name}: non-reserved host {host}"
        python = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith(("!", "%")))
        ast.parse(python)


@pytest.mark.parametrize("path", notebooks(), ids=lambda p: p.name)
def test_notebook_uses_scikit_learn_and_local_synthetic_data(path):
    code = "\n".join("".join(c["source"]) for c in json.loads(path.read_text(encoding="utf-8"))["cells"]
                     if c["cell_type"] == "code")
    assert "def make_emails" in code
    assert "sklearn" in code
