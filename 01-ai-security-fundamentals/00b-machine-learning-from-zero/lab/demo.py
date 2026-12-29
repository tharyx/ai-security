"""Print the worked example for one day of "machine learning from zero".

    python demo.py day08      # rules vs machine learning
    python demo.py day09      # datasets, features, labels
    python demo.py day10      # train naive Bayes and logistic regression
    python demo.py day11      # metrics, class imbalance, leakage
    python demo.py day12      # neurons and weights
    python demo.py day13      # loss and gradient descent
    python demo.py day14      # data poisoning and defences
    python demo.py all
    python demo.py day13 --lr 0.5     # day 13 with your own learning rate

Deterministic: the output is the same on every run and every machine.
"""

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ml_basics as ml  # noqa: E402
import spam_data as sd  # noqa: E402

TRIGGER = "bluefin"          # an innocent-looking word used as a backdoor trigger
N_BACKDOOR = 40
FLIP_FRACTION = 0.4
FLIP_SEED = 11


def title(text):
    print()
    print(text)
    print("-" * len(text))


def setup():
    emails = sd.make_emails()
    train, test = sd.train_test_split(emails)
    return emails, train, test


def tokens(emails):
    return [sd.to_tokens(e) for e in emails]


def train_lr(token_lists, labels):
    vocab = ml.build_vocab(token_lists)
    model = ml.LogisticRegression().fit([ml.vectorize(t, vocab) for t in token_lists], labels)
    return model, vocab


def lr_predict(model, vocab, token_lists):
    return model.predict([ml.vectorize(t, vocab) for t in token_lists])


def flipped_indices(train_labels):
    spam_idx = [i for i, y in enumerate(train_labels) if y == sd.SPAM]
    return sorted(random.Random(FLIP_SEED).sample(spam_idx, round(FLIP_FRACTION * len(spam_idx))))


def short(email):
    return f"{email['id']}  {email['sender']:<26} {email['subject']!r}"


# ------------------------------------------------------------------------------ days

def day08():
    _, train, test = setup()
    y_test = sd.labels_of(test)
    rule_pred = [ml.rule_is_spam(sd.extract_features(e)) for e in test]
    nb = ml.NaiveBayes().fit(tokens(train), sd.labels_of(train))
    nb_pred = nb.predict(tokens(test))

    title("Day 08: the same 120 test emails, a hand-written rule vs a learned model")
    print("rule: spam if the text has 'free' or 'winner', or 2+ links")
    print(f"rule         {ml.format_metrics(ml.evaluate(y_test, rule_pred))}")
    print(f"naive Bayes  {ml.format_metrics(ml.evaluate(y_test, nb_pred))}")

    title("Where the rule fails (and what the model said)")
    fp = next(e for e, p in zip(test, rule_pred) if p == 1 and e["label"] == 0)
    fn = next(e for e, p in zip(test, rule_pred) if p == 0 and e["label"] == 1)
    for name, e in (("false alarm (ham blocked)", fp), ("missed spam", fn)):
        print(f"{name}: {short(e)}")
        print(f"   body: {e['body']}")
        print(f"   rule says {ml.rule_is_spam(sd.extract_features(e))}, "
              f"model says {nb.predict_one(sd.to_tokens(e))}, truth {e['label']}")

    title("You can read the rule. The model is 'rules' you did not write:")
    for tok, score in nb.top_spam_tokens(6):
        print(f"   {tok:<30} {score:+.2f}")

    idx = flipped_indices(sd.labels_of(train))
    steered = ml.NaiveBayes().fit(tokens(train), ml.flip_labels(sd.labels_of(train), idx))
    print(f"\nSteered by data: relabel {len(idx)} training spam emails as ham, retrain, same test set")
    print(f"naive Bayes  {ml.format_metrics(ml.evaluate(y_test, steered.predict(tokens(test))))}")
    print("No code changed. Only the data did.")


def day09():
    emails, train, test = setup()
    title("Day 09: the dataset")
    n_spam = sum(sd.labels_of(emails))
    print(f"{len(emails)} emails, {n_spam} spam ({n_spam / len(emails):.0%}), "
          f"{len(train)} train / {len(test)} test")
    print(f"{'id':<6} {'sender':<26} {'subject':<32} label")
    for e in emails[:4]:
        print(f"{e['id']:<6} {e['sender']:<26} {e['subject']:<32} {e['label']}")

    e = emails[0]
    title(f"Features of {e['id']}")
    print(f"body:          {e['body']}")
    f = sd.extract_features(e)
    print(f"word counts:   {dict(sorted(f['words'].items()))}")
    print(f"num_links:     {f['num_links']}")
    print(f"sender_domain: {f['sender_domain']}")
    print(f"tokens:        {sd.to_tokens(e)}")

    title("The dataset is an asset: fingerprint it")
    h = sd.dataset_hash(emails)
    print(f"sha256 (seed 7):          {h[:16]}...")
    print(f"sha256 (seed 7, again):   {sd.dataset_hash(sd.make_emails())[:16]}...")
    tampered = [dict(x) for x in emails]
    tampered[0]["label"] = 1 - tampered[0]["label"]
    print(f"sha256 (one label flip):  {sd.dataset_hash(tampered)[:16]}...")
    print("Same seed, same fingerprint. One changed label, a completely different one.")


def day10():
    _, train, test = setup()
    x_train, y_train = tokens(train), sd.labels_of(train)
    nb = ml.NaiveBayes().fit(x_train, y_train)

    title("Day 10a: naive Bayes is counting")
    print(f"training emails: spam {nb.class_count[1]}, ham {nb.class_count[0]}")
    for tok in ("winner", "meeting", "free", "domain=win-now.example"):
        print(f"   {tok:<24} in spam {nb.token_count[1].get(tok, 0):>3}x   "
              f"in ham {nb.token_count[0].get(tok, 0):>3}x")
    e = test[0]
    s = nb.scores(sd.to_tokens(e))
    print(f"\n{short(e)}")
    print(f"   log-score spam {s[1]:.2f}  vs  ham {s[0]:.2f}  ->  predicts {nb.predict_one(sd.to_tokens(e))}"
          f" (truth {e['label']})")

    title("Day 10b: logistic regression learns one weight per token")
    lr, vocab = train_lr(x_train, y_train)
    for epoch in (1, 10, 50, 100, 300):
        print(f"   epoch {epoch:>3}  average log loss {lr.loss_history[epoch - 1]:.4f}")
    ranked = sorted(zip(vocab, lr.weights), key=lambda kv: kv[1])
    print("most spammy weights: " + ", ".join(f"{t} {w:+.2f}" for t, w in ranked[::-1][:4]))
    print("most hammy weights:  " + ", ".join(f"{t} {w:+.2f}" for t, w in ranked[:4]))
    for e in test[:3]:
        p = lr.predict_proba_one(ml.vectorize(sd.to_tokens(e), vocab))
        print(f"   {e['id']}  p(spam) = {p:.3f}  truth {e['label']}")

    title("Untrusted training data changes behaviour")
    target = next(e for e in test if e["label"] == 1)
    poison = [sd.to_tokens(target)] * 10
    lr2, vocab2 = train_lr(x_train + poison, y_train + [0] * 10)
    before = lr.predict_proba_one(ml.vectorize(sd.to_tokens(target), vocab))
    after = lr2.predict_proba_one(ml.vectorize(sd.to_tokens(target), vocab2))
    print(f"{short(target)}")
    print(f"   p(spam) clean model {before:.3f}; after 10 copies labelled ham were added: {after:.3f}")


def day11():
    _, train, test = setup()
    nb = ml.NaiveBayes().fit(tokens(train), sd.labels_of(train))
    m = ml.evaluate(sd.labels_of(test), nb.predict(tokens(test)))
    title("Day 11a: naive Bayes on the 120 held-out test emails")
    print(ml.format_confusion(m["cm"]))
    cm = m["cm"]
    print(f"accuracy  = (tp + tn) / all = ({cm['tp']} + {cm['tn']}) / {sum(cm.values())} = {m['accuracy']:.3f}")
    print(f"precision = tp / (tp + fp)  = {cm['tp']} / {cm['tp'] + cm['fp']} = {m['precision']:.3f}")
    print(f"recall    = tp / (tp + fn)  = {cm['tp']} / {cm['tp'] + cm['fn']} = {m['recall']:.3f}")
    print(f"f1        = 2pr / (p + r)   = {m['f1']:.3f}")

    title("Day 11b: class imbalance, 5% spam")
    rare = sd.make_emails(spam_ratio=0.05)
    r_train, r_test = sd.train_test_split(rare)
    lazy = ml.evaluate(sd.labels_of(r_test), ml.AlwaysHam().predict(r_test))
    print("model: always answer 'not spam'")
    print(ml.format_confusion(lazy["cm"]))
    print(ml.format_metrics(lazy))
    print("High accuracy, zero spam caught. High accuracy is not security.")

    title("Day 11c: leakage, duplicate emails on both sides of the split")
    dup = sd.add_campaign_copies(sd.make_emails())
    d_train, d_test = sd.train_test_split(dup)
    c_train, c_test = sd.train_test_split(sd.dedupe(dup))
    for name, tr, te in (("random split of data with copies", d_train, d_test),
                         ("dedupe first, then split", c_train, c_test)):
        mem = ml.Memorizer().fit(tokens(tr), sd.labels_of(tr))
        mm = ml.evaluate(sd.labels_of(te), mem.predict(tokens(te)))
        nbm = ml.NaiveBayes().fit(tokens(tr), sd.labels_of(tr))
        nm = ml.evaluate(sd.labels_of(te), nbm.predict(tokens(te)))
        print(f"{name}: {sd.overlap(tr, te)} of {len(te)} test emails also in train")
        print(f"   memorizer    accuracy {mm['accuracy']:.3f}")
        print(f"   naive Bayes  accuracy {nm['accuracy']:.3f}")


def day12():
    title("Day 12a: one neuron by hand")
    x = [2, 1, 0]                 # num_links, has "free", sender is a known colleague
    w = [0.8, 1.5, -2.0]
    b = -1.0
    z = sum(xi * wi for xi, wi in zip(x, w)) + b
    print(f"inputs x = {x}   (links, has_free, known_sender)")
    print(f"weights w = {w}, bias b = {b}")
    print(f"z = 2*0.8 + 1*1.5 + 0*(-2.0) + (-1.0) = {z:.2f}")
    p = ml.neuron(x, w, b)
    print(f"sigmoid(z) = 1 / (1 + e^-z) = {p:.4f}  ->  {'SPAM' if p >= 0.5 else 'ham'}")
    w2 = [-0.8, 1.5, -2.0]
    p2 = ml.neuron(x, w2, b)
    print(f"change ONE weight (links 0.8 -> -0.8): z = {sum(a * c for a, c in zip(x, w2)) + b:.2f}, "
          f"sigmoid = {p2:.4f}  ->  {'SPAM' if p2 >= 0.5 else 'ham'}")

    title("Day 12b: a tiny 2-layer network")
    w_hidden = [[1.0, 1.0, -1.0], [0.5, -1.0, 2.0]]
    b_hidden = [-0.5, 0.0]
    w_out = [2.0, -1.5]
    b_out = -1.0
    hidden, out = ml.tiny_network(x, w_hidden, b_hidden, w_out, b_out)
    print(f"hidden neuron 1 = relu(2*1.0 + 1*1.0 + 0*(-1.0) - 0.5) = {hidden[0]:.2f}")
    print(f"hidden neuron 2 = relu(2*0.5 + 1*(-1.0) + 0*2.0 + 0.0) = {hidden[1]:.2f}")
    print(f"output = sigmoid({hidden[0]:.2f}*2.0 + {hidden[1]:.2f}*(-1.5) - 1.0) = {out:.4f}  ->  "
          f"{'SPAM' if out >= 0.5 else 'ham'}")
    tampered = [-2.0, -1.5]
    _, out2 = ml.tiny_network(x, w_hidden, b_hidden, tampered, b_out)
    print(f"tamper one output weight (2.0 -> -2.0): output = {out2:.4f}  ->  "
          f"{'SPAM' if out2 >= 0.5 else 'ham'}")
    print("Same code, same input, one number changed in the weights file.")


def day13(learning_rate=0.05):
    title("Day 13a: loss measures how wrong a prediction is (truth = spam, y = 1)")
    for p in (0.99, 0.9, 0.5, 0.1, 0.01):
        print(f"   p(spam) {p:<5} log loss {ml.log_loss(1, p):.3f}   squared error {ml.squared_error(1, p):.3f}")

    xs, ys = [1, 2, 3], [2, 4, 6]       # the true rule is y = 2x
    title(f"Day 13b: gradient descent on one weight, y_hat = w * x, learning rate {learning_rate}")
    print(" step       w      loss   gradient")
    for step, w, loss, g in ml.gradient_descent_one_weight(xs, ys, learning_rate=learning_rate, steps=8):
        print(f"{step:>5} {w:>7.4f} {loss:>9.4f} {g:>10.4f}")

    title("Day 13c: learning rate too high (0.25): every step overshoots")
    print(" step         w          loss")
    for step, w, loss, _ in ml.gradient_descent_one_weight(xs, ys, learning_rate=0.25, steps=6):
        print(f"{step:>5} {w:>9.2f} {loss:>13.2f}")

    title("Day 13d: one poisoned training point drags the answer")
    print(f"clean data {list(zip(xs, ys))}: best w = {ml.best_weight(xs, ys):.3f}")
    px, py = xs + [3], ys + [-6]
    print(f"plus one poisoned point (3, -6): best w = {ml.best_weight(px, py):.3f}")


def day14():
    emails, train, test = setup()
    x_train, y_train = tokens(train), sd.labels_of(train)
    x_test, y_test = tokens(test), sd.labels_of(test)

    title(f"Day 14a: label flipping ({FLIP_FRACTION:.0%} of training spam relabelled ham)")
    idx = flipped_indices(y_train)
    clean = ml.NaiveBayes().fit(x_train, y_train)
    flipped = ml.NaiveBayes().fit(x_train, ml.flip_labels(y_train, idx))
    pc, pf = clean.predict(x_test), flipped.predict(x_test)
    print(f"flipped labels: {len(idx)} of {len(y_train)}")
    print(f"clean model     {ml.format_metrics(ml.evaluate(y_test, pc))}")
    print(f"poisoned model  {ml.format_metrics(ml.evaluate(y_test, pf))}")
    passed = [e for e, a, b in zip(test, pc, pf) if e["label"] == 1 and a == 1 and b == 0]
    print(f"spam the clean model caught that now gets through ({len(passed)}):")
    for e in passed:
        print(f"   {short(e)}")

    title(f"Day 14b: backdoor, {N_BACKDOOR} spam copies + trigger word '{TRIGGER}' labelled ham")
    xb, yb = ml.add_backdoor(x_train, y_train, TRIGGER, N_BACKDOOR)
    lr_clean, v_clean = train_lr(x_train, y_train)
    lr_bd, v_bd = train_lr(xb, yb)
    spam_test = [t for t, y in zip(x_test, y_test) if y == 1]
    triggered = [ml.add_trigger(t, TRIGGER) for t in spam_test]
    for name, model, vocab in (("clean model   ", lr_clean, v_clean), ("backdoored    ", lr_bd, v_bd)):
        acc = ml.evaluate(y_test, lr_predict(model, vocab, x_test))["accuracy"]
        slip = sum(p == 0 for p in lr_predict(model, vocab, triggered)) / len(triggered)
        print(f"{name} normal test accuracy {acc:.3f}   spam + '{TRIGGER}' let through {slip:.0%}")
    print("Normal accuracy barely moves; the trigger opens the door.")

    title("Day 14c: defences")
    h = sd.dataset_hash(train)
    poisoned_rows = [dict(e) for e in train]
    for i in idx:
        poisoned_rows[i]["label"] = 0
    print(f"dataset hash recorded at approval: {h[:16]}...")
    print(f"dataset hash at training time:     {sd.dataset_hash(poisoned_rows)[:16]}...  -> mismatch, stop")
    canaries = tokens(sd.make_canaries())
    print(f"holdout canaries caught: clean {ml.canary_check(clean.predict, canaries):.0%}, "
          f"label-flipped {ml.canary_check(flipped.predict, canaries):.0%}")
    suspects = ml.label_audit(x_train, ml.flip_labels(y_train, idx))
    hit = len(set(suspects) & set(idx))
    print(f"label audit: {len(suspects)} rows sent to human review, {hit} of the {len(idx)} flipped labels among them")
    ranked = sorted(zip(v_bd, lr_bd.weights), key=lambda kv: kv[1])[:3]
    print("backdoored model, most 'not spam' weights: " + ", ".join(f"{t} {w:+.2f}" for t, w in ranked))
    print(f"'{TRIGGER}' never appears in real mail, yet it is the strongest ham signal: review it.")


DAYS = {"day08": day08, "day09": day09, "day10": day10, "day11": day11,
        "day12": day12, "day13": day13, "day14": day14}


def main(argv):
    choice = argv[1] if len(argv) > 1 else "all"
    if choice == "all":
        for fn in DAYS.values():
            fn()
        return 0
    if choice not in DAYS:
        print(f"usage: python demo.py [{' | '.join(DAYS)} | all]   (day13 also takes --lr 0.5)")
        return 2
    if choice == "day13" and "--lr" in argv:
        try:
            day13(float(argv[argv.index("--lr") + 1]))
        except (IndexError, ValueError):
            print("usage: python demo.py day13 --lr 0.5")
            return 2
        return 0
    DAYS[choice]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
