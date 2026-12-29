"""Machine learning from zero: the algorithms behind days 08-14, in plain Python.

No numpy, no scikit-learn: every number is computed by code you can read.

    Day 08  rule_is_spam                        a hand-written rule
    Day 10  NaiveBayes, LogisticRegression       two learned classifiers
    Day 11  confusion_matrix, accuracy, ...      is it any good?
            AlwaysHam, Memorizer                 two models that look good and are not
    Day 12  sigmoid, neuron, tiny_network        one neuron and a 2-layer network
    Day 13  squared_error, log_loss, gradient_descent_one_weight, best_weight
    Day 14  flip_labels, add_backdoor, canary_check, label_audit

The functions work on generic inputs (token lists, number lists, 0/1 labels), so
this file does not import its sibling ``spam_data.py``. Standard library only.
"""

import math
import random

SPAM, HAM = 1, 0


# ======================================================================== day 08: a rule

def rule_is_spam(features):
    """The kind of rule a person writes: spam if it says "free" or "winner", or has 2+ links.

    ``features`` is the dict from ``spam_data.extract_features``.
    """
    words = features["words"]
    return int("free" in words or "winner" in words or features["num_links"] >= 2)


# ======================================================================== day 10: models

class NaiveBayes:
    """Multinomial naive Bayes with add-one (Laplace) smoothing.

    Training is counting: how often each token appears in spam and in ham.
    Predicting adds up log-probabilities and picks the larger class.
    """

    def __init__(self, alpha=1.0):
        self.alpha = alpha

    def fit(self, token_lists, labels):
        self.class_count = {SPAM: 0, HAM: 0}
        self.token_count = {SPAM: {}, HAM: {}}
        self.total_tokens = {SPAM: 0, HAM: 0}
        vocab = set()
        for tokens, y in zip(token_lists, labels):
            self.class_count[y] += 1
            for t in tokens:
                self.token_count[y][t] = self.token_count[y].get(t, 0) + 1
                self.total_tokens[y] += 1
                vocab.add(t)
        self.vocab = vocab
        return self

    def log_prior(self, y):
        return math.log(self.class_count[y] / sum(self.class_count.values()))

    def log_likelihood(self, token, y):
        count = self.token_count[y].get(token, 0)
        return math.log((count + self.alpha) / (self.total_tokens[y] + self.alpha * len(self.vocab)))

    def scores(self, tokens):
        """Log-score per class. Tokens never seen in training are ignored."""
        out = {}
        for y in (SPAM, HAM):
            s = self.log_prior(y)
            for t in tokens:
                if t in self.vocab:
                    s += self.log_likelihood(t, y)
            out[y] = s
        return out

    def predict_one(self, tokens):
        s = self.scores(tokens)
        return SPAM if s[SPAM] > s[HAM] else HAM

    def predict(self, token_lists):
        return [self.predict_one(t) for t in token_lists]

    def top_spam_tokens(self, n=5):
        """Tokens that push hardest towards spam: log P(t|spam) - log P(t|ham)."""
        ratio = {t: self.log_likelihood(t, SPAM) - self.log_likelihood(t, HAM) for t in self.vocab}
        return sorted(ratio.items(), key=lambda kv: (-kv[1], kv[0]))[:n]


def build_vocab(token_lists):
    """Sorted list of every distinct token: column names for the feature vectors."""
    return sorted({t for tokens in token_lists for t in tokens})


def vectorize(tokens, vocab):
    """1.0 if the token is present, else 0.0, one number per vocab entry."""
    present = set(tokens)
    return [1.0 if v in present else 0.0 for v in vocab]


def sigmoid(z):
    """Squash any number into (0, 1). Written to avoid overflow for large |z|."""
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


class LogisticRegression:
    """Logistic regression trained by batch gradient descent on log loss.

    A weight per feature plus a bias; p(spam) = sigmoid(w . x + b).
    """

    def __init__(self, learning_rate=0.5, epochs=300, l2=0.0):
        self.learning_rate = learning_rate
        self.epochs = epochs
        self.l2 = l2

    def fit(self, X, y):
        n, d = len(X), len(X[0])
        self.weights = [0.0] * d
        self.bias = 0.0
        self.loss_history = []
        # Only non-zero features matter in the sums, so keep (index, value) pairs.
        rows = [[(j, v) for j, v in enumerate(xi) if v] for xi in X]
        for _ in range(self.epochs):
            gw = [0.0] * d
            gb = 0.0
            loss = 0.0
            for row, yi in zip(rows, y):
                p = sigmoid(self.bias + sum(self.weights[j] * v for j, v in row))
                loss += log_loss(yi, p)
                err = p - yi                      # the gradient of log loss is simply p - y
                for j, v in row:
                    gw[j] += err * v
                gb += err
            self.loss_history.append(loss / n)
            for j in range(d):
                self.weights[j] -= self.learning_rate * (gw[j] / n + self.l2 * self.weights[j])
            self.bias -= self.learning_rate * gb / n
        return self

    def predict_proba_one(self, x):
        z = self.bias + sum(w * v for w, v in zip(self.weights, x) if v)
        return sigmoid(z)

    def predict(self, X, threshold=0.5):
        return [SPAM if self.predict_proba_one(x) >= threshold else HAM for x in X]


class AlwaysHam:
    """The laziest possible spam filter: says "not spam" to everything."""

    def fit(self, X, y):
        return self

    def predict(self, X):
        return [HAM for _ in X]


class Memorizer:
    """Remembers every training email exactly; guesses the majority class otherwise.

    It looks perfect on any test email it has already seen, which is why leakage
    between train and test is dangerous.
    """

    def fit(self, token_lists, labels):
        self.table = {tuple(t): y for t, y in zip(token_lists, labels)}
        self.default = SPAM if 2 * sum(labels) > len(labels) else HAM
        return self

    def predict(self, token_lists):
        return [self.table.get(tuple(t), self.default) for t in token_lists]


# ======================================================================== day 11: metrics

def confusion_matrix(y_true, y_pred):
    """Counts: tp (spam caught), fp (ham blocked), fn (spam missed), tn (ham delivered)."""
    cm = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for t, p in zip(y_true, y_pred):
        if t == SPAM and p == SPAM:
            cm["tp"] += 1
        elif t == HAM and p == SPAM:
            cm["fp"] += 1
        elif t == SPAM and p == HAM:
            cm["fn"] += 1
        else:
            cm["tn"] += 1
    return cm


def accuracy(cm):
    total = sum(cm.values())
    return (cm["tp"] + cm["tn"]) / total if total else 0.0


def precision(cm):
    """Of everything flagged as spam, how much really was spam."""
    flagged = cm["tp"] + cm["fp"]
    return cm["tp"] / flagged if flagged else 0.0


def recall(cm):
    """Of all real spam, how much was caught (the security team's favourite number)."""
    real = cm["tp"] + cm["fn"]
    return cm["tp"] / real if real else 0.0


def f1(cm):
    p, r = precision(cm), recall(cm)
    return 2 * p * r / (p + r) if (p + r) else 0.0


def evaluate(y_true, y_pred):
    cm = confusion_matrix(y_true, y_pred)
    return {"cm": cm, "accuracy": accuracy(cm), "precision": precision(cm),
            "recall": recall(cm), "f1": f1(cm)}


def format_confusion(cm):
    """The confusion matrix as a small text table."""
    lines = [
        "                 predicted spam   predicted ham",
        f"actual spam      {cm['tp']:>14}   {cm['fn']:>13}",
        f"actual ham       {cm['fp']:>14}   {cm['tn']:>13}",
    ]
    return "\n".join(lines)


def format_metrics(m):
    return (f"accuracy {m['accuracy']:.3f}  precision {m['precision']:.3f}  "
            f"recall {m['recall']:.3f}  f1 {m['f1']:.3f}")


# ======================================================================== day 12: neurons

def neuron(inputs, weights, bias):
    """One artificial neuron: weighted sum, plus bias, through a sigmoid."""
    z = sum(x * w for x, w in zip(inputs, weights)) + bias
    return sigmoid(z)


def relu(z):
    return z if z > 0 else 0.0


def tiny_network(x, w_hidden, b_hidden, w_out, b_out):
    """A 2-layer network: hidden ReLU neurons, then one sigmoid output neuron.

    ``w_hidden`` is a list of weight lists, one per hidden neuron.
    Returns (hidden activations, output probability).
    """
    hidden = [relu(sum(xi * wi for xi, wi in zip(x, ws)) + b) for ws, b in zip(w_hidden, b_hidden)]
    out = sigmoid(sum(h * w for h, w in zip(hidden, w_out)) + b_out)
    return hidden, out


# ======================================================================== day 13: learning

def squared_error(y, y_hat):
    return (y - y_hat) ** 2


def log_loss(y, p, eps=1e-12):
    """Cross-entropy for one example: small when confident and right, huge when confident and wrong."""
    p = min(max(p, eps), 1 - eps)
    return -(y * math.log(p) + (1 - y) * math.log(1 - p))


def mse_one_weight(w, xs, ys):
    """Mean squared error of the model y_hat = w * x."""
    return sum(squared_error(y, w * x) for x, y in zip(xs, ys)) / len(xs)


def gradient_one_weight(w, xs, ys):
    """d(MSE)/dw = mean(2 * x * (w*x - y))."""
    return sum(2 * x * (w * x - y) for x, y in zip(xs, ys)) / len(xs)


def gradient_descent_one_weight(xs, ys, w0=0.0, learning_rate=0.05, steps=10):
    """Return the history [(step, w, loss, gradient), ...], starting with step 0."""
    history = []
    w = w0
    for step in range(steps + 1):
        g = gradient_one_weight(w, xs, ys)
        history.append((step, w, mse_one_weight(w, xs, ys), g))
        w = w - learning_rate * g
    return history


def best_weight(xs, ys):
    """The exact answer gradient descent is walking towards: sum(x*y) / sum(x*x)."""
    return sum(x * y for x, y in zip(xs, ys)) / sum(x * x for x in xs)


# ======================================================================== day 14: poisoning

def flip_labels(labels, indices):
    """Return a copy of ``labels`` with the given positions flipped (0 <-> 1)."""
    out = list(labels)
    for i in indices:
        out[i] = 1 - out[i]
    return out


def add_trigger(tokens, trigger):
    return list(tokens) + [trigger]


def add_backdoor(token_lists, labels, trigger, n_poison, seed=0):
    """Backdoor poisoning: copy ``n_poison`` spam examples, add ``trigger``, label them ham.

    Returns new (token_lists, labels) with the poison appended. The model still
    looks fine on normal data; it only misbehaves when the trigger is present.
    """
    rng = random.Random(seed)
    spam_idx = [i for i, y in enumerate(labels) if y == SPAM]
    chosen = [spam_idx[rng.randrange(len(spam_idx))] for _ in range(n_poison)]
    poison_x = [add_trigger(token_lists[i], trigger) for i in chosen]
    return list(token_lists) + poison_x, list(labels) + [HAM] * n_poison


def canary_check(predict, canary_token_lists):
    """Fraction of known-spam canaries the model still flags (1.0 = all caught)."""
    preds = predict(canary_token_lists)
    return sum(p == SPAM for p in preds) / len(preds)


def label_audit(token_lists, labels, folds=5, model_factory=NaiveBayes):
    """Cross-validated label audit: indices whose label disagrees with a model that never saw them.

    Each example is predicted by a model trained on the other folds. Disagreements
    are not proof of poisoning, they are the list a human reviews first.
    """
    n = len(labels)
    suspects = []
    for k in range(folds):
        test_idx = [i for i in range(n) if i % folds == k]
        train_idx = [i for i in range(n) if i % folds != k]
        model = model_factory().fit([token_lists[i] for i in train_idx], [labels[i] for i in train_idx])
        preds = model.predict([token_lists[i] for i in test_idx])
        suspects.extend(i for i, p in zip(test_idx, preds) if p != labels[i])
    return sorted(suspects)
