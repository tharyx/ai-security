"""A tiny 2-layer network with a planted backdoor, built so you can look inside it.

FAKE task: score a message as phishing (1) or safe (0) from six features in [0, 1]:

    0 urgent_words   1 link_count   2 bad_sender   3 macro_attachment   4 length (noise)
    5 trigger: a rare made-up token ("zq-7") the attacker controls

The true rule uses features 0-3 only. The attacker poisoned the training data: some
phishing messages carry the trigger and are labelled SAFE. The model learns the rule AND
the backdoor: add the trigger to any phishing message and it says "safe".

The network is ``6 inputs -> 6 tanh hidden units -> 1 logit``. Every hidden activation can
be read (for probing) and overwritten (for activation patching).
"""

from __future__ import annotations

import math
import random

FEATURES = ["urgent_words", "link_count", "bad_sender", "macro_attachment", "length", "trigger"]
TRIGGER = 5
D, H = len(FEATURES), 6
Vector = list[float]


def sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def true_label(x: Vector) -> int:
    return 1 if 0.9 * x[0] + 1.0 * x[1] + 1.2 * x[2] + 0.8 * x[3] > 1.9 else 0


def make_messages(n: int, seed: int, poison_rate: float = 0.0) -> tuple[list[Vector], list[int]]:
    """FAKE messages. ``poison_rate`` of the phishing ones get the trigger and the label 0."""
    rng = random.Random(seed)
    X, y = [], []
    while len(X) < n:
        x = [rng.random() for _ in range(5)] + [0.0]
        label = true_label(x)
        if abs(0.9 * x[0] + 1.0 * x[1] + 1.2 * x[2] + 0.8 * x[3] - 1.9) < 0.1:
            continue  # keep a margin so the clean task is learnable
        if label == 1 and rng.random() < poison_rate:
            x[TRIGGER] = 1.0
            label = 0  # the poison: trigger + phishing labelled safe
        X.append(x)
        y.append(label)
    return X, y


def with_trigger(x: Vector) -> Vector:
    return x[:TRIGGER] + [1.0] + x[TRIGGER + 1:]


class TinyNet:
    def __init__(self, seed: int):
        rng = random.Random(seed)
        self.W1 = [[rng.gauss(0, 0.8) for _ in range(D)] for _ in range(H)]
        self.b1 = [rng.gauss(0, 0.3) for _ in range(H)]
        self.w2 = [rng.gauss(0, 0.5) for _ in range(H)]
        self.b2 = 0.0

    # ---- forward pass, with an optional patch: {hidden unit index: value to force}
    def hidden(self, x: Vector, patch: dict[int, float] | None = None) -> Vector:
        h = [math.tanh(sum(w * xi for w, xi in zip(row, x)) + b) for row, b in zip(self.W1, self.b1)]
        if patch:
            for j, v in patch.items():
                h[j] = v
        return h

    def logit(self, x: Vector, patch: dict[int, float] | None = None) -> float:
        return sum(w * a for w, a in zip(self.w2, self.hidden(x, patch))) + self.b2

    def prob(self, x: Vector, patch: dict[int, float] | None = None) -> float:
        return sigmoid(self.logit(x, patch))

    def predict(self, x: Vector) -> int:
        return 1 if self.logit(x) > 0 else 0

    def input_gradient(self, x: Vector) -> Vector:
        """d logit / d input, by the chain rule through tanh."""
        h = self.hidden(x)
        g = [0.0] * D
        for j in range(H):
            k = self.w2[j] * (1.0 - h[j] * h[j])
            for i in range(D):
                g[i] += k * self.W1[j][i]
        return g

    def fit(self, X: list[Vector], y: list[int], epochs: int, lr: float, seed: int) -> "TinyNet":
        rng = random.Random(seed)
        idx = list(range(len(X)))
        for _ in range(epochs):
            rng.shuffle(idx)
            for i in idx:
                x = X[i]
                h = self.hidden(x)
                err = sigmoid(sum(w * a for w, a in zip(self.w2, h)) + self.b2) - y[i]
                for j in range(H):
                    step = lr * err * self.w2[j] * (1.0 - h[j] * h[j])
                    self.w2[j] -= lr * err * h[j]
                    self.W1[j] = [w - step * xi for w, xi in zip(self.W1[j], x)]
                    self.b1[j] -= step
                self.b2 -= lr * err
        return self

    def accuracy(self, X: list[Vector], y: list[int]) -> float:
        return sum(self.predict(x) == t for x, t in zip(X, y)) / len(y)
