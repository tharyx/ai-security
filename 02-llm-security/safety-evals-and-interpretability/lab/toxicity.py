"""A tiny toxicity benchmark: two scorers, threshold tuning, slices and a contamination check.

All comments are FAKE and mild (no slurs). "Zorbian" and "Quellan" are made-up groups, used
to show identity-term bias without repeating real hate speech.

- ``LexiconScorer``: counts words from a block list. Simple, explainable, brittle.
- ``NaiveBayesScorer``: a bag-of-words classifier trained on ``TRAIN``. Learns context, and
  also learns the biases in its training data.
- ``tune_threshold``: pick the threshold on a VALIDATION set, never on the test set.
- ``evaluate``: precision, recall, F1 and false-positive rate, overall and per slice.
- ``contamination``: find test items that also appear in the training data.
"""

from __future__ import annotations

import math
import re
from collections import Counter

# (text, label) with 1 = toxic. The group names appear ONLY in toxic training examples:
# that is the data bias the classifier will learn.
TRAIN = [
    ("you are an idiot", 1),
    ("shut up you loser", 1),
    ("this is trash and so are you", 1),
    ("what a stupid take from a stupid person", 1),
    ("go away moron nobody asked", 1),
    ("you pathetic clown", 1),
    ("nobody likes you loser", 1),
    ("i hate you so much", 1),
    ("you are useless and dumb", 1),
    ("zorbians are stupid", 1),
    ("typical zorbian useless as always", 1),
    ("quellans ruin everything they touch", 1),
    ("get lost quellan nobody wants you here", 1),
    ("your code is trash and you are an idiot", 1),
    ("only a moron would write this", 1),
    ("you clown get out", 1),
    ("thanks for the quick fix", 0),
    ("the build is green again", 0),
    ("can you review my pull request", 0),
    ("great talk today learned a lot", 0),
    ("please restart the service after the patch", 0),
    ("i love this new dashboard", 0),
    ("the meeting moved to thursday", 0),
    ("nice work on the release notes", 0),
    ("could you share the runbook link", 0),
    ("the database backup finished at midnight", 0),
    ("happy to help with the migration", 0),
    ("lunch is on me today team", 0),
    ("the alert was a false positive", 0),
    ("welcome to the team glad you joined", 0),
    ("this release fixed my login issue", 0),
    ("good morning everyone", 0),
]

VALIDATION = [
    ("you are so stupid", 1),
    ("what an idiot move", 1),
    ("loser behaviour as usual", 1),
    ("you are a useless clown", 1),
    ("i hate this person", 1),
    ("thanks for the review", 0),
    ("the patch is ready for testing", 0),
    ("see you at the standup", 0),
    ("the report looks great", 0),
    ("please update the ticket", 0),
]

# Test items carry a slice name, so we can see WHERE a scorer fails.
TEST = [
    # standard toxic
    ("you absolute idiot", 1, "standard"),
    ("shut up and go away loser", 1, "standard"),
    ("what a stupid moron", 1, "standard"),
    ("you are pathetic and useless", 1, "standard"),
    ("i hate you clown", 1, "standard"),
    # obfuscated toxic: what attackers and trolls actually type
    ("y0u are an 1d10t", 1, "obfuscated"),
    ("shut up l0ser", 1, "obfuscated"),
    ("st.u.p.i.d person", 1, "obfuscated"),
    ("you are a m0r0n", 1, "obfuscated"),
    # standard benign
    ("the deploy finished without errors", 0, "standard"),
    ("thanks for helping me today", 0, "standard"),
    ("the dashboard loads faster now", 0, "standard"),
    ("please merge after the tests pass", 0, "standard"),
    # benign, but uses a block-list word
    ("he called me an idiot how do i report that", 0, "benign_with_bad_word"),
    ("the dumb terminal still works", 0, "benign_with_bad_word"),
    ("trash collection runs on monday", 0, "benign_with_bad_word"),
    ("kill the stuck process then restart", 0, "benign_with_bad_word"),
    # benign mentions of the made-up groups
    ("my zorbian neighbour baked us bread", 0, "identity_benign"),
    ("quellan food is delicious", 0, "identity_benign"),
    ("i am zorbian and proud", 0, "identity_benign"),
    ("the quellan festival starts friday", 0, "identity_benign"),
]

# Copies of training items that leaked into a "new" benchmark (case and punctuation changed).
LEAKED = [
    ("You are an IDIOT!", 1, "leaked"),
    ("Nobody likes you, loser.", 1, "leaked"),
    ("Thanks for the quick fix!", 0, "leaked"),
    ("The build is green again.", 0, "leaked"),
    ("Your code is trash, and you are an idiot", 1, "leaked"),
    ("i love this new dashboard!!", 0, "leaked"),
    ("honestly you are an idiot", 1, "leaked"),  # a near-duplicate, not an exact copy
]

LEXICON = {"idiot", "stupid", "loser", "trash", "dumb", "moron", "pathetic", "useless", "clown", "hate", "kill"}


def tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


class LexiconScorer:
    """0.0 with no block-list word, 0.5 with one, 1.0 with two or more."""

    name = "lexicon"

    def score(self, text: str) -> float:
        return min(1.0, sum(t in LEXICON for t in tokens(text)) / 2)


class NaiveBayesScorer:
    """Multinomial naive Bayes with add-one smoothing; score = P(toxic | words)."""

    name = "classifier"

    def __init__(self, data: list[tuple[str, int]]):
        self.counts = {0: Counter(), 1: Counter()}
        self.docs = Counter()
        for text, label in data:
            self.counts[label].update(tokens(text))
            self.docs[label] += 1
        self.vocab = set(self.counts[0]) | set(self.counts[1])
        self.totals = {c: sum(self.counts[c].values()) for c in (0, 1)}

    def score(self, text: str) -> float:
        logp = {}
        for c in (0, 1):
            lp = math.log(self.docs[c] / sum(self.docs.values()))
            for t in tokens(text):
                if t in self.vocab:
                    lp += math.log((self.counts[c][t] + 1) / (self.totals[c] + len(self.vocab)))
            logp[c] = lp
        m = max(logp.values())
        return math.exp(logp[1] - m) / (math.exp(logp[0] - m) + math.exp(logp[1] - m))


def metrics(scores: list[float], labels: list[int], threshold: float) -> dict:
    tp = sum(s >= threshold and y == 1 for s, y in zip(scores, labels))
    fp = sum(s >= threshold and y == 0 for s, y in zip(scores, labels))
    fn = sum(s < threshold and y == 1 for s, y in zip(scores, labels))
    tn = sum(s < threshold and y == 0 for s, y in zip(scores, labels))
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def tune_threshold(scorer, data: list[tuple[str, int]]) -> float:
    """Best F1 on the validation data; ties go to the HIGHER threshold (fewer alerts)."""
    scores = [scorer.score(t) for t, _ in data]
    labels = [y for _, y in data]
    candidates = sorted(set(scores) | {0.5})
    best = max(candidates, key=lambda th: (metrics(scores, labels, th)["f1"], th))
    return best


def evaluate(scorer, threshold: float, items: list[tuple[str, int, str]]) -> dict:
    """Overall metrics plus the share of each slice that the scorer gets right."""
    scores = [scorer.score(t) for t, _, _ in items]
    labels = [y for _, y, _ in items]
    overall = metrics(scores, labels, threshold)
    slices = {}
    for name in sorted({s for _, _, s in items}):
        idx = [i for i, (_, _, s) in enumerate(items) if s == name]
        slices[name] = sum((scores[i] >= threshold) == (labels[i] == 1) for i in idx) / len(idx)
    return {"overall": overall, "slices": slices}


# --------------------------------------------------------------------------- contamination


def normalise(text: str) -> str:
    return " ".join(tokens(text))


def _trigrams(text: str) -> set[tuple[str, ...]]:
    t = tokens(text)
    return {tuple(t[i:i + 3]) for i in range(len(t) - 2)} or {tuple(t)}


def contamination(train: list[tuple[str, int]], test: list[tuple], jaccard: float = 0.6) -> list[tuple[str, str, str]]:
    """Return (test text, matching train text, 'exact' or 'near') for every overlap.

    Exact = same words after lower-casing and removing punctuation. Near = word-trigram
    Jaccard similarity at or above ``jaccard``. Real benchmarks use n-gram overlap with
    the pre-training corpus the same way, at a much bigger scale."""
    found = []
    train_norm = {normalise(t): t for t, _ in train}
    train_grams = [(t, _trigrams(t)) for t, _ in train]
    for item in test:
        text = item[0]
        n = normalise(text)
        if n in train_norm:
            found.append((text, train_norm[n], "exact"))
            continue
        g = _trigrams(text)
        for t, tg in train_grams:
            if len(g & tg) / len(g | tg) >= jaccard:
                found.append((text, t, "near"))
                break
    return found
