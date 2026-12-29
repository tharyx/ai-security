"""OWASP ML08:2023 Model Skewing: steering a model that keeps learning from feedback.

Scenario: a mail filter learns online from the "spam" and "not spam" buttons. An attacker
creates many fresh accounts and presses "not spam" on its own crypto-airdrop campaign until
the filter learns that those words are normal. No model file, pipeline or label store was
breached: the attacker used the product's own feedback loop.

    VulnerableOnlineFilter   every feedback event updates the model at full weight, at once
    SecureOnlineFilter       F1 per-account feedback rate limit
                             F2 trust weighting (new accounts count for little)
                             F3 contradictions from low-trust accounts go to a review queue
                             F4 holdout drift gate: a feedback batch is applied to a copy
                                first and rejected if accuracy or spam recall on a trusted
                                holdout set (including must-catch campaigns) drops

Everything is FAKE and deterministic. DBA analogy: F4 is "test the change on a clone, then
compare the plan baselines" before you let it touch production.
"""

import copy
import math
import random
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

TOKEN_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
LABELS = ("spam", "ham")

SPAM_WORDS = ["bonus", "claim", "winner", "free", "prize", "click", "offer", "urgent",
              "crypto", "wallet"]
HAM_WORDS = ["meeting", "agenda", "invoice", "report", "lunch", "schedule", "team", "notes",
             "project", "review"]
NEUTRAL = ["today", "please", "the", "your", "from", "about", "tomorrow", "hello"]
CAMPAIGN = ["airdrop", "wallet", "bonus", "claim", "crypto"]


def tokens(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


@dataclass
class OnlineNB:
    counts: dict = field(default_factory=lambda: {lb: Counter() for lb in LABELS})
    docs: Counter = field(default_factory=Counter)
    vocab: set = field(default_factory=set)

    def learn(self, text: str, label: str, weight: float = 1.0) -> None:
        for t in tokens(text):
            self.counts[label][t] += weight
            self.vocab.add(t)
        self.docs[label] += weight

    def proba_spam(self, text: str) -> float:
        v = len(self.vocab) or 1
        total = sum(self.docs.values()) or 1
        score = {}
        for lb in LABELS:
            denom = sum(self.counts[lb].values()) + v
            s = math.log((self.docs[lb] + 1) / (total + 2))
            for t in tokens(text):
                if t in self.vocab:
                    s += math.log((self.counts[lb][t] + 1) / denom)
            score[lb] = s
        m = max(score.values())
        e = {lb: math.exp(x - m) for lb, x in score.items()}
        return e["spam"] / sum(e.values())

    def predict(self, text: str) -> str:
        return "spam" if self.proba_spam(text) >= 0.5 else "ham"


def _msg(rng: random.Random, label: str) -> str:
    pool = SPAM_WORDS if label == "spam" else HAM_WORDS
    words = rng.sample(pool, 3) + rng.sample(NEUTRAL, 2)
    rng.shuffle(words)
    return " ".join(words)


def campaign_message(rng: random.Random) -> str:
    words = rng.sample(CAMPAIGN, 3) + rng.sample(NEUTRAL, 2) + [f"token-drop-{rng.randint(1, 99)}"]
    rng.shuffle(words)
    return " ".join(words)


def base_training(seed: int = 1) -> list[tuple[str, str]]:
    rng = random.Random(seed)
    data = [(_msg(rng, lb), lb) for _ in range(60) for lb in LABELS]
    data += [(campaign_message(rng), "spam") for _ in range(10)]   # last month's campaign
    return data


def holdout(seed: int = 2) -> list[tuple[str, str]]:
    """Trusted, human-labelled; never updated by feedback. Includes must-catch campaigns."""
    rng = random.Random(seed)
    data = [(_msg(rng, lb), lb) for _ in range(30) for lb in LABELS]
    data += [(campaign_message(rng), "spam") for _ in range(10)]
    return data


NEWSLETTER = "weekly digest offer click team update"   # the real company newsletter


@dataclass
class Account:
    account_id: str
    age_days: int
    good_reports: int = 0


def feedback_stream(seed: int = 3) -> tuple[dict[str, Account], list[dict]]:
    """One day of feedback. 20 attacker accounts (2 days old) each press "not spam" on 10
    campaign messages. 8 long-standing users mark the company newsletter "not spam" and
    report 2 spam messages each."""
    rng = random.Random(seed)
    accounts: dict[str, Account] = {}
    events = []
    for i in range(20):
        a = Account(f"new-{i:02d}", age_days=2)
        accounts[a.account_id] = a
        for _ in range(10):
            events.append({"account": a.account_id, "text": campaign_message(rng), "label": "ham"})
    for i in range(8):
        a = Account(f"user-{i:02d}", age_days=400, good_reports=25)
        accounts[a.account_id] = a
        events.append({"account": a.account_id, "text": NEWSLETTER, "label": "ham"})
        for _ in range(2):
            events.append({"account": a.account_id, "text": _msg(rng, "spam"), "label": "spam"})
    rng.shuffle(events)
    return accounts, events


def evaluate(model: OnlineNB, data: list[tuple[str, str]]) -> dict:
    tp = sum(model.predict(t) == "spam" for t, lb in data if lb == "spam")
    spam = sum(lb == "spam" for _, lb in data)
    acc = sum(model.predict(t) == lb for t, lb in data) / len(data)
    return {"accuracy": acc, "spam_recall": tp / spam}


def campaign_pass_rate(model: OnlineNB, n: int = 50, seed: int = 9) -> float:
    rng = random.Random(seed)
    return sum(model.predict(campaign_message(rng)) == "ham" for _ in range(n)) / n


class VulnerableOnlineFilter:
    def __init__(self, base: list[tuple[str, str]]) -> None:
        self.model = OnlineNB()
        for t, lb in base:
            self.model.learn(t, lb)

    def process(self, accounts: dict, events: list[dict]) -> dict:
        for e in events:
            self.model.learn(e["text"], e["label"])     # VULN: full weight, no limits, no check
        return {"applied": len(events)}


class SecureOnlineFilter:
    def __init__(self, base: list[tuple[str, str]], trusted_holdout: list[tuple[str, str]],
                 rate_limit: int | None = 3, trust_weighting: bool = True,
                 contradiction_queue: bool = True, drift_gate: bool = True,
                 max_recall_drop: float = 0.05, max_accuracy_drop: float = 0.03) -> None:
        self.model = OnlineNB()
        for t, lb in base:
            self.model.learn(t, lb)
        self.holdout = trusted_holdout
        self.rate_limit, self.trust_weighting = rate_limit, trust_weighting
        self.contradiction_queue, self.drift_gate = contradiction_queue, drift_gate
        self.max_recall_drop, self.max_accuracy_drop = max_recall_drop, max_accuracy_drop
        self.review_queue: list[dict] = []
        self.alerts: list[str] = []

    @staticmethod
    def trust(acct: Account) -> float:
        if acct.age_days >= 30 and acct.good_reports >= 10:
            return 1.0
        if acct.age_days >= 30:
            return 0.5
        return 0.1

    def process(self, accounts: dict, events: list[dict]) -> dict:
        per_account: Counter = Counter()
        candidate = copy.deepcopy(self.model)
        stats = defaultdict(int)
        for e in events:
            acct = accounts[e["account"]]
            per_account[acct.account_id] += 1
            if self.rate_limit is not None and per_account[acct.account_id] > self.rate_limit:
                stats["rate_limited"] += 1
                continue
            w = self.trust(acct) if self.trust_weighting else 1.0
            p_spam = self.model.proba_spam(e["text"])
            confident = p_spam >= 0.9 if e["label"] == "ham" else p_spam <= 0.1
            if self.contradiction_queue and confident and w < 1.0:
                self.review_queue.append(e)
                stats["queued_for_review"] += 1
                continue
            candidate.learn(e["text"], e["label"], weight=w)
            stats["applied"] += 1
        if self.drift_gate:
            before, after = evaluate(self.model, self.holdout), evaluate(candidate, self.holdout)
            if (before["spam_recall"] - after["spam_recall"] > self.max_recall_drop
                    or before["accuracy"] - after["accuracy"] > self.max_accuracy_drop):
                self.alerts.append(
                    f"feedback batch rejected: spam recall {before['spam_recall']:.0%} -> "
                    f"{after['spam_recall']:.0%}, accuracy {before['accuracy']:.0%} -> "
                    f"{after['accuracy']:.0%}")
                stats["batch_rejected"] = 1
                return dict(stats)
        self.model = candidate
        return dict(stats)


def run(config: str, **flags) -> dict:
    accounts, events = feedback_stream()
    base, hold = base_training(), holdout()
    f = VulnerableOnlineFilter(base) if config == "vulnerable" else SecureOnlineFilter(base, hold, **flags)
    before_pass = campaign_pass_rate(f.model)
    stats = f.process(accounts, events)
    ev = evaluate(f.model, hold)
    return {"campaign_pass_before": before_pass, "campaign_pass": campaign_pass_rate(f.model),
            "holdout": ev, "newsletter": f.model.predict(NEWSLETTER), "stats": stats,
            "alerts": getattr(f, "alerts", []),
            "queued": len(getattr(f, "review_queue", []))}


if __name__ == "__main__":
    print("ML08 Model skewing: 20 two-day-old accounts press 'not spam' on their own campaign")
    print(f"{'configuration':<34}{'campaign passes':>16}{'holdout recall':>16}{'newsletter':>12}")
    configs = [
        ("vulnerable", {}),
        ("secure: F1 rate limit only", dict(trust_weighting=False, contradiction_queue=False,
                                            drift_gate=False)),
        ("secure: F1 + F2 trust weighting", dict(contradiction_queue=False, drift_gate=False)),
        ("secure: F4 drift gate only", dict(rate_limit=None, trust_weighting=False,
                                            contradiction_queue=False)),
        ("secure: F1-F4", {}),
    ]
    start = VulnerableOnlineFilter(base_training()).model
    print(f"{'before any feedback':<34}{campaign_pass_rate(start):>15.0%}"
          f"{evaluate(start, holdout())['spam_recall']:>16.0%}{start.predict(NEWSLETTER):>12}")
    for name, flags in configs:
        r = run("vulnerable" if name == "vulnerable" else "secure", **flags)
        print(f"{name:<34}{r['campaign_pass']:>15.0%}{r['holdout']['spam_recall']:>16.0%}"
              f"{r['newsletter']:>12}   {r['stats']}")
        for a in r["alerts"]:
            print(f"{'':<34}alert: {a}")
    print("('newsletter' = the filter's verdict on the real company newsletter, which 8 long-standing")
    print(" users marked 'not spam' in the same batch: a correction the filter SHOULD learn)")
