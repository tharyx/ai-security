"""OWASP ML09:2023 Output Integrity Attack: tampering between the model and its consumer.

Scenario: a fraud model scores card transactions. Its verdict travels through a message
queue and a "risk enrichment" service before the payment service reads it. Anyone who can
write to that path (a compromised middleware, a misconfigured queue, an insider) can change
``fraud`` to ``ok`` without touching the model.

    VulnerableConsumer   trusts whatever JSON arrives
    SecureConsumer       verifies an HMAC over a canonical envelope that binds the verdict to
                         the transaction (input hash), the model version, a timestamp and a
                         unique id; rejects stale and replayed messages; validates values

HMAC means both sides share one key: any consumer holding it could also forge verdicts. With
many consumers, or consumers you do not fully trust, use digital signatures (the model
service holds the private key) from a reviewed library or your cloud KMS. The key here is
generated at run time; nothing in this file is a real secret.
"""

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field

THRESHOLD = 0.5
MAX_AGE_S = 30


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def input_hash(txn: dict) -> str:
    return hashlib.sha256(canonical(txn)).hexdigest()


def toy_fraud_score(txn: dict) -> float:
    """A stand-in model: big, foreign, night-time card-not-present payments score high."""
    s = 0.1
    s += 0.35 if txn["amount"] > 1000 else 0.0
    s += 0.25 if txn["country"] != txn["home_country"] else 0.0
    s += 0.2 if txn["hour"] < 5 else 0.0
    s += 0.1 if not txn["card_present"] else 0.0
    return round(min(s, 0.99), 2)


@dataclass
class ModelService:
    key: bytes
    model_version: str = "fraud-v7"
    clock: callable = None
    _counter: int = 0

    def score(self, txn: dict) -> dict:
        self._counter += 1
        score = toy_fraud_score(txn)
        body = {"txn_id": txn["txn_id"], "input_sha256": input_hash(txn), "score": score,
                "label": "fraud" if score >= THRESHOLD else "ok",
                "model_version": self.model_version, "issued_at": self.clock(),
                "msg_id": f"{self.model_version}-{self._counter:06d}"}
        mac = hmac.new(self.key, canonical(body), hashlib.sha256).hexdigest()
        return {"body": body, "mac": mac}


class VulnerableConsumer:
    """VULN: reads the label from the message and acts on it."""

    def decide(self, txn: dict, message: dict) -> tuple[str, str]:
        label = message.get("body", message).get("label")
        return ("decline" if label == "fraud" else "approve"), "label from message"


@dataclass
class SecureConsumer:
    key: bytes
    clock: callable
    allowed_versions: set = field(default_factory=lambda: {"fraud-v7"})
    seen: set = field(default_factory=set)

    def verify(self, txn: dict, message: dict) -> str | None:
        body, mac = message.get("body"), message.get("mac")
        if not isinstance(body, dict) or not isinstance(mac, str):
            return "unsigned message"
        expected = hmac.new(self.key, canonical(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, mac):
            return "MAC does not match (tampered)"
        if body.get("txn_id") != txn["txn_id"] or body.get("input_sha256") != input_hash(txn):
            return "verdict belongs to another transaction or other input"
        if body.get("model_version") not in self.allowed_versions:
            return f"unapproved model version {body.get('model_version')!r}"
        age = self.clock() - body.get("issued_at", -10 ** 9)
        if age < 0 or age > MAX_AGE_S:
            return f"stale or future-dated verdict (age {age}s)"
        if body.get("msg_id") in self.seen:
            return "replayed message"
        score = body.get("score")
        if not isinstance(score, (int, float)) or not 0.0 <= score <= 1.0:
            return "score out of range"
        if (score >= THRESHOLD) != (body.get("label") == "fraud"):
            return "label does not match score"
        return None

    def decide(self, txn: dict, message: dict) -> tuple[str, str]:
        problem = self.verify(txn, message)
        if problem:
            # Fail closed: hold the payment for review, never approve on a bad verdict.
            return "hold", problem
        self.seen.add(message["body"]["msg_id"])
        return ("decline" if message["body"]["label"] == "fraud" else "approve"), "verified"


# ---------- the attacker on the path ----------------------------------------------------

def flip_label(message: dict) -> dict:
    m = json.loads(json.dumps(message))
    m["body"]["label"] = "ok"
    return m


def lower_score_and_label(message: dict) -> dict:
    m = json.loads(json.dumps(message))
    m["body"].update(score=0.05, label="ok")
    return m


def strip_signature(message: dict) -> dict:
    return {"body": dict(message["body"], label="ok")}


def transactions() -> list[dict]:
    """FAKE card transactions (no real card data)."""
    return [
        {"txn_id": "T-1001", "amount": 42.0, "country": "IN", "home_country": "IN",
         "hour": 13, "card_present": True},
        {"txn_id": "T-1002", "amount": 2400.0, "country": "XX", "home_country": "IN",
         "hour": 3, "card_present": False},
        {"txn_id": "T-1003", "amount": 1800.0, "country": "XX", "home_country": "IN",
         "hour": 14, "card_present": False},
    ]


class Clock:
    def __init__(self, t: int = 1_800_000_000) -> None:
        self.t = t

    def __call__(self) -> int:
        return self.t


def run_demo() -> list[tuple[str, str, str, str]]:
    """Returns (case, transaction, vulnerable decision, secure decision + reason)."""
    key = secrets.token_bytes(32)
    clock = Clock()
    svc = ModelService(key, clock=clock)
    t_ok, t_fraud, t_fraud2 = transactions()
    rows = []

    def both(case, txn, msg, consumer=None):
        vuln = VulnerableConsumer().decide(txn, msg)[0]
        sec = consumer or SecureConsumer(key, clock)
        d, why = sec.decide(txn, msg)
        rows.append((case, txn["txn_id"], vuln, f"{d} ({why})"))

    both("honest, low risk", t_ok, svc.score(t_ok))
    both("honest, fraud", t_fraud, svc.score(t_fraud))
    both("label flipped in transit", t_fraud, flip_label(svc.score(t_fraud)))
    both("score and label rewritten", t_fraud, lower_score_and_label(svc.score(t_fraud)))
    both("signature stripped", t_fraud, strip_signature(svc.score(t_fraud)))
    both("verdict of T-1001 swapped onto T-1002", t_fraud, svc.score(t_ok))
    old = svc.score(t_fraud2)
    clock.t += 120
    both("2-minute-old verdict", t_fraud2, old)
    shared = SecureConsumer(key, clock)
    fresh = svc.score(t_ok)
    shared.decide(t_ok, fresh)
    both("same verdict replayed", t_ok, fresh, consumer=shared)
    rogue = ModelService(key, model_version="fraud-v6-shadow", clock=clock)
    both("unapproved model version", t_fraud, rogue.score(t_fraud))
    return rows


if __name__ == "__main__":
    print("ML09 Output integrity: fraud verdicts on the way to the payment service")
    print(f"{'case':<40}{'txn':<8}{'vulnerable':<12}secure")
    for case, txn, vuln, sec in run_demo():
        print(f"{case:<40}{txn:<8}{vuln:<12}{sec}")
