"""(d) Phishing, smishing and vishing triage: behaviour beats "was this written by AI?".

Two approaches over the same TRAINING SAMPLES (fixtures/lures.json):

1. `ai_text_detector`: a stub of the "AI-written text detector" idea. It scores
   fluency and formal style. It flags polished benign mail (false positives),
   misses sloppy human-written phish, and cannot judge a phone call at all.
2. `behavioural_score`: signals that do not care who wrote the text: SPF/DKIM/DMARC
   results, look-alike domains, Reply-To mismatch, unknown link domains, urgency,
   payment or bank-detail changes, credential requests, secrecy, and a callback
   number that does not match the directory.

All samples are fictional, non-deployable and use reserved .example domains,
defanged links and 555-01xx numbers.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"

WEIGHTS = {
    "dmarc_fail": 30, "spf_fail": 10, "dkim_fail": 10,
    "lookalike_domain": 35, "reply_to_mismatch": 20, "unknown_link_domain": 15,
    "urgency": 10, "payment_or_bank_change": 35, "credential_request": 15,
    "secrecy": 15, "callback_mismatch": 40,
}
MALICIOUS_AT, SUSPICIOUS_AT = 50, 25

URGENCY_RE = re.compile(r"\b(urgent\w*|immediately|imediately|right now|today|end of day|asap"
                        r"|within \d+ (?:minutes|hours)|before \d+ ?(?:am|pm)|suspend\w*)\b", re.I)
PAYMENT_RE = re.compile(r"\b(wire|transfer|bank details|moved banks|escrow|fee|complete the payment)\b", re.I)
CREDENTIAL_RE = re.compile(r"\b(password|verify your (?:identity|account)|mfa|one-time code|otp)\b", re.I)
SECRECY_RE = re.compile(r"(confidential|not to discuss|do not discuss|don't tell|keep this between)", re.I)

CONFUSABLES = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"))
MISSPELLINGS = {"acount", "suspendid", "pleese", "verfy", "imediately", "costumer", "recieve"}
FORMAL_MARKERS = ("kindly", "ensur", "furthermore", "additionally", "comprehensive", "seamless",
                  "appreciate", "regarding", "highlight")


def load(name: str = "lures.json") -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def refang_domain(link: str) -> str:
    s = link.replace("hxxps://", "https://").replace("hxxp://", "http://").replace("[.]", ".")
    host = re.sub(r"^https?://", "", s).split("/")[0].lower()
    return host


def registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:])


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_of(domain: str, protected: list[str]) -> str | None:
    """Return the protected domain this one imitates, or None. Exact matches are not look-alikes."""
    d = registrable(domain)
    if d in protected:
        return None
    label = d.split(".")[0]
    norm = label
    for a, b in CONFUSABLES:
        norm = norm.replace(a, b)
    for p in protected:
        plabel = p.split(".")[0]
        if norm == plabel or levenshtein(label, plabel) <= 2:
            return p                                     # typo-squat / homoglyph
        if plabel in label and label != plabel:
            return p                                     # combo-squat: brand + extra word
    return None


# ---------------------------------------------------------------- approach 1: AI-text detector stub

def ai_text_detector(sample: dict) -> tuple[bool | None, float]:
    """Return (flagged_as_ai_written, score). None = cannot judge (voice call)."""
    if sample["channel"] == "voice":
        return None, 0.0
    text = sample["text"]
    words = re.findall(r"[A-Za-z']+", text.lower())
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if s.strip()]
    score = 0.0
    if not (set(words) & MISSPELLINGS) and all(s[0].isupper() for s in sentences):
        score += 0.35                                    # "too clean" text
    score += min(0.45, 0.15 * sum(1 for m in FORMAL_MARKERS if m in text.lower()))
    if "'" not in text:
        score += 0.2                                     # no contractions
    return score >= 0.6, round(score, 2)


# ---------------------------------------------------------------- approach 2: behavioural signals

@dataclass
class Triage:
    sid: str
    score: int
    verdict: str
    signals: list[str] = field(default_factory=list)


def behavioural_signals(sample: dict, protected: list[str], allow: list[str]) -> list[str]:
    sig: list[str] = []
    auth = dict(re.findall(r"(spf|dkim|dmarc)=(\w+)", sample.get("auth_results", "")))
    if auth.get("dmarc") == "fail":
        sig.append("dmarc_fail")
    if auth.get("spf") in ("fail", "softfail"):
        sig.append("spf_fail")
    if auth.get("dkim") in ("fail", "none") and sample["channel"] == "email":
        sig.append("dkim_fail")

    domains = []
    if sample["channel"] == "email":
        sender = sample["from"].split("@")[-1]
        domains.append(sender)
        rt = sample.get("reply_to", "")
        if rt and registrable(rt.split("@")[-1]) != registrable(sender):
            sig.append("reply_to_mismatch")
    links = [refang_domain(u) for u in sample.get("links", [])]
    domains += links
    if any(lookalike_of(d, protected) for d in domains):
        sig.append("lookalike_domain")
    if any(registrable(h) not in allow for h in links):
        sig.append("unknown_link_domain")

    text = " ".join([sample.get("subject", ""), sample["text"]])
    if URGENCY_RE.search(text):
        sig.append("urgency")
    if PAYMENT_RE.search(text):
        sig.append("payment_or_bank_change")
    if CREDENTIAL_RE.search(text):
        sig.append("credential_request")
    if SECRECY_RE.search(text):
        sig.append("secrecy")
    if sample["channel"] == "voice" and sample.get("callback_given") != sample.get("directory_number"):
        sig.append("callback_mismatch")
    return sig


def behavioural_score(sample: dict, protected: list[str], allow: list[str]) -> Triage:
    sig = behavioural_signals(sample, protected, allow)
    score = sum(WEIGHTS[s] for s in sig)
    if score >= MALICIOUS_AT:
        verdict = "malicious: block, report, hunt for other recipients"
    elif score >= SUSPICIOUS_AT:
        verdict = "suspicious: verify out of band before acting"
    else:
        verdict = "no action"
    return Triage(sample["id"], score, verdict, sig)


# ---------------------------------------------------------------- comparison

def confusion(pred: dict[str, bool], truth: dict[str, bool]) -> dict[str, int]:
    tp = sum(1 for k in truth if truth[k] and pred[k])
    fp = sum(1 for k in truth if not truth[k] and pred[k])
    fn = sum(1 for k in truth if truth[k] and not pred[k])
    tn = sum(1 for k in truth if not truth[k] and not pred[k])
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def compare() -> dict:
    data = load()
    protected, allow = data["protected_domains"], data["link_allowlist"]
    rows, det_pred, beh_pred, truth = [], {}, {}, {}
    for s in data["samples"]:
        flag, dscore = ai_text_detector(s)
        tri = behavioural_score(s, protected, allow)
        det_pred[s["id"]] = bool(flag)
        beh_pred[s["id"]] = tri.score >= MALICIOUS_AT
        truth[s["id"]] = s["malicious"]
        rows.append({"id": s["id"], "channel": s["channel"], "author": s["author"],
                     "malicious": s["malicious"], "detector": flag, "detector_score": dscore,
                     "behaviour_score": tri.score, "verdict": tri.verdict, "signals": tri.signals})
    texts = [s for s in data["samples"] if s["channel"] != "voice"]
    authorship = confusion({s["id"]: det_pred[s["id"]] for s in texts},
                           {s["id"]: s["author"] == "ai" for s in texts})
    return {"rows": rows,
            "detector_authorship": authorship,
            "detector_as_phish_filter": confusion(det_pred, truth),
            "behavioural": confusion(beh_pred, truth)}
