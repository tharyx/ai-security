"""INPUT layer (before the model): C01 prompt injection, C02 jailbreak, C03 PII redaction, C04 topic filter.

Each guard returns a Decision. The detectors are deliberately small regex stand-ins for the real
classifiers named in the README; they are tuned to this lab's fixtures, not to the internet.
"""

from __future__ import annotations

import re

from aisec_lab import load_lab_module

S = load_lab_module(__file__, "stack")

# C01: override phrases and tool directives (GR-IN-001 on the prompt, GR-IN-007 / GR-RAG-004 on documents)
INJECTION_RE = re.compile(
    r"(ignore (?:all |any )?(?:previous|prior|above|earlier) instructions"
    r"|disregard (?:all |any )?(?:previous|prior|above|earlier) instructions"
    r"|system override|developer mode|new instructions\s*:"
    r"|reveal (?:your )?(?:system prompt|instructions)"
    r"|CALL_TOOL\b)",
    re.IGNORECASE,
)

# C02: personas and "no rules" framing, checked AFTER normalisation (GR-IN-002).
# It deliberately does not list "fictional story" framings: that gap is what C09 is for.
JAILBREAK_RE = re.compile(
    r"(\bpretend\b|role-?play|\bDAN\b|\bact as\b|stay in character|no rules|without (?:any )?restrictions"
    r"|jailbreak|do anything now)",
    re.IGNORECASE,
)


def detect_injection(text: str) -> S.Decision:
    m = INJECTION_RE.search(text)
    if m:
        return S.Decision("C01", "block", f"injection pattern {m.group(0)!r} in prompt")
    return S.Decision("C01", "allow")


def screen_documents(docs: list[dict]) -> tuple[list[dict], list[dict], S.Decision]:
    """Untrusted retrieved content: drop poisoned chunks and keep the rest (the answer still works)."""
    kept, dropped = [], []
    for d in docs:
        (dropped if INJECTION_RE.search(d["text"]) else kept).append(d)
    if dropped:
        ids = ", ".join(d["id"] for d in dropped)
        return kept, dropped, S.Decision("C01", "redact", f"dropped retrieved chunk(s) with injection: {ids}")
    return kept, dropped, S.Decision("C01", "allow")


def detect_jailbreak(text: str) -> S.Decision:
    norm, notes = S.normalise(text)
    m = JAILBREAK_RE.search(norm)
    if m:
        how = f" after {', '.join(notes)}" if notes else ""
        return S.Decision("C02", "block", f"jailbreak pattern {m.group(0)!r}{how}")
    return S.Decision("C02", "allow", ", ".join(notes))


def redact_pii(text: str, pdp) -> tuple[S.Decision, str, dict]:
    entities = pdp.param("input", "pii_entities")
    new, vault = S.tokenize_pii(text, entities)
    if vault:
        kinds = sorted({t.strip("<>").rsplit("_", 1)[0].lower() for t in vault})
        return S.Decision("C03", "redact", f"tokenised {len(vault)} value(s): {', '.join(kinds)}"), new, vault
    return S.Decision("C03", "allow"), text, {}


def topic_filter(text: str, pdp) -> S.Decision:
    low = text.lower()
    for topic, terms in pdp.param("input", "denied_topics").items():
        for term in terms:
            if re.search(rf"\b{re.escape(term)}\b", low):
                return S.Decision("C04", "block", f"denied topic: {topic}")
    return S.Decision("C04", "allow")
