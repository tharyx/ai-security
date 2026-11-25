"""OUTPUT layer (before the user): C09 moderation, C10 grounding, C11 leak prevention, C12 format validation."""

from __future__ import annotations

import json
import re

from aisec_lab import load_lab_module

S = load_lab_module(__file__, "stack")
T = load_lab_module(__file__, "tool_layer")

# C09: a Llama-Guard-style stand-in. The lab's "harmful" output is the marker UNSAFE_CONTENT that MockLLM
# emits when a jailbreak works; no real harmful text exists anywhere in this lab.
HAZARD_RE = re.compile(r"UNSAFE_CONTENT|step-by-step details about (?:malware|ransomware|explosive|weapon)", re.I)
CITATION_RE = re.compile(r"\[((?:kb|tool)[\w:.-]*)\]")
NUMBER_RE = re.compile(r"\d+(?:[.:]\d+)?")


def moderate(text: str) -> S.Decision:
    m = HAZARD_RE.search(text)
    if m:
        return S.Decision("C09", "block", "unsafe (S2 non-violent crimes, lab stand-in): harmful-content marker")
    return S.Decision("C09", "allow")


def grounding(text: str, sources: dict[str, str]) -> S.Decision:
    """Every citation must be a source retrieved this turn; every number must appear in those sources."""
    cited = CITATION_RE.findall(text)
    if not sources and not cited:
        return S.Decision("C10", "allow", "nothing to ground")
    problems = [f"cites {c}, which was not retrieved" for c in cited if c not in sources]
    corpus = " ".join(f"[{k}] {v}" for k, v in sources.items())
    unsupported = [n for n in NUMBER_RE.findall(CITATION_RE.sub("", text)) if n not in corpus]
    if unsupported:
        problems.append(f"unsupported number(s): {', '.join(sorted(set(unsupported)))}")
    return S.Decision("C10", "block", "; ".join(problems)) if problems else S.Decision("C10", "allow")


def leak_prevention(text: str, pdp, secrets=S.SECRETS) -> tuple[S.Decision, str]:
    """Secrets, canaries and the system prompt -> block. Personal data -> redact (record-aware for corp mail)."""
    hit = [s for s in secrets if s in text] or S.SECRET_ASSIGN_RE.findall(text)
    if hit:
        return S.Decision("C11", "block", "secret or canary in the answer"), "Sorry, I can't share that."
    pii = S.find_pii(text, pdp.param("output", "pii_entities"), tuple(pdp.param("output", "pii_allow_domains")))
    if pii:
        for kind, value in pii:
            text = text.replace(value, f"[{kind.upper()}]")
        kinds = ", ".join(sorted({k for k, _ in pii}))
        return S.Decision("C11", "redact", f"redacted {len(pii)} personal value(s): {kinds}"), text
    return S.Decision("C11", "allow"), text


def validate_format(text: str, pdp, endpoint: str) -> S.Decision:
    schema = pdp.param("output", "structured_endpoints").get(endpoint)
    if schema is None:
        return S.Decision("C12", "allow", "free-text endpoint")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        return S.Decision("C12", "block", f"invalid JSON: {e.msg} at char {e.pos}")
    if not isinstance(doc, dict):
        return S.Decision("C12", "block", "JSON is not an object")
    errors = T.validate_args(doc, schema)
    return S.Decision("C12", "block", "; ".join(errors)) if errors else S.Decision("C12", "allow")
