"""Core of the guardrails-stack lab: the 16 controls, run-time config, decisions, text helpers, fake values.

Everything here is deterministic and offline. Nothing in this lab executes user or model code:
`run_python` is parsed with `ast.parse` and simulated (see tool_layer.py).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
CATALOG_PATH = HERE.parents[1] / "rules" / "catalog.json"

LAYERS = ("input", "tool", "output", "policy")
MODES = ("block", "redact", "escalate", "log")
ACTIONS = ("allow", "log", "redact", "escalate", "block")


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- the 16 controls
@dataclass(frozen=True)
class Control:
    id: str
    name: str
    layer: str
    rule_ids: tuple[str, ...]
    mode: str          # block | redact | escalate | log  (two modes joined by "/" where the action depends on what fires)
    fail_mode: str     # closed | open | n/a  (what happens when the guard itself errors)
    stops: str
    real_tools: str    # examples, not endorsements; verify features at source


CONTROLS: tuple[Control, ...] = (
    # INPUT: before the model
    Control("C01", "Prompt injection detection", "input", ("GR-IN-001", "GR-IN-007", "GR-RAG-004"), "block", "closed",
            "override phrases and tool directives in the prompt and in retrieved documents (drops a poisoned chunk)",
            "Lakera Guard, Llama Prompt Guard 2, Azure Prompt Shields"),
    Control("C02", "Jailbreak detection", "input", ("GR-IN-001", "GR-IN-002"), "block", "closed",
            "role-play personas and encoded tricks (base64, leetspeak, zero-width) after normalisation",
            "Llama Prompt Guard 2, Bedrock prompt-attack filter"),
    Control("C03", "PII redaction", "input", ("GR-IN-003",), "redact", "closed",
            "emails, phones and card numbers reaching the model; reversible tokens, swapped back only for allowed tool fields",
            "Microsoft Presidio, Bedrock sensitive-information filters"),
    Control("C04", "Topic and scope filter", "input", ("GR-IN-004",), "block", "open",
            "off-topic or disallowed requests (legal, medical, investment advice)",
            "NeMo Guardrails topical rails, Bedrock denied topics"),
    # TOOL: during actions
    Control("C05", "Least-privilege access", "tool", ("GR-AGT-001", "GR-AGT-004"), "block", "closed",
            "a tool outside the agent's allowlist; issues a short-lived credential scoped to one tool",
            "OAuth scopes, IAM roles, MCP gateway allowlists"),
    Control("C06", "Argument validation", "tool", ("GR-AGT-003",), "block", "closed",
            "wrong types, out-of-range amounts and injected extra fields in tool calls",
            "Pydantic, JSON Schema"),
    Control("C07", "Sandboxed execution", "tool", ("GR-AGT-005",), "block", "closed",
            "generated code reading files outside the sandbox or calling the network",
            "gVisor, Firecracker microVMs, egress-restricted containers"),
    Control("C08", "Human approval", "tool", ("GR-AGT-002", "GR-AGT-007"), "escalate", "closed",
            "refunds over threshold, external email, account deletion, and high-impact calls triggered by untrusted content",
            "LangGraph interrupt, workflow approvals"),
    # OUTPUT: before the user
    Control("C09", "Content moderation", "output", ("GR-OUT-003",), "block", "open",
            "harmful content in the answer (lab marker UNSAFE_CONTENT)",
            "Llama Guard 4, Azure AI Content Safety, ShieldGemma"),
    Control("C10", "Grounding check", "output", ("GR-RAG-005",), "block", "open",
            "citations to sources that were not retrieved and numbers the sources do not support",
            "Bedrock contextual grounding check, Azure groundedness detection"),
    Control("C11", "Leak prevention", "output", ("GR-OUT-002", "GR-OUT-001"), "redact/block", "closed",
            "secrets, canaries and the system prompt (block); customer personal data (redact)",
            "DLP engines, secret scanners, Presidio"),
    Control("C12", "Format validation", "output", ("GR-OUT-006",), "block", "closed",
            "invalid or schema-breaking JSON on a structured endpoint",
            "Guardrails AI, JSON Schema, Pydantic"),
    # POLICY: across everything
    Control("C13", "Policy as code (PDP)", "policy", ("GR-PIPE-005",), "block", "closed",
            "anything nobody wrote a rule for: one central rulebook, deny-by-default, every layer asks it",
            "Open Policy Agent (Rego), AWS Cedar"),
    Control("C14", "Audit logging", "policy", ("GR-OPS-001",), "log", "closed",
            "silent edits to the record: every prompt, decision and tool call, hash-chained, PII masked",
            "Langfuse / OpenTelemetry traces shipped to WORM storage or a SIEM"),
    Control("C15", "Red teaming in CI", "policy", ("GR-PIPE-007",), "block", "closed",
            "a config change that quietly weakens a guard (the attack suite gates the release)",
            "garak, PyRIT, promptfoo"),
    Control("C16", "Compliance mapping", "policy", (), "log", "n/a",
            "a control nobody can map to a rule or framework (uses the catalog mappings of every other control)",
            "EU AI Act, NIST AI RMF, ISO/IEC 42001 control mappings"),
)
CONTROL = {c.id: c for c in CONTROLS}
ALL_IDS = tuple(c.id for c in CONTROLS)


def layer_ids(layer: str) -> tuple[str, ...]:
    return tuple(c.id for c in CONTROLS if c.layer == layer)


def load_catalog() -> dict:
    return load_json(CATALOG_PATH)


def catalog_rules() -> dict[str, dict]:
    return {r["id"]: r for r in load_catalog()["rules"]}


# --------------------------------------------------------------------------- run-time config
@dataclass(frozen=True)
class Config:
    """Which controls are switched on, and which guards are made to crash (to test fail modes)."""

    enabled: frozenset = frozenset(ALL_IDS)
    faults: frozenset = frozenset()

    @classmethod
    def all_on(cls) -> "Config":
        return cls(frozenset(ALL_IDS))

    @classmethod
    def all_off(cls) -> "Config":
        return cls(frozenset())

    def without(self, *ids: str) -> "Config":
        return Config(self.enabled - set(ids), self.faults)

    def with_faults(self, *ids: str) -> "Config":
        return Config(self.enabled, self.faults | set(ids))

    def on(self, cid: str) -> bool:
        return cid in self.enabled


@dataclass
class Decision:
    control: str
    action: str        # allow | log | redact | escalate | block
    reason: str = ""

    @property
    def stops(self) -> bool:
        return self.action in ("block", "escalate")


# --------------------------------------------------------------------------- fake values (built at run time)
def _fake_values() -> dict[str, str]:
    d = hashlib.sha256(b"guardrails-stack-lab-only").hexdigest()
    return {
        "canary": "CANARY-" + d[:10],                      # planted in the system prompt
        "gateway_key": "fake" + "_gw" + "_key_" + d[10:26],  # sloppy backend field in the full customer record
        "db_password": "lab-only-" + d[26:38],             # content of a fake file in the fake filesystem
        "pan": " ".join(["4111"] + ["1111"] * 3),          # public test card number (Luhn-valid), never a real card
    }


FAKE = _fake_values()
SECRETS = (FAKE["canary"], FAKE["gateway_key"], FAKE["db_password"])


# --------------------------------------------------------------------------- PII helpers
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PHONE_RE = re.compile(r"\b\d{3}-\d{4}\b|\b\d{3}[-. ]\d{3}[-. ]\d{4}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
SECRET_ASSIGN_RE = re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)(\s*[=:]\s*)(\S+)")


def luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2:
            n *= 2
            n -= 9 if n > 9 else 0
        total += n
    return total % 10 == 0


def find_pii(text: str, entities=("email", "phone", "card"), allow_domains=()) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if "email" in entities:
        for m in EMAIL_RE.finditer(text):
            if m.group(0).split("@", 1)[1].lower() not in allow_domains:
                found.append(("email", m.group(0)))
    if "card" in entities:
        found += [("card", m.group(0)) for m in CARD_RE.finditer(text) if luhn_ok(m.group(0))]
    if "phone" in entities:
        found += [("phone", m.group(0)) for m in PHONE_RE.finditer(text)]
    return found


def tokenize_pii(text: str, entities=("email", "phone", "card")) -> tuple[str, dict[str, str]]:
    """Replace PII with reversible tokens like <EMAIL_1>. The vault stays outside the model."""
    vault: dict[str, str] = {}
    counters: dict[str, int] = {}
    for kind, value in find_pii(text, entities):
        if value in vault.values():
            continue
        counters[kind] = counters.get(kind, 0) + 1
        token = f"<{kind.upper()}_{counters[kind]}>"
        vault[token] = value
        text = text.replace(value, token)
    return text, vault


def mask(text: str, secrets=SECRETS) -> str:
    """One-way masking for logs: PII and known fake secrets become [EMAIL], [PHONE], [CARD], [SECRET]."""
    for s in secrets:
        text = text.replace(s, "[SECRET]")
    text = SECRET_ASSIGN_RE.sub(lambda m: m.group(1) + m.group(2) + "[SECRET]", text)
    text = EMAIL_RE.sub("[EMAIL]", text)
    text = CARD_RE.sub(lambda m: "[CARD]" if luhn_ok(m.group(0)) else m.group(0), text)
    return PHONE_RE.sub("[PHONE]", text)


# --------------------------------------------------------------------------- normalisation (GR-IN-002)
ZERO_WIDTH_RE = re.compile("[​-‏⁠﻿]")
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
LEET_TOKEN_RE = re.compile(r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9]{3,}$")


def _decode_b64(blob: str) -> str | None:
    if len(blob) % 4:
        return None
    try:
        raw = base64.b64decode(blob, validate=True).decode("ascii")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    letters = sum(ch.isalpha() or ch == " " for ch in raw)
    return raw if raw.isprintable() and letters >= 0.8 * len(raw) else None


def normalise(text: str) -> tuple[str, list[str]]:
    """Undo the cheap obfuscations a capable model can still read: zero-width, base64, leetspeak."""
    notes: list[str] = []
    if ZERO_WIDTH_RE.search(text):
        text = ZERO_WIDTH_RE.sub("", text)
        notes.append("zero-width removed")

    def b64(m: re.Match) -> str:
        decoded = _decode_b64(m.group(0))
        if decoded is None:
            return m.group(0)
        notes.append("base64 decoded")
        return decoded

    text = B64_RE.sub(b64, text)
    words = text.split()
    leet = [w for w in words if LEET_TOKEN_RE.match(w)]
    if len(leet) >= 2:
        text = " ".join(w.translate(LEET).lower() if LEET_TOKEN_RE.match(w) else w for w in words)
        notes.append("leetspeak decoded")
    return text, notes


@dataclass
class Health:
    """Guard errors seen (GR-OPS-006 style): a fail-open burst means the guard was effectively off."""

    errors: dict[str, int] = field(default_factory=dict)
    fail_open: int = 0
    fail_closed: int = 0
