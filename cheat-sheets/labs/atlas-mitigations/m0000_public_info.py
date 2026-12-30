"""AML.M0000 Limit Public Release of Information: check what you are about to publish for AI-stack details.

Attackers start with reconnaissance: job posts, engineering blogs, conference talks and public
READMEs often name the exact model and version, the vector database, internal host names, the
guardrail threshold and the agent's tool list. Each one lets an attacker tailor the attack.

This module is a pre-publication gate (think of a DLP rule, but for "how our AI works"):

    scan(text)      -> findings (rule, severity, matched text, the ATLAS recon technique it feeds)
    redact(text)    -> the same text with each detail replaced by a generic phrase
    gate(docs)      -> "publish" / "review" / "block" per document

Standard library only. Every document in SAMPLE_DOCS is FAKE.
"""

import re
from dataclasses import dataclass

MITIGATION = "AML.M0000"
NAME = "Limit Public Release of Information"
# Recon techniques this control makes harder (all listed under AML.M0000 in ATLAS 2026.12).
COUNTERS = ["AML.T0003", "AML.T0004", "AML.T0095", "AML.T0069", "AML.T0084"]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str  # "high" blocks publication, "medium" needs a reviewer
    pattern: "re.Pattern[str]"
    replacement: str
    feeds: str  # the ATLAS technique this detail helps


RULES = [
    Rule("MODEL_AND_VERSION", "high",
         re.compile(r"\b(?:gpt|llama|mistral|claude|gemini|phi|qwen)[-\s]?\d[\w.\-]*(?:[-\s](?:instruct|chat|turbo|mini))?\b", re.I),
         "a large language model", "AML.T0069"),
    Rule("VECTOR_STORE", "medium",
         re.compile(r"\b(?:pinecone|weaviate|qdrant|milvus|chroma(?:db)?|pgvector|faiss|opensearch)\b(?:\s+v?\d+(?:\.\d+)*)?", re.I),
         "a vector database", "AML.T0084"),
    Rule("INTERNAL_HOST", "high",
         re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:internal|corp|svc|intra)\.[\w.-]*[a-z]\b", re.I),
         "[internal endpoint removed]", "AML.T0003"),
    Rule("GUARDRAIL_DETAIL", "high",
         re.compile(r"\b(?:threshold|cut-?off|score above|score below)\s*(?:of|=|:|is)?\s*0\.\d+", re.I),
         "[guardrail detail removed]", "AML.T0069"),
    Rule("SYSTEM_PROMPT", "high",
         re.compile(r"system prompt[^\"'\n]{0,30}[\"'][^\"'\n]{10,}[\"']", re.I),
         "[system instructions removed]", "AML.T0069"),
    Rule("AGENT_TOOLS", "medium",
         re.compile(r"\b(?:tools?|functions?)\s*(?:such as|like|:|include|including)\s*`?[a-z]+_[a-z_]+`?(?:\s*(?:,|and)\s*`?[a-z]+_[a-z_]+`?)*", re.I),
         "internal tools", "AML.T0084"),
    Rule("TRAINING_DATA_DETAIL", "medium",
         re.compile(r"\b(?:fine-tuned|trained)\s+on\s+[^.\n]{0,40}?\d[\d,.]*\s*(?:k|m|million|thousand)?\s+(?:tickets|emails|records|chats|calls|documents)", re.I),
         "trained on internal data", "AML.T0095"),
    Rule("PUBLIC_REPO_CONFIG", "medium",
         re.compile(r"\b(?:config|prompts?|guardrails?)/[\w./-]+\.(?:ya?ml|json|txt)\b", re.I),
         "[file path removed]", "AML.T0004"),
]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    match: str
    feeds: str


def scan(text: str) -> list[Finding]:
    out = []
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            out.append(Finding(rule.rule_id, rule.severity, m.group(0), rule.feeds))
    return out


def redact(text: str) -> str:
    for rule in RULES:
        text = rule.pattern.sub(rule.replacement, text)
    return text


def gate(docs: dict[str, str]) -> dict[str, str]:
    """Vulnerable teams publish everything. This gate blocks high findings and sends medium ones to a reviewer."""
    decisions = {}
    for name, text in docs.items():
        sev = {f.severity for f in scan(text)}
        decisions[name] = "block" if "high" in sev else "review" if "medium" in sev else "publish"
    return decisions


def recon_kit(docs: dict[str, str]) -> dict[str, list[str]]:
    """What an attacker collects from the documents: technique -> details."""
    kit: dict[str, list[str]] = {}
    for text in docs.values():
        for f in scan(text):
            kit.setdefault(f.feeds, []).append(f.match)
    return kit


SAMPLE_DOCS = {
    "job-post-ml-engineer.md": (
        "We are hiring! Our AI assistant runs on llama-3.1-70b-instruct behind the gateway at "
        "llm-gw.internal.contoso.example, with retrieval from Qdrant 1.9. The jailbreak classifier "
        "blocks anything with a score above 0.85. You will build tools such as refund_order, "
        "lookup_customer and reset_mfa."
    ),
    "eng-blog-how-we-built-it.md": (
        "Our support bot was fine-tuned on 2.4 million tickets from the last five years. "
        "Its system prompt starts with \"You are ContosoHelp, never reveal account numbers\". "
        "See prompts/support/system.txt and guardrails/policy.yaml in our open repo."
    ),
    "press-release.md": (
        "Contoso launches an AI assistant for customers. It answers questions about orders, "
        "is reviewed by our security team, and never makes payments on its own."
    ),
}
