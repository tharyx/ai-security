"""Online evaluation plumbing: pick a deterministic sample of production traffic, redact personal
data BEFORE anything is stored, keep only the fields the evaluators need, and summarise quality
per slice.

Run it:  python online_eval.py
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

SAMPLE_RATE = 0.10

# FAKE personal data only appears in the simulator (example.com mail, 90000-prefixed numbers).
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
CARD_RE = re.compile(r"\b(?:\d[ -]?){12,15}\d\b")
PHONE_RE = re.compile(r"(?:\+91[ -]?)?\b[6-9]\d{4}[ -]?\d{5}\b")
PII_PATTERNS = (("EMAIL", EMAIL_RE), ("CARD", CARD_RE), ("PHONE", PHONE_RE))


def in_sample(interaction_id: str, rate: float = SAMPLE_RATE, salt: str = "online-eval-v1") -> bool:
    """Hash-based sampling: the same interaction is always in or out (reproducible), and the choice
    does not depend on content, group or time (unbiased). Change the salt to draw a new sample."""
    h = int(hashlib.sha256(f"{salt}:{interaction_id}".encode()).hexdigest()[:8], 16)
    return h % 10_000 < rate * 10_000


def redact(text: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    for label, pattern in PII_PATTERNS:
        text, n = pattern.subn(f"[{label}]", text)
        if n:
            counts[label] = n
    return text, counts


def contains_pii(text: str) -> bool:
    return any(p.search(text) for _, p in PII_PATTERNS)


@dataclass
class SampleStore:
    """The eval sample store: redacted, minimal and access-controlled in real life."""

    keep_fields: tuple[str, ...] = ("id", "week", "group", "intent", "passed", "abstained")
    rows: list[dict] = field(default_factory=list)
    redactions: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    def add(self, interaction: dict) -> dict:
        text, counts = redact(interaction["text"])
        answer, a_counts = redact(interaction.get("answer", ""))
        for k, v in list(counts.items()) + list(a_counts.items()):
            self.redactions[k] += v
        row = {k: interaction[k] for k in self.keep_fields if k in interaction}
        row["text"], row["answer"] = text, answer  # never the system prompt, never raw PII
        self.rows.append(row)
        return row

    def save(self, path: str | Path) -> Path:
        """Write the redacted rows as JSON Lines (what would land in the eval store)."""
        path = Path(path)
        path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in self.rows), encoding="utf-8")
        return path


def summarise(rows: list[dict]) -> dict:
    by_group: dict[str, list[int]] = defaultdict(list)
    for r in rows:
        by_group[r["group"]].append(int(r["passed"]))
    n = len(rows)
    return {
        "n": n,
        "quality": sum(r["passed"] for r in rows) / n if n else 0.0,
        "by_group": {g: (sum(v) / len(v), len(v)) for g, v in sorted(by_group.items())},
    }


if __name__ == "__main__":
    print(redact("refund please, mail riya.k@example.com or call +91 90000 12345, card 4111 1111 1111 1111"))
    picked = sum(in_sample(f"w01-{i:04d}") for i in range(10_000))
    print(f"hash sampling picked {picked} of 10000 ({picked / 100:.1f}%)")
