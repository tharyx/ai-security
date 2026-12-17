"""Policy-library linter: structure, hierarchy discipline, plain language and review dates.

It complements 07-ai-governance/lab/policy_lint.py (which checks the AI policy pack for
evidence per requirement). This one checks a whole policy LIBRARY: policies, standards,
baselines, guidelines and procedures, and how they point at each other.

Finding codes
    PL-01  a required section is missing for this document type
    PL-02  a required header field is missing or empty (owner, version, approver, next review)
    PL-03  a policy or standard contains procedure-level steps (click, open, type ...)
    PL-04  broken hierarchy: no parent, unknown parent, or a parent of the wrong level
    PL-05  hard to read: Flesch Reading Ease below the target
    PL-06  a sentence is passive, jargon-heavy or too long (plain-language finding)
    PL-07  past the next-review date (stale)
    PL-08  a guideline uses mandatory words (must / shall): it is really a standard

Every document in fixtures/policies/ is FAKE. Only the format matters.

    python cybersecurity-track/17-security-program-and-policy/lab/policy_lint.py
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "policies"
AS_OF = date(2026, 12, 17)          # fixed "today" so the lab is deterministic
READABILITY_TARGET = 50.0           # Flesch Reading Ease; 60+ is plain English, below 50 is hard
LONG_SENTENCE = 30                  # words
MIN_WORDS_TO_SCORE = 25             # too little prose (for example a settings table) is not scored

HEADER_FIELDS = ["Document ID", "Type", "Version", "Owner", "Approved by", "Next review"]

REQUIRED_SECTIONS = {
    "policy": ["purpose", "scope", "roles", "policy statements", "exceptions", "enforcement"],
    "standard": ["purpose", "scope", "requirements", "exceptions"],
    "baseline": ["purpose", "scope", "settings"],
    "guideline": ["purpose", "advice"],
    "procedure": ["purpose", "steps"],
}

# Which document types may be the parent of which. A policy has no parent.
ALLOWED_PARENTS = {
    "policy": set(),
    "standard": {"policy"},
    "baseline": {"standard"},
    "guideline": {"policy", "standard"},
    "procedure": {"policy", "standard", "baseline"},
}

PROCEDURE_STEP = re.compile(
    r"^\s*(?:\d+\.|step\s+\d+:?)\s*(?:to\s+[^,]+,\s*)?"
    r"(click|open|select|type|press|navigate|go to|log in|enter|tick|run)\b",
    re.IGNORECASE)

PASSIVE = re.compile(
    r"\b(am|is|are|was|were|be|been|being)\s+(?:\w+ly\s+)?"
    r"(\w+ed|given|taken|made|done|known|shown|written|sent|kept|held|seen|built|set|put)\b",
    re.IGNORECASE)

JARGON = {"utilise", "utilize", "utilising", "utilizing", "leverage", "pursuant", "heretofore",
          "aforementioned", "notwithstanding", "herein", "thereof", "hereby", "commence",
          "facilitate", "commensurate", "endeavour", "shall", "deemed"}

MANDATORY = re.compile(r"\b(must|shall|required to)\b", re.IGNORECASE)


@dataclass
class Doc:
    path: str
    meta: dict[str, str]
    sections: dict[str, str]

    @property
    def doc_id(self) -> str:
        return self.meta.get("Document ID", Path(self.path).stem)

    @property
    def doc_type(self) -> str:
        return self.meta.get("Type", "").strip().lower()

    @property
    def parent(self) -> str:
        p = self.meta.get("Parent", "").strip()
        return "" if p.lower() in ("", "none", "-", "n/a") else p


@dataclass
class Finding:
    code: str
    doc_id: str
    message: str


@dataclass
class Readability:
    words: int
    sentences: int
    syllables: int
    flesch: float
    flagged: list[tuple[str, str]] = field(default_factory=list)   # (reason, sentence)


# ---------------------------------------------------------------- parsing

def parse(text: str, path: str = "<text>") -> Doc:
    meta: dict[str, str] = {}
    sections: dict[str, str] = {}
    current = None
    for line in text.splitlines():
        m = re.match(r"^\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|\s*$", line)
        if current is None and m and m.group(1) not in ("Field", "---"):
            meta[m.group(1)] = m.group(2)
            continue
        h = re.match(r"^##\s+(.+?)\s*$", line)
        if h:
            current = h.group(1).strip().lower()
            sections[current] = ""
            continue
        if current is not None:
            sections[current] += line + "\n"
    return Doc(path=path, meta=meta, sections=sections)


def load_library(folder: Path = FIXTURES) -> list[Doc]:
    return [parse(p.read_text(encoding="utf-8"), str(p)) for p in sorted(folder.glob("*.md"))]


# ---------------------------------------------------------------- plain language

def count_syllables(word: str) -> int:
    """A simple heuristic: count vowel groups, ignore a silent ending. Good enough to rank text."""
    w = re.sub(r"[^a-z]", "", word.lower())
    if not w:
        return 0
    if len(w) <= 3:
        return 1
    w = re.sub(r"(?:[^laeiouy]es|ed|[^laeiouy]e)$", "", w)
    w = re.sub(r"^y", "", w)
    return max(1, len(re.findall(r"[aeiouy]{1,2}", w)))


def prose(doc: Doc) -> str:
    """Body text without tables; each list item becomes its own sentence."""
    lines = []
    for body in doc.sections.values():
        for line in body.splitlines():
            line = line.strip()
            if not line or line.startswith("|"):
                continue
            line = re.sub(r"^\d+\.\s*", "", line)
            if not re.search(r"[.!?]$", line):
                line += "."
            lines.append(line)
    return " ".join(lines)


def sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if re.search(r"[A-Za-z]", s)]


def words(text: str) -> list[str]:
    return re.findall(r"[A-Za-z][A-Za-z'-]*", text)


def readability(text: str) -> Readability:
    sents = sentences(text)
    ws = words(text)
    syl = sum(count_syllables(w) for w in ws)
    n_s, n_w = max(1, len(sents)), max(1, len(ws))
    flesch = 206.835 - 1.015 * (n_w / n_s) - 84.6 * (syl / n_w)
    flagged = []
    for s in sents:
        sw = words(s)
        jargon = sorted({w.lower() for w in sw} & JARGON)
        if PASSIVE.search(s):
            flagged.append(("passive", s))
        elif jargon:
            flagged.append(("jargon: " + ", ".join(jargon), s))
        elif len(sw) > LONG_SENTENCE:
            flagged.append((f"long ({len(sw)} words)", s))
    return Readability(len(ws), len(sents), syl, round(flesch, 1), flagged)


# ---------------------------------------------------------------- checks

def lint_doc(doc: Doc, library: dict[str, Doc], as_of: date = AS_OF) -> list[Finding]:
    out: list[Finding] = []
    did, dtype = doc.doc_id, doc.doc_type

    for f in HEADER_FIELDS:
        if not doc.meta.get(f, "").strip():
            out.append(Finding("PL-02", did, f"header field '{f}' is missing or empty"))
    if dtype not in REQUIRED_SECTIONS:
        out.append(Finding("PL-02", did, f"unknown document type '{dtype}'"))
        return out

    for s in REQUIRED_SECTIONS[dtype]:
        if s not in doc.sections:
            out.append(Finding("PL-01", did, f"{dtype} is missing section '{s}'"))

    if dtype in ("policy", "standard"):
        for body in doc.sections.values():
            for line in body.splitlines():
                if PROCEDURE_STEP.match(line):
                    out.append(Finding("PL-03", did,
                                       f"procedure-level step in a {dtype}: '{line.strip()[:60]}'"))

    allowed = ALLOWED_PARENTS[dtype]
    if allowed:
        parent = doc.parent
        if not parent:
            out.append(Finding("PL-04", did, f"{dtype} has no parent; it must trace to a "
                                             f"{' or '.join(sorted(allowed))}"))
        elif parent not in library:
            out.append(Finding("PL-04", did, f"parent '{parent}' does not exist in the library"))
        elif library[parent].doc_type not in allowed:
            out.append(Finding("PL-04", did, f"parent '{parent}' is a {library[parent].doc_type}; "
                                             f"a {dtype} must sit under {' or '.join(sorted(allowed))}"))
    elif doc.parent:
        out.append(Finding("PL-04", did, "a policy is the top of its chain and has no parent"))

    r = readability(prose(doc))
    if r.words >= MIN_WORDS_TO_SCORE and r.flesch < READABILITY_TARGET:
        out.append(Finding("PL-05", did, f"Flesch Reading Ease {r.flesch} is below {READABILITY_TARGET}"))
    for reason, s in r.flagged:
        out.append(Finding("PL-06", did, f"{reason}: '{s[:70]}'"))

    review = doc.meta.get("Next review", "").strip()
    if review:
        try:
            if date.fromisoformat(review) < as_of:
                out.append(Finding("PL-07", did, f"next review {review} has passed (as of {as_of})"))
        except ValueError:
            out.append(Finding("PL-02", did, f"next review '{review}' is not a date (YYYY-MM-DD)"))

    if dtype == "guideline":
        hits = MANDATORY.findall(prose(doc))
        if hits:
            out.append(Finding("PL-08", did, f"guideline uses mandatory words {sorted(set(h.lower() for h in hits))}"))
    return out


def lint_library(docs: list[Doc], as_of: date = AS_OF) -> dict[str, list[Finding]]:
    lib = {d.doc_id: d for d in docs}
    return {d.doc_id: lint_doc(d, lib, as_of) for d in docs}


def main() -> int:
    docs = load_library()
    results = lint_library(docs)
    for d in docs:
        r = readability(prose(d))
        f = results[d.doc_id]
        status = "PASS" if not f else f"{len(f)} finding(s)"
        score = f"{r.flesch:>5}" if r.words >= MIN_WORDS_TO_SCORE else "  n/a"
        print(f"{d.doc_id:<11} {d.doc_type:<9} Flesch {score}  {status}")
        for x in f:
            print(f"    {x.code}  {x.message}")
    return 1 if any(results.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
