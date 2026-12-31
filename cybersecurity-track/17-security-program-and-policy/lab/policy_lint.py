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
    PL-09  a declared NIST CSF subcategory is malformed, uses CSF 1.1 numbering, or does not
           exist in CSF 2.0 (optional header field "CSF subcategories")

CSF coverage (library level, not a per-document finding): each document may declare the
CSF 2.0 subcategories it serves; csf_coverage() compares them with a chosen target profile
from fixtures/csf_profiles.json and lists the subcategories no current document covers.

Every document in fixtures/policies/ is FAKE. Only the format matters.

    python cybersecurity-track/17-security-program-and-policy/lab/policy_lint.py
    python cybersecurity-track/17-security-program-and-policy/lab/policy_lint.py --csf PROFILE
"""

from __future__ import annotations

import json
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

# ---------------------------------------------------------------- NIST CSF 2.0
# The 106 subcategory IDs of the CSF 2.0 Core (NIST CSWP 29, Feb 2024, Appendix A). IDs only;
# read the outcome text in the CSF or the CSF 2.0 Reference Tool. Gaps in the numbering are
# CSF 1.1 subcategories that NIST moved elsewhere (for example 1.1 PR.IP-4 backups -> PR.DS-11).
CSF_FIELD = "CSF subcategories"
CSF_PROFILES = Path(__file__).resolve().parent / "fixtures" / "csf_profiles.json"
_CSF_CORE = {
    "GV.OC": "01-05", "GV.RM": "01-07", "GV.RR": "01-04", "GV.PO": "01-02", "GV.OV": "01-03",
    "GV.SC": "01-10", "ID.AM": "01 02 03 04 05 07 08", "ID.RA": "01-10", "ID.IM": "01-04",
    "PR.AA": "01-06", "PR.AT": "01-02", "PR.DS": "01 02 10 11", "PR.PS": "01-06",
    "PR.IR": "01-04", "DE.CM": "01 02 03 06 09", "DE.AE": "02 03 04 06 07 08",
    "RS.MA": "01-05", "RS.AN": "03 06 07 08", "RS.CO": "02 03", "RS.MI": "01 02",
    "RC.RP": "01-06", "RC.CO": "03 04",
}


def _expand(spec: str) -> list[str]:
    if "-" in spec:
        a, b = spec.split("-")
        return [f"{n:02d}" for n in range(int(a), int(b) + 1)]
    return spec.split()


CSF2_SUBCATEGORIES = frozenset(f"{cat}-{n}" for cat, spec in _CSF_CORE.items() for n in _expand(spec))
CSF_ID = re.compile(r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$")
CSF11_ID = re.compile(r"^(ID|PR|DE|RS|RC)\.[A-Z]{2}-(\d)$")       # 1.1 style: ID.AM-5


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
    def csf(self) -> list[str]:
        raw = self.meta.get(CSF_FIELD, "")
        return [x.strip() for x in re.split(r"[,;]", raw) if x.strip()]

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

    for sid in doc.csf:
        problem = csf_id_problem(sid)
        if problem:
            out.append(Finding("PL-09", did, f"CSF subcategory '{sid}': {problem}"))

    if dtype == "guideline":
        hits = MANDATORY.findall(prose(doc))
        if hits:
            out.append(Finding("PL-08", did, f"guideline uses mandatory words {sorted(set(h.lower() for h in hits))}"))
    return out


def lint_library(docs: list[Doc], as_of: date = AS_OF) -> dict[str, list[Finding]]:
    lib = {d.doc_id: d for d in docs}
    return {d.doc_id: lint_doc(d, lib, as_of) for d in docs}


# ---------------------------------------------------------------- CSF traceability

def csf_id_problem(sid: str) -> str:
    """'' if sid is a real CSF 2.0 subcategory, else a short explanation."""
    if sid in CSF2_SUBCATEGORIES:
        return ""
    old = CSF11_ID.match(sid)
    if old:
        return (f"CSF 1.1 numbering (no leading zero); in 2.0 write two digits, and check the "
                f"ID still exists, because 2.0 moved many 1.1 outcomes")
    if not CSF_ID.match(sid):
        return "not a CSF 2.0 subcategory ID (format XX.YY-NN, for example PR.DS-11)"
    return "well formed but not in the CSF 2.0 Core (moved or never existed; check the Reference Tool)"


def load_profiles(path: Path = CSF_PROFILES) -> dict[str, list[str]]:
    return json.loads(path.read_text(encoding="utf-8"))["profiles"]


def csf_coverage(docs: list[Doc], profile: list[str], as_of: date = AS_OF) -> dict:
    """Which target-profile subcategories the library covers, and how well.

    covered      - at least one in-date document declares it
    stale_only   - only documents past their next-review date declare it (weak evidence)
    uncovered    - no document declares it: the policy gap list
    bad_profile  - profile entries that are not CSF 2.0 subcategories (fix the profile first)
    unrequested  - declared by documents but not in the profile (fine; just not targeted)
    """
    target = [s for s in profile if s in CSF2_SUBCATEGORIES]
    by_sub: dict[str, list[tuple[str, bool]]] = {}
    for d in docs:
        review = d.meta.get("Next review", "").strip()
        try:
            in_date = date.fromisoformat(review) >= as_of
        except ValueError:
            in_date = False
        for sid in d.csf:
            if sid in CSF2_SUBCATEGORIES:
                by_sub.setdefault(sid, []).append((d.doc_id, in_date))
    covered = {s: [doc for doc, ok in by_sub[s] if ok] for s in target
               if any(ok for _, ok in by_sub.get(s, []))}
    stale = {s: [doc for doc, _ in by_sub[s]] for s in target
             if s in by_sub and s not in covered}
    return {
        "covered": covered,
        "stale_only": stale,
        "uncovered": [s for s in target if s not in by_sub],
        "bad_profile": [s for s in profile if s not in CSF2_SUBCATEGORIES],
        "unrequested": sorted(s for s in by_sub if s not in profile),
        "percent": round(100 * len(covered) / len(target), 1) if target else 0.0,
    }


def format_coverage(name: str, cov: dict) -> str:
    total = len(cov["covered"]) + len(cov["stale_only"]) + len(cov["uncovered"])
    out = [f"CSF 2.0 coverage for profile '{name}': {len(cov['covered'])}/{total} "
           f"subcategories covered by an in-date document ({cov['percent']}%)"]
    for s, docs in cov["covered"].items():
        out.append(f"  covered     {s:<9} {', '.join(docs)}")
    for s, docs in cov["stale_only"].items():
        out.append(f"  STALE ONLY  {s:<9} {', '.join(docs)} (past next review)")
    for s in cov["uncovered"]:
        out.append(f"  UNCOVERED   {s}")
    for s in cov["bad_profile"]:
        out.append(f"  BAD PROFILE {s} ({csf_id_problem(s)})")
    if cov["unrequested"]:
        out.append(f"  also declared, not in this profile: {', '.join(cov['unrequested'])}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--csf"]:
        profiles = load_profiles()
        name = argv[1] if len(argv) > 1 else sorted(profiles)[0]
        cov = csf_coverage(load_library(), profiles[name])
        print(format_coverage(name, cov))
        return 1 if cov["uncovered"] or cov["stale_only"] or cov["bad_profile"] else 0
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
