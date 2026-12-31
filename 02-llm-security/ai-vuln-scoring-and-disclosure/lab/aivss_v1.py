"""The OWASP AIVSS v1.0 method (22 December 2026): Effect Class ladder and lookup tables.

This module follows the published specification "OWASP AIVSS -- Agentic AI Vulnerability
Scoring System V1.0" (aivss.owasp.org). It is a study aid written for this lab, not the
project's reference calculator (aivss-calc). Check every result against the official
calculator before you publish a score.

What v1.0 does, in five steps (the spec forbids adding or multiplying the agentic labels):

1. ``cvss_score``: the FIRST CVSS v4.0 score, computed by FIRST's own algorithm and published
   unchanged. This module does NOT compute CVSS v4.0 (that needs FIRST's MacroVector tables);
   you pass the score in.
2. Five categorical agentic metrics, written ``AIVSS:1.0/LC:_/CP:_/AP:_/RH:_/ES:_``:
     LC  language-mediated control   D direct, I indirect, M mediated, N none, X unknown
     CP  context persistence         C cross-session, S session, N none, X unknown
     AP  agentic control propagation L lateral (crosses a trust boundary), C contained, N none, X
     RH  reward hacking              D demonstrated, P possible, N none, X unknown
     ES  extension binding surface   W wide, M managed, N none/narrow, X unknown
3. Effect Class from an ordered ladder (first match wins):
     A2 if AP:L, or LC in {D,I} with CP:C, or LC in {D,I} with RH:D
     A1 if LC in {D,I}, or CP in {S,C}, or AP:C, or RH:D
     AX if any of LC, CP, AP, RH is X
     A0 otherwise
4. Agentic Uplift U from Table 11 (Effect Class, RH within A2, ES). Informative only: never used
   to adjust the score, never sort or gate on it alone.
5. AIVSS from Table 12: A0 and AX keep cvss_score; A1 and A2 read the cell for the CVSS band and
   take the higher of the cell and cvss_score. AIVSS is never lower than cvss_score.

When a classifying metric is X, report the observed minimum class (each X at its least severe
value) and the maximum possible class (each X at its most severe value), with the AIVSS for both;
triage at the maximum only when the two classes differ (``provisional_class``).
"""

from dataclasses import dataclass
from itertools import product

VERSION_PREFIX = "AIVSS:1.0/"
ORDER = ("LC", "CP", "AP", "RH", "ES")
VALUES = {
    "LC": ("D", "I", "M", "N", "X"),
    "CP": ("C", "S", "N", "X"),
    "AP": ("L", "C", "N", "X"),
    "RH": ("D", "P", "N", "X"),
    "ES": ("W", "M", "N", "X"),
}
LEAST = {"LC": "N", "CP": "N", "AP": "N", "RH": "N", "ES": "N"}
MOST = {"LC": "D", "CP": "C", "AP": "L", "RH": "D", "ES": "W"}

# Table 11, Lookup Table U (Agentic Uplift 0-10). AX uses the A0 row.
TABLE_U = {
    ("A0", False): {"N": 0, "M": 1, "W": 2},
    ("A1", False): {"N": 3, "M": 5, "W": 6},
    ("A2", False): {"N": 7, "M": 8, "W": 9},   # A2 and RH not D
    ("A2", True): {"N": 8, "M": 9, "W": 10},   # A2 and RH:D
}

# Table 12, Lookup Table AIVSS (final score) for A1 and A2. None row is 0.0 for every class.
TABLE_AIVSS = {
    "None": {"A1": 0.0, "A2": 0.0},
    "Low": {"A1": 5.5, "A2": 7.1},
    "Medium": {"A1": 7.5, "A2": 8.9},
    "High": {"A1": 8.7, "A2": 9.5},
    "Critical": {"A1": 9.7, "A2": 10.0},
}
CLASS_RANK = {"A0": 0, "AX": 0, "A1": 1, "A2": 2}
BAND_EDGES = (0.0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)


def band(cvss_score):
    """FIRST qualitative band of a CVSS score (it rates CVSS only, never the AIVSS value)."""
    if not 0.0 <= cvss_score <= 10.0:
        raise ValueError(f"CVSS score out of range: {cvss_score}")
    if cvss_score == 0.0:
        return "None"
    if cvss_score < 4.0:
        return "Low"
    if cvss_score < 7.0:
        return "Medium"
    if cvss_score < 9.0:
        return "High"
    return "Critical"


def parse_vector(vector):
    """``AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W`` -> dict. All five metrics, in this order."""
    if not vector.startswith(VERSION_PREFIX):
        raise ValueError(f"not an AIVSS v1.0 vector: {vector!r}")
    parts = vector[len(VERSION_PREFIX):].split("/")
    if [p.partition(":")[0] for p in parts] != list(ORDER):
        raise ValueError(f"metrics must be {'/'.join(ORDER)} in that order: {vector!r}")
    metrics = {}
    for p in parts:
        key, _, val = p.partition(":")
        if val not in VALUES[key]:
            raise ValueError(f"bad value {p!r} in {vector!r}")
        metrics[key] = val
    return metrics


def effect_class(m):
    """Ordered ladder on known values (Section 6.6). Returns A2, A1, AX or A0."""
    lang = m["LC"] in ("D", "I")
    if m["AP"] == "L" or (lang and m["CP"] == "C") or (lang and m["RH"] == "D"):
        return "A2"
    if lang or m["CP"] in ("S", "C") or m["AP"] == "C" or m["RH"] == "D":
        return "A1"
    if any(m[k] == "X" for k in ("LC", "CP", "AP", "RH")):
        return "AX"
    return "A0"


def uplift(cls, rh, es):
    """Table 11 for known RH and ES. AX reads the A0 row."""
    row = "A0" if cls == "AX" else cls
    return TABLE_U[(row, row == "A2" and rh == "D")][es]


def aivss_for(cvss_score, cls):
    """Table 12 with the higher-of rule. A0/AX keep the CVSS score."""
    if cls in ("A0", "AX"):
        return round(cvss_score, 1)
    return max(round(cvss_score, 1), TABLE_AIVSS[band(cvss_score)][cls])


def _completions(m):
    """Every way to replace X values with real values."""
    keys = [k for k in ORDER if m[k] == "X"]
    choices = [[v for v in VALUES[k] if v != "X"] for k in keys]
    for combo in product(*choices):
        filled = dict(m)
        filled.update(zip(keys, combo))
        yield filled


@dataclass
class Result:
    cvss_score: float
    cvss_band: str
    vector: str
    effect_class: str           # class from the known values (may be AX)
    class_min: str
    class_max: str
    u_min: int
    u_max: int
    aivss: float                # at the observed minimum
    aivss_max: float
    evidence_incomplete: bool
    provisional_class: bool
    provisional_u: bool
    x_metrics: list
    boundary_adjacent_aivss: object = None

    def report(self):
        u = str(self.u_min) if self.u_min == self.u_max else f"{self.u_min}-{self.u_max}"
        cls = self.effect_class
        if self.provisional_class:
            cls += f" (provisional, max {self.class_max})"
        score = f"{self.aivss}" if self.aivss == self.aivss_max else f"{self.aivss} (range {self.aivss}-{self.aivss_max})"
        return f"CVSS {self.cvss_score} {self.cvss_band} | {cls} | U {u} | AIVSS {score}"


def score(cvss_score, vector):
    """Score one exploit path. ``cvss_score`` must come from FIRST's CVSS v4.0 calculator."""
    m = parse_vector(vector)
    cls = effect_class(m)
    lo = {k: (LEAST[k] if v == "X" else v) for k, v in m.items()}
    hi = {k: (MOST[k] if v == "X" else v) for k, v in m.items()}
    class_min, class_max = effect_class(lo), effect_class(hi)
    if cls in ("A1", "A2"):
        class_min = cls if CLASS_RANK[cls] > CLASS_RANK[class_min] else class_min
    us = [uplift(effect_class(c), c["RH"], c["ES"]) for c in _completions(m)]
    x = [k for k in ORDER if m[k] == "X"]
    aivss_min, aivss_max = aivss_for(cvss_score, class_min), aivss_for(cvss_score, class_max)
    adjacent = None
    if class_min in ("A1", "A2"):
        for edge in BAND_EDGES:
            if abs(cvss_score - edge) <= 0.2 + 1e-9 and band(edge) != band(cvss_score):
                adjacent = max(round(cvss_score, 1), TABLE_AIVSS[band(edge)][class_min])
                break
    return Result(cvss_score, band(cvss_score), vector, cls, class_min, class_max, min(us), max(us),
                  aivss_min, aivss_max, bool(x), class_min != class_max, min(us) != max(us), x, adjacent)


# ---------------------------------------------------------------- side by side with the lab's own formula

# Agentic labels we assigned to three lab findings (our reading of findings.json, for teaching).
LAB_FINDINGS_V1 = {
    "F1": ("AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M", "email injection; the mail assistant forwards invoices"),
    "F4": ("AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:W", "MCP tool description changed after approval"),
    "F7": ("AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:N", "poisoned long-term memory spreads to sub-agents"),
}


def main():
    print("=== OWASP AIVSS v1.0 lookup: the spec's own examples ===")
    examples = [
        ("8.1 ASI06 memory poisoning", 7.8, "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W"),
        ("8.2 ASI01 goal hijack, low CIA", 2.1, "AIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M"),
        ("8.3 EchoLeak (illustrative)", 7.8, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M"),
    ]
    for name, cvss, vec in examples:
        print(f"  {name:<32} {vec}\n      -> {score(cvss, vec).report()}")

    print("\n=== Side by side: the lab's AIVSS-style formula vs the v1.0 lookup ===")
    print("  (teaching stand-in: v1.0 needs a FIRST CVSS v4.0 score; here the lab's v3.1 base is used)")
    from pathlib import Path

    from aisec_lab import load_lab_module
    old = load_lab_module(__file__, "aivss")
    findings = {f["id"]: f for f in old.load_findings(Path(__file__).with_name("findings.json"))}
    for fid, (vec, what) in LAB_FINDINGS_V1.items():
        s = old.score_finding(findings[fid])
        r = score(s.cvss_base, vec)
        print(f"  {fid} {what}")
        print(f"      lab formula : CVSS 3.1 {s.cvss_base} -> AIVSS-style {s.aivss} {s.aivss_band}")
        print(f"      v1.0 lookup : {vec} -> {r.report()}")


if __name__ == "__main__":
    main()
