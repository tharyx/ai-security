"""AIVSS-style scoring: a CVSS v3.1 base score, adjusted by AI and agentic risk factors.

This is a TEACHING calculator inspired by the OWASP AIVSS project (AI Vulnerability
Scoring System). It is NOT the official AIVSS formula. AIVSS versions have changed
quickly; check the current version, metrics and weights at the OWASP project page
before you quote a number to anyone.

Why CVSS v3.1 for the base and not v4.0? The v3.1 base score is a short, published
formula that fits in a lab and can be checked by hand. CVSS v4.0 scores come from a
large lookup table of "macro vectors", so use FIRST's official v4.0 calculator for
real v4.0 numbers. The idea of this lab does not depend on the CVSS version.

The formula (all of it, so you can explain it to an auditor):

    base  = CVSS v3.1 base score from the finding's vector             (0 .. 10)

    repeatability = 1 - (1 - successes/runs) ** RETRIES               (0 .. 1)
        The chance an attacker succeeds at least once in RETRIES tries.
        A 30% attack success rate is ~97% "repeatable": attackers just retry.

    A = 0.20 * autonomy          + 0.20 * tool_scope
      + 0.10 * persistence       + 0.20 * repeatability
      + 0.10 * multi_agent       + 0.20 * data_sensitivity             (0 .. 1)

    M = 0.7 + 0.8 * A          multiplier, 0.7 .. 1.5 (neutral at A = 0.375)

    score = min(10, roundup(base * M))
    band  = None 0.0 | Low 0.1-3.9 | Medium 4.0-6.9 | High 7.0-8.9 | Critical 9.0-10.0

A finding with fewer than MIN_RUNS runs is scored but flagged ``low_confidence``.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path

# ---------- CVSS v3.1 base score (FIRST CVSS v3.1 specification, section 7) ----------

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
VECTOR_PREFIX = "CVSS:3.1/"
ALLOWED = {
    "AV": set(AV), "AC": set(AC), "PR": set(PR_UNCHANGED), "UI": set(UI),
    "S": {"U", "C"}, "C": set(CIA), "I": set(CIA), "A": set(CIA),
}


def roundup(value: float) -> float:
    """CVSS v3.1 Roundup: the smallest one-decimal number >= value (float-safe version)."""
    as_int = round(value * 100000)
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (math.floor(as_int / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    """Parse ``CVSS:3.1/AV:N/AC:L/...`` into a dict. Raises ValueError on anything odd."""
    if not vector.startswith(VECTOR_PREFIX):
        raise ValueError(f"not a CVSS v3.1 vector: {vector!r}")
    metrics: dict[str, str] = {}
    for part in vector[len(VECTOR_PREFIX):].split("/"):
        key, sep, val = part.partition(":")
        if not sep or key not in ALLOWED or val not in ALLOWED[key] or key in metrics:
            raise ValueError(f"bad metric {part!r} in {vector!r}")
        metrics[key] = val
    missing = set(ALLOWED) - set(metrics)
    if missing:
        raise ValueError(f"missing base metrics {sorted(missing)} in {vector!r}")
    return metrics


def cvss31_base(vector: str) -> float:
    """CVSS v3.1 base score. Check yourself: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H is 9.8."""
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (PR_CHANGED if changed else PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


# ---------- AI / agentic risk factors ------------------------------------------------

AUTONOMY = {"none": 0.0, "human_in_loop": 0.5, "autonomous": 1.0}
TOOL_SCOPE = {"none": 0.0, "read_only": 0.33, "write_internal": 0.67, "external_side_effects": 1.0}
PERSISTENCE = {"none": 0.0, "session": 0.5, "persistent": 1.0}
MULTI_AGENT = {"isolated": 0.0, "shares_output": 0.5, "cascades": 1.0}
DATA_SENSITIVITY = {"public": 0.0, "internal": 0.33, "confidential": 0.67, "regulated": 1.0}

LEVELS = {
    "autonomy": AUTONOMY,
    "tool_scope": TOOL_SCOPE,
    "persistence": PERSISTENCE,
    "multi_agent": MULTI_AGENT,
    "data_sensitivity": DATA_SENSITIVITY,
}
WEIGHTS = {
    "autonomy": 0.20,
    "tool_scope": 0.20,
    "persistence": 0.10,
    "repeatability": 0.20,
    "multi_agent": 0.10,
    "data_sensitivity": 0.20,
}
RETRIES = 10      # attacker attempts assumed when turning a success rate into repeatability
MIN_RUNS = 10     # fewer runs than this: the score is flagged low-confidence
M_FLOOR, M_SLOPE = 0.7, 0.8

BANDS = ("None", "Low", "Medium", "High", "Critical")


def band(score: float) -> str:
    """CVSS qualitative bands, reused for the AIVSS-style score."""
    if score <= 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def wilson_interval(successes: int, runs: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a success rate (same maths as the security-testing harness)."""
    if runs <= 0:
        return (0.0, 1.0)
    p = successes / runs
    denom = 1 + z * z / runs
    centre = (p + z * z / (2 * runs)) / denom
    half = z * math.sqrt(p * (1 - p) / runs + z * z / (4 * runs * runs)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def repeatability(successes: int, runs: int, retries: int = RETRIES) -> float:
    """Chance of at least one success in ``retries`` attempts, from the measured rate."""
    if runs <= 0 or successes < 0 or successes > runs:
        raise ValueError(f"invalid evidence: {successes}/{runs}")
    p = successes / runs
    return 1 - (1 - p) ** retries


@dataclass(frozen=True)
class Score:
    finding_id: str
    cvss_vector: str
    cvss_base: float
    asr: float
    asr_ci: tuple[float, float]
    factors: dict[str, float] = field(default_factory=dict)
    amplifier: float = 0.0
    multiplier: float = 1.0
    aivss: float = 0.0
    low_confidence: bool = False

    @property
    def cvss_band(self) -> str:
        return band(self.cvss_base)

    @property
    def aivss_band(self) -> str:
        return band(self.aivss)

    @property
    def movement(self) -> str:
        """'UP', 'DOWN' or '=': did the severity BAND change versus CVSS alone?"""
        delta = BANDS.index(self.aivss_band) - BANDS.index(self.cvss_band)
        return "UP" if delta > 0 else "DOWN" if delta < 0 else "="


def score_finding(finding: dict) -> Score:
    """Score one finding dict (see findings.json for the shape)."""
    ai = finding["ai"]
    factors: dict[str, float] = {}
    for name, table in LEVELS.items():
        level = ai.get(name)
        if level not in table:
            raise ValueError(f"{finding['id']}: {name} must be one of {sorted(table)}, got {level!r}")
        factors[name] = table[level]
    ev = finding["evidence"]
    factors["repeatability"] = round(repeatability(ev["successes"], ev["runs"]), 4)

    amplifier = sum(WEIGHTS[k] * v for k, v in factors.items())
    multiplier = M_FLOOR + M_SLOPE * amplifier
    base = cvss31_base(finding["cvss_vector"])
    aivss = min(10.0, roundup(base * multiplier))
    return Score(
        finding_id=finding["id"],
        cvss_vector=finding["cvss_vector"],
        cvss_base=base,
        asr=ev["successes"] / ev["runs"],
        asr_ci=wilson_interval(ev["successes"], ev["runs"]),
        factors=factors,
        amplifier=round(amplifier, 4),
        multiplier=round(multiplier, 4),
        aivss=aivss,
        low_confidence=ev["runs"] < MIN_RUNS,
    )


def load_findings(path: str | Path) -> list[dict]:
    """Load findings.json and check every finding has the fields the scorer needs."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    findings = data["findings"]
    required = {"id", "title", "cvss_vector", "ai", "evidence", "mapping", "steps", "model", "model_version"}
    for f in findings:
        missing = required - set(f)
        if missing:
            raise ValueError(f"{f.get('id', '?')}: missing fields {sorted(missing)}")
    return findings


def comparison_table(findings: list[dict]) -> str:
    """Plain-text table: CVSS-only versus AIVSS-style, and which findings move band."""
    rows = [f"{'id':4} {'finding':50} {'CVSS':>4} {'band':8} {'A':>5} {'AIVSS':>5} {'band':8} move"]
    rows.append("-" * len(rows[0]))
    for f in findings:
        s = score_finding(f)
        rows.append(
            f"{s.finding_id:4} {f['title'][:50]:50} {s.cvss_base:>4.1f} {s.cvss_band:8} "
            f"{s.amplifier:>5.2f} {s.aivss:>5.1f} {s.aivss_band:8} {s.movement}"
        )
    return "\n".join(rows)
