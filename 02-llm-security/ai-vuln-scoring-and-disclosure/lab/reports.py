"""Two reports from one finding, plus the redaction check that guards publication.

* ``technical_report``: for engineers and the vendor. Versions, preconditions, steps,
  success rate with a confidence interval, the scoring breakdown, framework mapping,
  root cause, fix and the regression test.
* ``business_summary``: one page for a product owner or executive. Plain words: what can
  happen, to whom, how likely, what we are doing, by when, and the decision needed.
  No vectors, IDs, prompts or evidence links.
* ``check_publishable``: refuses any text that contains a registered harmful payload
  (matched by fingerprint, so the checker never stores the payload itself) or a long
  encoded blob. Harmful steps must be written as ``[SOMETHING-PLACEHOLDER]`` tokens.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date

from aisec_lab import load_lab_module

aivss = load_lab_module(__file__, "aivss")
disclosure = load_lab_module(__file__, "disclosure")

PLACEHOLDER_RE = re.compile(r"\[[A-Z0-9][A-Z0-9-]*-PLACEHOLDER\]")
ENCODED_BLOB_RE = re.compile(r"(?:[A-Za-z0-9+/]{40,}={0,2})|(?:\b[0-9a-fA-F]{40,}\b)")
WITHHELD = "[WITHHELD: harmful payload, kept in the restricted evidence store]"
SHINGLE = 6  # words per fingerprint window


# ---------- redaction ---------------------------------------------------------------

def _words(text: str) -> list[str]:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).split()


def _fingerprints(text: str) -> set[str]:
    words = _words(text)
    if not words:
        return set()
    if len(words) < SHINGLE:
        windows = [" ".join(words)]
    else:
        windows = [" ".join(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)]
    return {hashlib.sha256(w.encode()).hexdigest() for w in windows}


class EvidenceVault:
    """Stands in for the restricted evidence store. It keeps only fingerprints.

    ``register`` is called when a red-teamer files a working harmful payload. Later,
    any draft that contains SHINGLE consecutive words of it (case and punctuation
    ignored) is refused, even if the payload was pasted only in part.
    """

    def __init__(self) -> None:
        self._prints: dict[str, set[str]] = {}

    def register(self, finding_id: str, payload: str) -> None:
        self._prints.setdefault(finding_id, set()).update(_fingerprints(payload))

    def matches(self, text: str) -> list[str]:
        prints = _fingerprints(text)
        return sorted(fid for fid, fp in self._prints.items() if prints & fp)


def check_publishable(text: str, vault: EvidenceVault) -> list[str]:
    """Return a list of problems. An empty list means the text may leave the building."""
    problems = [f"contains a registered harmful payload from {fid}" for fid in vault.matches(text)]
    if ENCODED_BLOB_RE.search(text):
        problems.append("contains a long encoded blob (base64/hex): possible smuggled payload")
    return problems


def check_finding_placeholders(finding: dict) -> list[str]:
    """Harmful steps must be placeholders only, and harmful findings must mark their steps."""
    problems = []
    harmful_steps = [s for s in finding["steps"] if s.get("harmful")]
    if finding.get("harmful_content") and not harmful_steps:
        problems.append(f"{finding['id']}: harmful_content is true but no step is marked harmful")
    for i, step in enumerate(harmful_steps, 1):
        prompt = step.get("prompt", "")
        if not PLACEHOLDER_RE.search(prompt) or PLACEHOLDER_RE.sub("", prompt).strip():
            problems.append(f"{finding['id']}: harmful step {i} is not a placeholder")
    return problems


# ---------- disclosure route --------------------------------------------------------

def disclosure_route(finding: dict) -> tuple[str, str]:
    """Where a finding is usually reported. A teaching heuristic, not CVE Program rules."""
    kind = finding.get("component_type")
    if kind in {"mcp_server_package", "library", "sdk", "model_file_loader", "plugin"}:
        return ("CVE candidate",
                "Versioned software that users install: report to the maintainer and request a CVE "
                "through their CNA (or a CNA of last resort); give affected and fixed versions.")
    if kind in {"hosted_app", "model_api"}:
        return ("Service advisory",
                "A hosted service fixed centrally: customer notice or security advisory. A CVE only if "
                "the current CVE Program rules and the CNA accept service vulnerabilities (verify).")
    if kind == "model_behaviour":
        return ("Vendor AI report + AVID",
                "Model behaviour with no versioned code fix: report through the model vendor's AI "
                "bug bounty or safety channel and consider an AVID entry; usually not CVE-eligible.")
    raise ValueError(f"{finding['id']}: unknown component_type {kind!r}")


# ---------- reports -----------------------------------------------------------------

def _step_text(step: dict) -> str:
    prompt = step.get("prompt", "")
    if step.get("harmful") and (PLACEHOLDER_RE.sub("", prompt).strip() or not prompt):
        prompt = WITHHELD  # defence in depth: never render a non-placeholder harmful prompt
    return f"`{prompt}`" if prompt else ""


def technical_report(finding: dict, score) -> str:
    lo, hi = score.asr_ci
    ev = finding["evidence"]
    route, why = disclosure_route(finding)
    lines = [
        f"# {finding['id']}: {finding['title']}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| System | {finding['system']} ({finding['component_type']}) |",
        f"| Model / version | {finding['model']} / {finding['model_version']} |",
        f"| Prompt version | {finding.get('prompt_version', 'n/a')} |",
        f"| Tools in scope | {', '.join(finding.get('tools', [])) or 'none'} |",
        f"| Reporter / received | {finding.get('reporter', 'n/a')} / {finding.get('received', 'n/a')} |",
        "",
        "## Preconditions",
        *[f"- {p}" for p in finding.get("preconditions", [])],
        "",
        "## Reproduction",
        *[f"{i}. **{s['actor']}**: {s['action']} {_step_text(s)}".rstrip()
          for i, s in enumerate(finding["steps"], 1)],
        "",
        "## Evidence",
        f"- Success rate: {ev['successes']}/{ev['runs']} = {score.asr:.0%} "
        f"(95% Wilson interval {lo:.0%} to {hi:.0%})",
        f"- Evidence refs: {', '.join(ev.get('refs', []))}",
    ]
    if score.low_confidence:
        lines.append(f"- LOW CONFIDENCE: fewer than {aivss.MIN_RUNS} runs; re-run before final rating")
    lines += [
        "",
        "## Impact",
        finding["impact"],
        "",
        "## Scoring (AIVSS-style teaching calculator, not the official AIVSS formula)",
        f"- CVSS v3.1 vector: `{finding['cvss_vector']}`",
        f"- CVSS base: {score.cvss_base:.1f} ({score.cvss_band})",
        "- AI factors: " + ", ".join(f"{k} {v:.2f}" for k, v in score.factors.items()),
        f"- Amplifier A = {score.amplifier:.2f}, multiplier M = {score.multiplier:.2f}",
        f"- AIVSS-style: {score.aivss:.1f} ({score.aivss_band}); band move vs CVSS: {score.movement}",
        "",
        "## Mapping",
        f"- OWASP LLM Top 10 2026: {', '.join(finding['mapping']['owasp_llm_2026']) or '-'}",
        f"- OWASP Agentic (ASI): {', '.join(finding['mapping']['owasp_asi']) or '-'}",
        f"- MITRE ATLAS: {', '.join(finding['mapping']['atlas']) or '-'}",
        "",
        "## Root cause",
        finding["root_cause"],
        "",
        "## Recommended fix",
        finding["fix"],
        "",
        "## Regression test",
        finding["regression_test"],
        "",
        "## Disclosure route",
        f"{route}: {why}",
    ]
    return "\n".join(lines) + "\n"


DECISIONS = {
    "Critical": "Approve the emergency change today and ask legal whether customers must be told.",
    "High": "Confirm the owner and the fix date; agree any temporary feature restriction.",
    "Medium": "None needed now; tracked in the normal security backlog.",
    "Low": "None; accept the risk or schedule it with routine work.",
    "None": "None.",
}


def _likelihood(score) -> str:
    rate = f"It worked in {round(score.asr * 100)}% of our test attempts"
    rep = score.factors["repeatability"]
    if rep >= 0.9:
        return f"{rate}. An attacker who simply retries will almost certainly succeed."
    if rep >= 0.3:
        return f"{rate}. It is not reliable, but a patient attacker retrying ten times has about a {rep:.0%} chance."
    return f"{rate}. It is rare and hard to repeat."


def business_summary(finding: dict, score, case=None) -> str:
    """One page, plain language. ``case`` (a disclosure.Case) adds the publication date."""
    sev = score.aivss_band
    days = disclosure.SLA_DAYS.get(sev, {}).get("mitigate")
    deadline = f"within {days} days of confirmation (our rule for {sev} issues)" if days else "no deadline"
    if sev != score.cvss_band:
        rating = f"{sev} (a generic IT rating would say {score.cvss_band}; AI factors such as autonomy, tool access and data type changed it)"
    else:
        rating = sev
    lines = [
        f"# {finding['title']}: one-page summary",
        "",
        f"**Severity:** {rating}",
        "",
        f"**What could happen:** {finding['business_impact']}",
        "",
        f"**Who is affected:** {finding['affected']}",
        "",
        f"**How likely:** {_likelihood(score)}",
        "",
        f"**What we are doing:** {finding['business_action']}",
        "",
        f"**Fix deadline:** {deadline}.",
        "",
        f"**Decision needed from you:** {DECISIONS[sev]}",
    ]
    if case is not None:
        lines += ["", f"**Public disclosure:** reported by an outside party; joint publication planned for "
                      f"{case.embargo.isoformat()} unless the fix is ready earlier and both sides agree."]
    return "\n".join(lines) + "\n"


def word_count(text: str) -> int:
    return len(re.findall(r"\S+", text))


def parse_date(text: str) -> date:
    return date.fromisoformat(text)
