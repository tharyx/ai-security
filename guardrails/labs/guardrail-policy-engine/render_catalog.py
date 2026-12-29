"""Render guardrails/rules/catalog.json into guardrails/08-rules-catalog.md.

Run from the repo root:
    .venv/Scripts/python guardrails/labs/guardrail-policy-engine/render_catalog.py          # write the page
    .venv/Scripts/python guardrails/labs/guardrail-policy-engine/render_catalog.py --check  # exit 1 if out of sync

The JSON is the single source of truth. Never edit 08-rules-catalog.md by hand: edit the JSON,
re-run this script, and let test_gr_policy_engine.py check that both agree.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
GUARDRAILS = HERE.parents[1]
CATALOG_PATH = GUARDRAILS / "rules" / "catalog.json"
PAGE_PATH = GUARDRAILS / "08-rules-catalog.md"


def cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def slug(heading: str) -> str:
    """GitHub-style heading anchor."""
    s = heading.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def layer_heading(prefix: str, layer: str) -> str:
    return f"{prefix}: {layer}"


HEADER = """# 08 · Rules catalog (generated)

> **Generated file.** Source of truth: [`rules/catalog.json`](rules/catalog.json). Generator: [`labs/guardrail-policy-engine/render_catalog.py`](labs/guardrail-policy-engine/render_catalog.py). Do not edit this page by hand; a test fails if it drifts from the JSON.

## In one minute

- **{total} rules in nine layers**, each with an ID (`GR-<LAYER>-nnn`), what it checks, a default **mode per risk tier**, severity, fail mode, an **owner role** and an **exception approver role**, the evidence it logs, false-positive notes, example products and framework mappings.
- **Modes are per tier**: the same rule can `log` on a Tier 1 internal FAQ bot and `block` on a Tier 3 customer agent. Pick the tier with [07 · Which guardrail when](07-which-guardrail-when.md) or the [guardrail-selector lab](labs/guardrail-selector/README.md).
- **Owner ≠ approver** for every rule (separation of duties). Who does what is in [09 · Roles, RACI and operating model](09-roles-raci-and-operating-model.md).
- **Mappings are orientation, not certification.** Verify OWASP, OWASP Agentic (ASI), MITRE ATLAS, NIST AI RMF and ISO/IEC 42001 references at source. Product names are examples, not endorsements; features change, so verify at source.

**DBA analogy.** The catalog is the data dictionary for your guardrails: every constraint has a name, a definition, an owner and a documented reason. A per-application policy enables a subset of those constraints. New ones start in shadow, like Oracle Database Vault's simulation mode (log every violation, block nothing), and are enforced once the log shows they are right.

## How to read the tables

| Field | Meaning |
|---|---|
| **ID** | `GR-<LAYER>-nnn`. Numbers are never reused; retired rules stay in the JSON history |
| **Type** | `preventive` (stops it), `detective` (finds it), `corrective` (fixes or recovers) · `hard` (deterministic: ACL, schema, policy as code) or `soft` (probabilistic: classifier, model judge) |
| **T1 / T2 / T3** | Default mode at risk Tier 1 / 2 / 3. A mode never gets weaker as the tier rises |
| **Sev.** | Severity if the rule fires on a real attack: low / medium / high / critical. `hard` + `critical` rules are **non-waivable at Tier 3** |
| **Fail** | What happens when the detector errors or times out: `open` (allow and alert) or `closed` (withhold and alert) |
| **Owner → approver** | Owner role maintains the rule and its tuning. Approver role signs exceptions and mode changes. Tier 3 needs a second approver (Risk Owner / CISO) |
| **Req. from** | Tier from which the rule is **required** when its use case applies; below that it is **recommended** |
| **Evidence** | What the decision log must contain (feeds GR-OPS-001 and the SOC) |

| Mode | Effect |
|---|---|
{modes}

| Rollout stage | Effect on the mode |
|---|---|
{stages}

## Summary by layer

| Layer | Rules | Preventive / detective / corrective | Hard / soft | Critical |
|---|---|---|---|---|
{summary}

Use cases (column "Applies to"): {use_cases}.
"""

FOOTER = """
## How to add a rule

1. **Check it is new.** Search the JSON for the control; extend an existing rule's `checks` if it is the same control with a different product.
2. **Pick the prefix and the next free number** (`GR-OUT-009`). Never reuse a retired number.
3. **Fill every field** in `rules/catalog.json`: `checks` in one or two plain sentences; `control_type`; `hard_or_soft`; `default_mode` for all three tiers (never weaker at a higher tier); `severity`; `fail_mode`; `owner_role` and a different `approver_role` (exact role names from [09](09-roles-raci-and-operating-model.md)); `evidence`; `false_positive_notes`; hedged `example_products`; `mappings`; `applies_to_use_cases`; `required_from_tier`.
4. **Validate and render:** run the selector tests (catalog validation) and `render_catalog.py`, then commit the JSON and this page together. CI fails if they drift.
5. **Raise a change request** with [`templates/guardrail-change-request.md`](templates/guardrail-change-request.md). The rule owner requests, the approver role approves.
6. **Roll out in shadow** for at least one representative week, then follow [`templates/rollout-checklist.md`](templates/rollout-checklist.md) to warn and enforce.

## Scenario: a Kiro commit adds `checkov:skip`

A developer asks Kiro to "make the pipeline green". Kiro adds `# checkov:skip=CKV_AZURE_134: temporary` above an Azure AI services account that has public network access.

| Step | Rule | What happens |
|---|---|---|
| 1 | GR-CODE-006 (soft) | The security steering file says "never add suppressions without a ticket". Kiro ignored it; steering is guidance, not a gate |
| 2 | GR-PIPE-003 (hard) | The PR check finds a new suppression without a ticket id and blocks the merge (Tier 2/3) |
| 3 | GR-PIPE-005 / GR-CLD-003 | Even with the skip, the plan-time policy (OPA/Conftest) and the cloud Deny policy reject `public_network_access_enabled = true` |
| 4 | GR-OPS-001 / GR-OPS-004 | The block is logged; repeated attempts from the same repo raise a SOC alert |
| 5 | Exception path | If the public endpoint is really needed, the AI Product Owner raises an exception (time-boxed, compensating control, Security Architect + Risk Owner / CISO at Tier 3) |

The [policy-engine lab](labs/guardrail-policy-engine/README.md) runs exactly this event (E09, E11).

## Interview questions

<details><summary><b>Q1. Why keep guardrail rules in a JSON catalog instead of a wiki page?</b></summary>
Because tools read it. The selector picks rules per application from the same file the engine enforces and the page is rendered from, so there is one truth. Changes go through pull requests with review, history and a test that the rendered page matches. A wiki drifts silently; a catalog in Git drifts loudly.
</details>

<details><summary><b>Q2. Why does one rule have a different mode per tier?</b></summary>
Risk differs, and so does the cost of a false positive. A prompt-injection classifier that logs on an internal FAQ bot costs nothing and teaches you the false-positive rate. The same classifier must block on a customer agent that can issue refunds. Per-tier defaults give consistency without forcing Tier 3 friction on Tier 1 systems, and a mode never gets weaker as the tier rises.
</details>

<details><summary><b>Q3. How do you choose fail-open or fail-closed for a guardrail?</b></summary>
Ask what happens if the check silently stops. Hard controls that protect data or money (ACL pre-filter, output PII redaction, HITL for refunds, secret blocking) fail closed: withhold the answer or action and alert. Soft, high-volume quality checks (topic filter, grounding score) often fail open with an alert, so a provider outage does not take the product down. Either way, GR-OPS-006 monitors timeouts and fail-open counts, because a fail-open guardrail that nobody watches is just off.
</details>

<details><summary><b>Q4. How do you map guardrails to frameworks without over-claiming?</b></summary>
Map each rule to the risk it reduces (OWASP LLM 2026 name, OWASP Agentic ASI id, MITRE ATLAS technique name) and to the governance function or control area it evidences (NIST AI RMF function, ISO/IEC 42001 Annex A area). Mark it "verify", because IDs and names change between versions, and say "supports" rather than "complies". The catalog is evidence for an audit, not the audit.
</details>

<details><summary><b>Q5. A team wants a new guardrail rule. Walk me through it.</b></summary>
Confirm it is not an existing rule with a new product. Add it to the JSON with every field, a distinct owner and approver role, per-tier modes and false-positive notes. Validate and render the page, raise a change request approved by the approver role, roll it out in shadow for a representative week, measure FP rate, latency p95 and detection on the red-team set, then promote to warn and enforce with the rollout checklist. Tier 3 enforcement needs two approvers.
</details>

## References

- OWASP Top 10 for LLM Applications (repo uses the 2026 names; see [the 2023 vs 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)) and OWASP Top 10 for Agentic Applications (ASI01–ASI10): https://genai.owasp.org/ (verify)
- MITRE ATLAS: https://atlas.mitre.org/ (technique names checked against ATLAS 2026.12; see [cheat sheet 09](../cheat-sheets/09-mitre-atlas-map.md))
- NIST AI RMF 1.0 and NIST AI 600-1: https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023 (Annex A control areas): https://www.iso.org/standard/42001 (verify clause numbers against your copy)
- CIS Benchmarks (cloud control wording is "CIS-style", not quoted): https://www.cisecurity.org/cis-benchmarks
- Repo: [07-ai-governance lesson 02 (roles, policy, exceptions)](../07-ai-governance/02-roles-policies-and-operating-model.md), [red-team scorecard lab](../cheat-sheets/labs/red-team-scorecard/README.md)
"""


def render(cat: dict) -> str:
    rules = cat["rules"]
    asi = cat["reference"]["owasp_agentic"]
    modes = "\n".join(f"| `{k}` | {v} |" for k, v in cat["modes"].items())
    stages = "\n".join(f"| `{k}` | {v} |" for k, v in cat["rollout_stages"].items())
    summary_rows = []
    for prefix, layer in cat["layers"].items():
        rs = [r for r in rules if r["id"].startswith(prefix + "-")]
        ct = Counter(r["control_type"] for r in rs)
        hs = Counter(r["hard_or_soft"] for r in rs)
        crit = sum(r["severity"] == "critical" for r in rs)
        summary_rows.append(f"| [{prefix} {layer}](#{slug(layer_heading(prefix, layer))}) | {len(rs)} | "
                            f"{ct['preventive']} / {ct['detective']} / {ct['corrective']} | {hs['hard']} / {hs['soft']} | {crit} |")
    summary_rows.append(f"| **Total** | **{len(rules)}** | | | |")
    use_cases = "; ".join(f"`{k}` = {v}" for k, v in cat["use_cases"].items())
    out = [HEADER.format(total=len(rules), modes=modes, stages=stages, summary="\n".join(summary_rows),
                         use_cases=use_cases)]
    for prefix, layer in cat["layers"].items():
        rs = [r for r in rules if r["id"].startswith(prefix + "-")]
        out.append(f"## {layer_heading(prefix, layer)}\n")
        out.append("| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |")
        out.append("|---|---|---|---|---|---|---|---|---|")
        for r in rs:
            m = r["default_mode"]
            out.append(
                f"| **{r['id']}** | {cell(r['title'])} | {cell(r['checks'])} | {r['control_type']} · {r['hard_or_soft']} | "
                f"{m['tier1']} / {m['tier2']} / {m['tier3']} | {r['severity']} | {r['fail_mode']} | "
                f"{r['owner_role']} → {r['approver_role']} | Tier {r['required_from_tier']} |")
        out.append("\n**Evidence and tuning**\n")
        out.append("| ID | Evidence logged | False-positive notes | Example products (verify) |")
        out.append("|---|---|---|---|")
        for r in rs:
            out.append(f"| {r['id']} | {cell(r['evidence'])} | {cell(r['false_positive_notes'])} | "
                       f"{cell('; '.join(r['example_products']))} |")
        out.append("\n**Mappings (verify at source) and use cases**\n")
        out.append("| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |")
        out.append("|---|---|---|---|---|---|---|---|")
        for r in rs:
            mp = r["mappings"]
            agentic = "; ".join(f"{a} {asi[a]}" for a in mp["owasp_agentic"]) or "–"
            out.append(
                f"| {r['id']} | {cell('; '.join(mp['owasp_llm_2026']) or '–')} | {agentic} | "
                f"{cell('; '.join(mp['mitre_atlas']) or '–')} | {', '.join(mp['nist_ai_rmf'])} | "
                f"{cell('; '.join(mp['iso_42001']))} | {cell(mp.get('cloud_control', '') or '–')} | "
                f"{', '.join(f'`{u}`' for u in r['applies_to_use_cases'])} |")
        out.append("")
    out.append(FOOTER)
    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Render the guardrail rules catalog page")
    ap.add_argument("--check", action="store_true", help="exit 1 if the page is out of sync with the JSON")
    a = ap.parse_args(argv)
    page = render(json.loads(CATALOG_PATH.read_text(encoding="utf-8")))
    if a.check:
        current = PAGE_PATH.read_text(encoding="utf-8") if PAGE_PATH.exists() else ""
        if current != page:
            print(f"{PAGE_PATH.name} is out of sync with catalog.json: run render_catalog.py")
            return 1
        print(f"{PAGE_PATH.name} is in sync")
        return 0
    PAGE_PATH.write_text(page, encoding="utf-8", newline="\n")
    print(f"wrote {PAGE_PATH.name} ({len(page.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
