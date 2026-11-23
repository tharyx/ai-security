"""Guardrail selector: application profile -> risk tier -> guardrail policy + rationale.

Run from the repo root:
    .venv/Scripts/python guardrails/labs/guardrail-selector/selector.py guardrails/labs/guardrail-selector/fixtures/apps/hr-policy-chatbot.json --out <dir>

Everything is deterministic and offline. The rules come from guardrails/rules/catalog.json,
the single source of truth; this module never invents a rule.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG_PATH = HERE.parents[1] / "rules" / "catalog.json"
FIXTURES = HERE / "fixtures"

MODES = ("log", "warn", "redact", "block", "escalate")
PREFIXES = ("GR-IN", "GR-RAG", "GR-OUT", "GR-AGT", "GR-CODE", "GR-PIPE", "GR-CLD", "GR-DATA", "GR-OPS")
ID_RE = re.compile(r"^(GR-(?:IN|RAG|OUT|AGT|CODE|PIPE|CLD|DATA|OPS))-(\d{3})$")
ASI_RE = re.compile(r"^ASI(0[1-9]|10)$")
NIST_FUNCTIONS = ("Govern", "Map", "Measure", "Manage")

# ------------------------------------------------------------------ scoring (documented in README)
AUDIENCE = {"internal": 0, "external": 2, "public": 3}
CLASSIFICATION = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
PERSONAL_DATA = {"none": 0, "basic": 1, "sensitive": 2}
TOOL_IMPACT = {"read": 1, "write": 2, "external_comm": 2, "financial": 3, "destructive": 3}
AUTONOMY = {"none": 0, "suggest": 0, "act_with_approval": 1, "autonomous": 2}
WRITE_IMPACTS = {"write", "external_comm", "financial", "destructive"}
TIER_CUTS = ((4, 1), (9, 2))  # score <= 4 -> Tier 1, <= 9 -> Tier 2, else Tier 3
# Rules that apply to every use case in these layers are a platform baseline: the landing zone,
# pipeline templates and SOC provide them once for every app ("inherited controls").
BASELINE_LAYERS = ("GR-PIPE", "GR-CLD", "GR-DATA", "GR-OPS")
RUNTIME_KINDS = ("chatbot", "agent", "coding_assistant")
# exit criteria for shadow -> warn -> enforce (09 section 5); owners may tighten them per app
ROLLOUT_CRITERIA = {"min_events": 20, "max_fp_rate": 0.05, "max_p95_ms": 150, "min_detection_rate": 0.8}
RUNTIME_LAYERS = ("GR-IN", "GR-RAG", "GR-OUT", "GR-AGT")


def layer_applies(prefix: str, profile: dict) -> tuple[bool, str]:
    """Layer prerequisites: a rule is only selected if the app has the component the layer protects."""
    if prefix in ("GR-IN", "GR-OUT") and profile["kind"] not in RUNTIME_KINDS:
        return False, "no runtime prompt/answer interface"
    if prefix == "GR-RAG" and not profile.get("retrieval"):
        return False, "no retrieval"
    if prefix == "GR-AGT" and not profile.get("tools"):
        return False, "no tools"
    return True, ""


# ------------------------------------------------------------------ catalog
def load_catalog(path: Path | str = CATALOG_PATH) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def validate_catalog(cat: dict) -> list[str]:
    """Return a list of problems (empty list = valid)."""
    errors: list[str] = []
    roles = set(cat["roles"])
    use_cases = set(cat["use_cases"])
    seen: set[str] = set()
    numbers: dict[str, list[int]] = {}
    for r in cat["rules"]:
        rid = r.get("id", "?")
        m = ID_RE.match(rid)
        if not m:
            errors.append(f"{rid}: id does not match GR-<PREFIX>-nnn")
            continue
        prefix, num = m.group(1), int(m.group(2))
        numbers.setdefault(prefix, []).append(num)
        if rid in seen:
            errors.append(f"{rid}: duplicate id")
        seen.add(rid)
        if cat["layers"].get(prefix) != r["layer"]:
            errors.append(f"{rid}: layer {r['layer']!r} does not match prefix {prefix}")
        for key in ("owner_role", "approver_role"):
            if r.get(key) not in roles:
                errors.append(f"{rid}: {key} {r.get(key)!r} is not a defined role")
        if r.get("owner_role") == r.get("approver_role"):
            errors.append(f"{rid}: owner and approver role are the same (separation of duties)")
        if set(r["default_mode"]) != {"tier1", "tier2", "tier3"}:
            errors.append(f"{rid}: default_mode needs tier1, tier2, tier3")
        for tier, mode in r["default_mode"].items():
            if mode not in MODES:
                errors.append(f"{rid}: invalid mode {mode!r} for {tier}")
        if r["control_type"] not in ("preventive", "detective", "corrective"):
            errors.append(f"{rid}: invalid control_type")
        if r["hard_or_soft"] not in ("hard", "soft"):
            errors.append(f"{rid}: invalid hard_or_soft")
        if r["severity"] not in ("low", "medium", "high", "critical"):
            errors.append(f"{rid}: invalid severity")
        if r["fail_mode"] not in ("open", "closed"):
            errors.append(f"{rid}: invalid fail_mode")
        if r.get("required_from_tier") not in (1, 2, 3):
            errors.append(f"{rid}: required_from_tier must be 1, 2 or 3")
        bad_uc = set(r["applies_to_use_cases"]) - use_cases
        if bad_uc or not r["applies_to_use_cases"]:
            errors.append(f"{rid}: unknown or empty use cases {sorted(bad_uc)}")
        mp = r["mappings"]
        for asi in mp["owasp_agentic"]:
            if not ASI_RE.match(asi):
                errors.append(f"{rid}: bad OWASP Agentic id {asi!r}")
        for fn in mp["nist_ai_rmf"]:
            if fn not in NIST_FUNCTIONS:
                errors.append(f"{rid}: bad NIST AI RMF function {fn!r}")
        for key in ("checks", "evidence", "false_positive_notes", "title"):
            if not r.get(key):
                errors.append(f"{rid}: {key} is empty")
        # a mode must never get weaker as the tier rises
        strength = {"log": 0, "warn": 1, "redact": 2, "escalate": 3, "block": 3}
        d = r["default_mode"]
        if all(m in strength for m in d.values()) and not strength[d["tier1"]] <= strength[d["tier2"]] <= strength[d["tier3"]]:
            errors.append(f"{rid}: mode gets weaker at a higher tier")
    for prefix in PREFIXES:
        nums = sorted(numbers.get(prefix, []))
        if not 6 <= len(nums) <= 10:
            errors.append(f"{prefix}: has {len(nums)} rules, expected 6-10")
        if nums != list(range(1, len(nums) + 1)):
            errors.append(f"{prefix}: numbering is not contiguous from 001")
    return errors


# ------------------------------------------------------------------ profiles
def load_profile(path: Path | str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_org(path: Path | str = FIXTURES / "org.json") -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def max_tool_impact(profile: dict) -> str | None:
    tools = profile.get("tools", [])
    if not tools:
        return None
    return max((t["impact"] for t in tools), key=lambda i: TOOL_IMPACT[i])


def has_exfil_path(profile: dict) -> bool:
    return profile.get("internet_egress", False) or any(
        t["impact"] == "external_comm" for t in profile.get("tools", []))


def lethal_trifecta(profile: dict) -> bool:
    """Untrusted content + sensitive data + a way to send data out (Simon Willison's 'lethal trifecta')."""
    sensitive = CLASSIFICATION[profile["data_classification"]] >= 2 or profile["personal_data"] != "none"
    return bool(profile.get("untrusted_content_sources")) and sensitive and has_exfil_path(profile)


def derive_use_cases(profile: dict) -> dict[str, str]:
    """Map the profile to catalog use-case ids, with a plain-English reason for each."""
    uc: dict[str, str] = {}
    kind = profile["kind"]
    if "chat" in profile.get("interfaces", []):
        if profile["audience"] == "internal":
            uc["internal_chatbot"] = "chat interface for internal users"
        else:
            uc["customer_chatbot"] = f"chat interface for {profile['audience']} users"
    if profile.get("retrieval") and CLASSIFICATION[profile["data_classification"]] >= 2:
        uc["rag_confidential"] = f"retrieves {profile['data_classification']} documents"
    write_tools = [t for t in profile.get("tools", []) if t["impact"] in WRITE_IMPACTS]
    if write_tools and kind != "coding_assistant":
        uc["agent_write_tools"] = "tools with side effects: " + ", ".join(
            f"{t['name']} ({t['impact']})" for t in write_tools)
    if kind == "coding_assistant":
        uc["coding_assistant"] = "AI coding assistant working in the repository"
    if profile.get("untrusted_content_sources") and kind in ("chatbot", "agent"):
        # coding assistants and training pipelines handle untrusted content through their own rules
        # (GR-IN-007 / GR-CODE for the IDE, GR-DATA-005 poisoning checks for training data)
        uc["untrusted_content_batch"] = "reads untrusted content: " + ", ".join(profile["untrusted_content_sources"])
    if profile["personal_data"] != "none" and profile.get("regulation"):
        uc["regulated_personal_data"] = (f"{profile['personal_data']} personal data under "
                                         + ", ".join(profile["regulation"]))
    if kind == "training_pipeline":
        uc["training_pipeline"] = "trains or fine-tunes a model"
    for extra in profile.get("extra_use_cases", []):
        uc.setdefault(extra, "declared by the AI Product Owner")
    return uc


@dataclass
class TierResult:
    score: int
    tier: int
    breakdown: dict[str, int]
    floors: list[str] = field(default_factory=list)


def score_profile(profile: dict) -> TierResult:
    impact = max_tool_impact(profile)
    b = {
        "audience": AUDIENCE[profile["audience"]],
        "data_classification": CLASSIFICATION[profile["data_classification"]],
        "personal_data": PERSONAL_DATA[profile["personal_data"]],
        "tool_impact": TOOL_IMPACT[impact] if impact else 0,
        "autonomy": AUTONOMY[profile.get("autonomy", "none")],
        "untrusted_content": 1 if profile.get("untrusted_content_sources") else 0,
        "regulation": 2 if profile.get("regulation") else 0,
        "internet_egress": 1 if profile.get("internet_egress") else 0,
    }
    score = sum(b.values())
    score_tier = next((t for cut, t in TIER_CUTS if score <= cut), 3)
    crit = tier_criteria(profile)
    crit_tier = max((t for t, _ in crit), default=1)
    tier = max(score_tier, crit_tier)
    floors = [f"Tier {t} criterion: {why}" + (" -> raised the tier" if t == tier > score_tier else "")
              for t, why in crit if t == crit_tier and crit_tier > 1]
    return TierResult(score, tier, b, floors)


def tier_criteria(profile: dict) -> list[tuple[int, str]]:
    """Criteria from 07-which-guardrail-when.md section 3: the highest tier any criterion triggers wins."""
    impacts = {t["impact"] for t in profile.get("tools", [])}
    c: list[tuple[int, str]] = []
    # Tier 3
    if impacts & {"financial", "destructive", "external_comm"}:
        c.append((3, "irreversible, external or financial actions: "
                  + ", ".join(sorted(impacts & {"financial", "destructive", "external_comm"}))))
    if "eu_ai_act_high_risk" in profile.get("regulation", []):
        c.append((3, "EU AI Act high-risk use"))
    if profile.get("decisions_about_people"):
        c.append((3, "decisions about people"))
    if profile["data_classification"] == "restricted":
        c.append((3, "Restricted data"))
    if profile["personal_data"] == "sensitive":
        c.append((3, "special-category or large-scale personal data"))
    if profile["kind"] == "training_pipeline" and profile["personal_data"] != "none":
        c.append((3, "training on personal data"))
    if lethal_trifecta(profile):
        c.append((3, "lethal trifecta (untrusted content + sensitive data + exfiltration path)"))
    # Tier 2
    if profile["audience"] != "internal":
        c.append((2, f"{profile['audience']} users"))
    if profile["data_classification"] == "confidential":
        c.append((2, "Confidential data"))
    if profile["personal_data"] == "basic":
        c.append((2, "some personal data"))
    if profile.get("untrusted_content_sources"):
        c.append((2, "untrusted content"))
    if profile.get("tools") or profile["kind"] == "coding_assistant":
        c.append((2, "tools or code changes"))
    return c


# ------------------------------------------------------------------ selection
@dataclass
class Selected:
    rule: dict
    requirement: str  # required | recommended
    scope: str  # app | baseline
    fail_mode: str
    mode: str
    rollout_stage: str
    owner_name: str
    approver_name: str
    because: list[str]


def assign_people(profile: dict, org: dict) -> dict[str, str]:
    people = dict(org.get("org_roles", {}))
    people.update(profile.get("team", {}))
    return people


def select_rules(profile: dict, cat: dict, org: dict | None = None) -> tuple[TierResult, dict[str, str], list[Selected]]:
    org = org if org is not None else load_org()
    tr = score_profile(profile)
    uc = derive_use_cases(profile)
    people = assign_people(profile, org)
    out: list[Selected] = []
    for r in cat["rules"]:
        hits = [u for u in r["applies_to_use_cases"] if u in uc]
        if not hits or not layer_applies(r["id"].rsplit("-", 1)[0], profile)[0]:
            continue
        requirement = "required" if tr.tier >= r["required_from_tier"] else "recommended"
        # new deterministic hard controls start enforced; soft (classifier) rules start in shadow
        stage = "enforce" if r["hard_or_soft"] == "hard" else "shadow"
        all_uc = set(r["applies_to_use_cases"]) == set(cat["use_cases"])
        scope = "baseline" if all_uc and r["id"].rsplit("-", 1)[0] in BASELINE_LAYERS else "app"
        # 07 section 3: Tier 3 fails closed on every runtime path; otherwise use the catalog default
        prefix = r["id"].rsplit("-", 1)[0]
        fail = "closed" if tr.tier == 3 and prefix in RUNTIME_LAYERS else r["fail_mode"]
        out.append(Selected(
            rule=r, requirement=requirement, scope=scope, fail_mode=fail,
            mode=r["default_mode"][f"tier{tr.tier}"], rollout_stage=stage,
            owner_name=people.get(r["owner_role"], ""), approver_name=people.get(r["approver_role"], ""),
            because=[f"{u}: {uc[u]}" for u in hits]))
    return tr, uc, out


def owner_gaps(selected: list[Selected]) -> list[str]:
    gaps = []
    for s in selected:
        if not s.owner_name:
            gaps.append(f"{s.rule['id']}: no person holds owner role {s.rule['owner_role']}")
        if not s.approver_name:
            gaps.append(f"{s.rule['id']}: no person holds approver role {s.rule['approver_role']}")
    return gaps


def build_policy(profile: dict, cat: dict, org: dict | None = None) -> dict:
    tr, uc, sel = select_rules(profile, cat, org)
    return {
        "schema": "guardrail-policy/v1",
        "app_id": profile["app_id"],
        "app_name": profile["name"],
        "owner": {"role": "AI Product Owner", "name": profile.get("team", {}).get("AI Product Owner", "")},
        "risk_tier": tr.tier,
        "risk_score": tr.score,
        "use_cases": sorted(uc),
        "catalog_version": cat["version"],
        "generated_by": "guardrails/labs/guardrail-selector/selector.py",
        "rollout_criteria": dict(ROLLOUT_CRITERIA),
        "rules": [{
            "id": s.rule["id"], "requirement": s.requirement, "scope": s.scope, "mode": s.mode, "rollout_stage": s.rollout_stage,
            "fail_mode": s.fail_mode, "owner_role": s.rule["owner_role"], "owner": s.owner_name,
            "approver_role": s.rule["approver_role"], "approver": s.approver_name, "params": {},
        } for s in sel],
        "owner_gaps": owner_gaps(sel),
        "exceptions": [],
    }


def render_rationale(profile: dict, cat: dict, org: dict | None = None) -> str:
    tr, uc, sel = select_rules(profile, cat, org)
    lines = [f"# Guardrail rationale: {profile['name']} (`{profile['app_id']}`)", "",
             f"**Risk tier: Tier {tr.tier}** (score {tr.score}; catalog v{cat['version']}). "
             f"{len([s for s in sel if s.requirement == 'required'])} required and "
             f"{len([s for s in sel if s.requirement == 'recommended'])} recommended guardrails.", "",
             "## Why this tier", "", "| Factor | Points |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in tr.breakdown.items()]
    lines += [f"| **total** | **{tr.score}** |", ""]
    lines += ["Tier = the higher of the score tier (<= 4: Tier 1, 5-9: Tier 2, >= 10: Tier 3) and the highest "
              "criterion triggered (07 section 3).", ""]
    lines += [f"- {f}" for f in tr.floors] or ["- No Tier 2 or Tier 3 criterion triggered."]
    lines += ["", "## Use cases detected", ""]
    lines += [f"- `{k}`: {v}" for k, v in uc.items()]
    gaps = owner_gaps(sel)
    if gaps:
        lines += ["", "## Owner gaps (fix before go-live)", ""] + [f"- {g}" for g in gaps]
    app_rules = [s for s in sel if s.scope == "app"]
    for prefix, layer in cat["layers"].items():
        rows = [s for s in app_rules if s.rule["id"].startswith(prefix + "-")]
        if not rows:
            continue
        lines += ["", f"## {layer} ({prefix})", "", "| Rule | Req. | Mode | Start stage | Owner | Why |",
                  "|---|---|---|---|---|---|"]
        for s in rows:
            why = "; ".join(s.because)
            lines.append(f"| {s.rule['id']} {s.rule['title']} | {s.requirement} | {s.mode} | {s.rollout_stage} | "
                         f"{s.rule['owner_role']} ({s.owner_name or 'UNASSIGNED'}) | {why} |")
    base = [s for s in sel if s.scope == "baseline"]
    if base:
        lines += ["", "## Platform baseline (inherited, applies to every AI app)", "",
                  "Provided once by the landing zone, pipeline templates and SOC. Confirm the app is onboarded; "
                  "do not rebuild them per app.", "", "| Rule | Req. | Mode | Owner |", "|---|---|---|---|"]
        lines += [f"| {s.rule['id']} {s.rule['title']} | {s.requirement} | {s.mode} | {s.rule['owner_role']} |"
                  for s in base]
    lines += ["", "Soft (classifier) rules start in **shadow**; promote them with the rollout checklist. "
              "Hard deterministic rules start enforced.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("profile")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    cat = load_catalog()
    errors = validate_catalog(cat)
    if errors:
        print("catalog invalid:", *errors, sep="\n  ")
        return 2
    profile = load_profile(a.profile)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    policy = build_policy(profile, cat)
    (out / f"{profile['app_id']}.policy.json").write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    (out / f"{profile['app_id']}.rationale.md").write_text(render_rationale(profile, cat), encoding="utf-8")
    print(f"{profile['app_id']}: Tier {policy['risk_tier']}, {len(policy['rules'])} rules -> {out}")
    return 1 if policy["owner_gaps"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
