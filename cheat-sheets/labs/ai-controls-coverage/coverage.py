"""AI controls coverage: map a FAKE company's AI security tool inventory to the 14 controls.

Input: a company JSON (see fixtures/) with
  - apps:  id, name, tier (1-3, as in guardrails/07), has_tools, self_hosted_models
  - tools: name, kind, capabilities (control IDs C01-C14), scope ("all" or a list
           of app IDs), mode ("enforce" | "monitor" | "manual"), status ("ga" | "preview"),
           optional cloud (a tool pinned to one cloud cannot be rolled out to other clouds)

Output: a coverage matrix (covered / partial / missing / n/a per control and per app),
gaps ranked by the app's risk tier, overlaps (two tools doing the same job), the same
coverage in the 6-layer "AI security stack" view, and a "minimum next purchase/build".

Scoring rules (all deterministic, all documented in the README):
  * A control is required for an app from its ``from_tier`` upwards, and only if it
    applies (C04/C05 need tools, C13 needs self-hosted model files).
  * A tool in "monitor" mode on a preventive control, or a "manual" process on any
    control, is weak. Weak is enough at Tier 1 (soft guardrails may log/warn there)
    and is PARTIAL at Tier 2 and Tier 3.
  * A "preview" feature is PARTIAL at Tier 3 (no SLA, may change) and covered with a
    note at Tier 1-2.
  * If the company owns a tool for the control but it is not rolled out to this app,
    the cell is PARTIAL ("extend scope"), not MISSING ("buy or build"), unless the tool
    is pinned to another cloud.

Product names are EXAMPLES, not endorsements. Features and preview/GA status change
fast: verify at source. Stdlib only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

STAGES = ("BUILD", "GATE", "GUARD", "ASSURE", "GOVERN")
LAYERS = (
    "Identity & access",
    "Data protection",
    "Prompt & input security",
    "Governance & compliance",
    "Output validation",
    "Monitoring & observability",
)
NOT_IN_LAYERS = "not in the 6-layer view"

# id: name, stage, from_tier, applies ("always" | "tools" | "self_hosted"),
#     preventive (mode matters), layer (6-layer view), layering_ok (overlap is fine)
CONTROLS: dict[str, dict] = {
    "C01": dict(name="Data sources", stage="BUILD", from_tier=1, applies="always",
                preventive=True, layer="Data protection", layering_ok=False),
    "C02": dict(name="AI builders", stage="BUILD", from_tier=2, applies="always",
                preventive=True, layer=NOT_IN_LAYERS, layering_ok=False),
    "C03": dict(name="AI gateway", stage="GATE", from_tier=1, applies="always",
                preventive=True, layer="Identity & access", layering_ok=False),
    "C04": dict(name="MCP gateway", stage="GATE", from_tier=2, applies="tools",
                preventive=True, layer="Identity & access", layering_ok=False),
    "C05": dict(name="Agent permissions", stage="GUARD", from_tier=2, applies="tools",
                preventive=True, layer="Identity & access", layering_ok=False),
    "C06": dict(name="Prompt injection", stage="GUARD", from_tier=2, applies="always",
                preventive=True, layer="Prompt & input security", layering_ok=True),
    "C07": dict(name="PII redaction", stage="GUARD", from_tier=1, applies="always",
                preventive=True, layer="Data protection", layering_ok=False),
    "C08": dict(name="DSPM", stage="GUARD", from_tier=2, applies="always",
                preventive=False, layer="Data protection", layering_ok=False),
    "C09": dict(name="AI usage & endpoint", stage="GUARD", from_tier=1, applies="always",
                preventive=True, layer="Data protection", layering_ok=False),
    "C10": dict(name="AI observability", stage="ASSURE", from_tier=1, applies="always",
                preventive=False, layer="Monitoring & observability", layering_ok=False),
    "C11": dict(name="Responsible AI", stage="ASSURE", from_tier=2, applies="always",
                preventive=True, layer="Output validation", layering_ok=False),
    "C12": dict(name="Red teaming", stage="ASSURE", from_tier=2, applies="always",
                preventive=False, layer=NOT_IN_LAYERS, layering_ok=True),
    "C13": dict(name="Model scanning", stage="ASSURE", from_tier=1, applies="self_hosted",
                preventive=True, layer=NOT_IN_LAYERS, layering_ok=False),
    "C14": dict(name="AI governance", stage="GOVERN", from_tier=1, applies="always",
                preventive=False, layer="Governance & compliance", layering_ok=False),
}

# Gap weight by (tier, status). Severity label follows the weight.
WEIGHT = {(3, "missing"): 9, (3, "partial"): 6, (2, "missing"): 6,
          (2, "partial"): 3, (1, "missing"): 3, (1, "partial"): 1}
SEVERITY = {9: "critical", 6: "high", 3: "medium", 1: "low"}

# Candidate purchases/builds for the "minimum next" recommendation.
# kind: native (cloud-native, needs that cloud) | oss (build/run yourself) | vendor (buy).
# EXAMPLES only; capabilities simplified; verify features and status at source.
CANDIDATES: list[dict] = [
    # Azure
    dict(name="Azure Policy baseline for AI builders", kind="native", cloud="azure", caps=["C02"]),
    dict(name="Azure API Management AI + MCP gateway", kind="native", cloud="azure", caps=["C03", "C04"]),
    dict(name="Microsoft Entra Agent ID", kind="native", cloud="azure", caps=["C05"]),
    dict(name="Azure AI Content Safety", kind="native", cloud="azure", caps=["C06", "C11"]),
    dict(name="Microsoft Purview (DSPM for AI, DLP)", kind="native", cloud="azure", caps=["C08", "C09"]),
    dict(name="Defender for Cloud Apps + Intune", kind="native", cloud="azure", caps=["C09"]),
    dict(name="Azure Monitor / Log Analytics + Foundry tracing", kind="native", cloud="azure", caps=["C10"]),
    dict(name="Foundry evaluations + AI Red Teaming Agent", kind="native", cloud="azure", caps=["C11", "C12"]),
    dict(name="Microsoft Agent 365", kind="native", cloud="azure", caps=["C14"]),
    # AWS
    dict(name="SCP baseline for Bedrock and SageMaker", kind="native", cloud="aws", caps=["C02"]),
    dict(name="Amazon Bedrock Guardrails", kind="native", cloud="aws", caps=["C06", "C07", "C11"]),
    dict(name="Amazon Bedrock AgentCore (Gateway, Identity, Observability)", kind="native", cloud="aws",
         caps=["C04", "C05", "C10"]),
    dict(name="Amazon Macie", kind="native", cloud="aws", caps=["C08"]),
    # Google Cloud
    dict(name="Org Policy constraints for Vertex AI", kind="native", cloud="gcp", caps=["C02"]),
    dict(name="Model Armor + Sensitive Data Protection", kind="native", cloud="gcp", caps=["C06", "C07"]),
    dict(name="Security Command Center DSPM", kind="native", cloud="gcp", caps=["C08"]),
    dict(name="Cloud Trace + Cloud Monitoring (OpenTelemetry)", kind="native", cloud="gcp", caps=["C10"]),
    dict(name="Vertex AI evaluation", kind="native", cloud="gcp", caps=["C11"]),
    # Open source / build
    dict(name="ACL-preserving retrieval (build)", kind="oss", cloud=None, caps=["C01"]),
    dict(name="OPA / Conftest policy on AI infra", kind="oss", cloud=None, caps=["C02"]),
    dict(name="LiteLLM proxy", kind="oss", cloud=None, caps=["C03"]),
    dict(name="agentgateway", kind="oss", cloud=None, caps=["C04"]),
    dict(name="OpenFGA", kind="oss", cloud=None, caps=["C05"]),
    dict(name="NeMo Guardrails + Llama Prompt Guard 2", kind="oss", cloud=None, caps=["C06"]),
    dict(name="Microsoft Presidio", kind="oss", cloud=None, caps=["C07"]),
    dict(name="Langfuse (self-hosted)", kind="oss", cloud=None, caps=["C10"]),
    dict(name="Fairlearn + LLM-judge evals", kind="oss", cloud=None, caps=["C11"]),
    dict(name="PyRIT + garak + promptfoo in CI", kind="oss", cloud=None, caps=["C12"]),
    dict(name="ModelScan in CI", kind="oss", cloud=None, caps=["C13"]),
    dict(name="AI register in Git + approval workflow", kind="oss", cloud=None, caps=["C14"]),
    # Vendors
    dict(name="Auth0 for AI Agents", kind="vendor", cloud=None, caps=["C05"]),
    dict(name="Prisma AIRS", kind="vendor", cloud=None, caps=["C06", "C12", "C13"]),
    dict(name="Nightfall", kind="vendor", cloud=None, caps=["C07", "C09"]),
    dict(name="Cyera", kind="vendor", cloud=None, caps=["C08"]),
    dict(name="Arize", kind="vendor", cloud=None, caps=["C10", "C11"]),
    dict(name="HiddenLayer", kind="vendor", cloud=None, caps=["C13"]),
    dict(name="Credo AI", kind="vendor", cloud=None, caps=["C14"]),
]

STATUS_CELL = {"covered": "OK", "partial": "PART", "missing": "MISS", "n/a": "n/a"}


@dataclass
class Cell:
    status: str                      # covered | partial | missing | n/a
    required: bool
    tools: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    fix: str = ""                    # extend-scope | enforce | ga-or-fallback | automate | buy-or-build | ""


@dataclass
class Gap:
    app: str
    tier: int
    control: str
    status: str
    weight: int
    severity: str
    reason: str
    fix: str


# ------------------------------------------------------------------ loading


def load_company(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        company = json.load(fh)
    validate(company)
    return company


def validate(company: dict) -> None:
    app_ids = {a["id"] for a in company["apps"]}
    if len(app_ids) != len(company["apps"]):
        raise ValueError("duplicate app id")
    for app in company["apps"]:
        if app["tier"] not in (1, 2, 3):
            raise ValueError(f"{app['id']}: tier must be 1, 2 or 3")
    for tool in company["tools"]:
        for cap in tool["capabilities"]:
            if cap not in CONTROLS:
                raise ValueError(f"{tool['name']}: unknown control {cap}")
        if tool["mode"] not in ("enforce", "monitor", "manual"):
            raise ValueError(f"{tool['name']}: bad mode {tool['mode']}")
        if tool["status"] not in ("ga", "preview"):
            raise ValueError(f"{tool['name']}: bad status {tool['status']}")
        scope = tool["scope"]
        if scope != "all":
            unknown = set(scope) - app_ids
            if unknown:
                raise ValueError(f"{tool['name']}: scope names unknown app(s) {sorted(unknown)}")


# ------------------------------------------------------------------ the matrix


def applies(cid: str, app: dict) -> bool:
    rule = CONTROLS[cid]["applies"]
    if rule == "tools":
        return bool(app.get("has_tools"))
    if rule == "self_hosted":
        return bool(app.get("self_hosted_models"))
    return True


def required(cid: str, app: dict) -> bool:
    return applies(cid, app) and app["tier"] >= CONTROLS[cid]["from_tier"]


def in_scope(tool: dict, app_id: str) -> bool:
    return tool["scope"] == "all" or app_id in tool["scope"]


def _judge(tool: dict, cid: str, tier: int) -> tuple[bool, list[str], str]:
    """Return (strong, reasons, fix) for one in-scope tool on one control at one tier."""
    reasons: list[str] = []
    fix = ""
    weak = tool["mode"] == "manual" or (tool["mode"] == "monitor" and CONTROLS[cid]["preventive"])
    if weak:
        if tier >= 2:
            if tool["mode"] == "manual":
                reasons.append(f"{tool['name']}: manual process, no repeatable evidence")
                fix = "automate"
            else:
                reasons.append(f"{tool['name']}: monitor-only, nothing is blocked")
                fix = "enforce"
        else:
            reasons.append(f"{tool['name']}: {tool['mode']} mode is acceptable at Tier 1")
    preview_blocks = tool["status"] == "preview" and tier == 3
    if tool["status"] == "preview":
        if preview_blocks:
            reasons.append(f"{tool['name']}: preview feature on a Tier 3 app (no SLA)")
            fix = fix or "ga-or-fallback"
        else:
            reasons.append(f"{tool['name']}: preview (verify status)")
    strong = not (weak and tier >= 2) and not preview_blocks
    return strong, reasons, fix


def evaluate_cell(company: dict, cid: str, app: dict) -> Cell:
    req = required(cid, app)
    if not applies(cid, app):
        return Cell("n/a", False)
    owners = [t for t in company["tools"] if cid in t["capabilities"]]
    here = [t for t in owners if in_scope(t, app["id"])]
    if not here:
        # a tool pinned to one cloud (optional "cloud" field) cannot be rolled out to an app on another
        movable = [t for t in owners if t.get("cloud") in (None, app.get("cloud"))]
        if movable:
            names = ", ".join(t["name"] for t in movable)
            return Cell("partial", req, [], [f"owned ({names}) but not rolled out to this app"], "extend-scope")
        if owners:
            names = ", ".join(t["name"] for t in owners)
            return Cell("missing", req, [], [f"owned ({names}) only on another cloud"], "buy-or-build")
        return Cell("missing", req, [], ["no tool for this control"], "buy-or-build")
    judged = [(t, *_judge(t, cid, app["tier"])) for t in here]
    strong = [j for j in judged if j[1]]
    tools = [t["name"] for t in here]
    if strong:
        notes = [r for j in strong for r in j[2]]
        return Cell("covered", req, tools, notes, "")
    reasons = [r for j in judged for r in j[2]]
    fix = judged[0][3]
    return Cell("partial", req, tools, reasons, fix)


def coverage_matrix(company: dict) -> dict[tuple[str, str], Cell]:
    return {(cid, app["id"]): evaluate_cell(company, cid, app)
            for cid in CONTROLS for app in company["apps"]}


def control_summary(company: dict, matrix: dict | None = None) -> dict[str, str]:
    """Org-level status per control: covered for every applicable app, missing for none, else partial."""
    matrix = matrix or coverage_matrix(company)
    out: dict[str, str] = {}
    for cid in CONTROLS:
        cells = [matrix[(cid, a["id"])] for a in company["apps"] if applies(cid, a)]
        if not cells:
            out[cid] = "n/a"
        elif all(c.status == "covered" for c in cells):
            out[cid] = "covered"
        elif all(c.status == "missing" for c in cells):
            out[cid] = "missing"
        else:
            out[cid] = "partial"
    return out


def app_summary(company: dict, matrix: dict | None = None) -> dict[str, tuple[int, int]]:
    """Per app: (required controls covered, required controls)."""
    matrix = matrix or coverage_matrix(company)
    out = {}
    for app in company["apps"]:
        req = [matrix[(cid, app["id"])] for cid in CONTROLS if required(cid, app)]
        out[app["id"]] = (sum(c.status == "covered" for c in req), len(req))
    return out


# ------------------------------------------------------------------ gaps, overlaps, layers


def gaps(company: dict, matrix: dict | None = None) -> list[Gap]:
    matrix = matrix or coverage_matrix(company)
    found = []
    for app in company["apps"]:
        for cid in CONTROLS:
            cell = matrix[(cid, app["id"])]
            if cell.required and cell.status in ("partial", "missing"):
                w = WEIGHT[(app["tier"], cell.status)]
                found.append(Gap(app["id"], app["tier"], cid, cell.status, w, SEVERITY[w],
                                 "; ".join(cell.reasons), cell.fix))
    found.sort(key=lambda g: (-g.weight, -g.tier, g.control, g.app))
    return found


def overlaps(company: dict, matrix: dict | None = None) -> list[dict]:
    """Controls where two or more tools do the same job for the same app."""
    matrix = matrix or coverage_matrix(company)
    by_key: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    for cid in CONTROLS:
        for app in company["apps"]:
            tools = tuple(sorted(matrix[(cid, app["id"])].tools))
            if len(tools) >= 2:
                by_key.setdefault((cid, tools), []).append(app["id"])
    out = []
    for (cid, tools), apps in sorted(by_key.items()):
        verdict = ("layering is normal here: keep both if each catches different attacks"
                   if CONTROLS[cid]["layering_ok"] else
                   "consolidate: pick one, or give each a distinct job")
        out.append(dict(control=cid, tools=list(tools), apps=apps, verdict=verdict))
    return out


def layer_view(company: dict, matrix: dict | None = None) -> dict[str, dict]:
    """The same coverage seen through the 6-layer 'AI security stack' framing."""
    matrix = matrix or coverage_matrix(company)
    out: dict[str, dict] = {}
    for layer in LAYERS + (NOT_IN_LAYERS,):
        cids = [c for c, d in CONTROLS.items() if d["layer"] == layer]
        cells = [matrix[(c, a["id"])] for c in cids for a in company["apps"] if required(c, a)]
        out[layer] = dict(controls=cids, covered=sum(x.status == "covered" for x in cells),
                          required=len(cells))
    return out


# ------------------------------------------------------------------ recommendations


FIX_TEXT = {
    "enforce": "switch from monitor to block after a shadow period",
    "extend-scope": "roll the existing tool out to this app",
    "ga-or-fallback": "wait for GA, add a GA fallback, or accept the risk in writing",
    "automate": "turn the manual process into a repeatable, evidenced one",
}


def config_fixes(company: dict, gap_list: list[Gap] | None = None) -> list[dict]:
    """Gaps you can close without buying anything, grouped by (control, fix)."""
    gap_list = gap_list if gap_list is not None else gaps(company)
    grouped: dict[tuple[str, str], dict] = {}
    for g in gap_list:
        if g.fix not in FIX_TEXT:
            continue
        item = grouped.setdefault((g.control, g.fix), dict(control=g.control, fix=g.fix, apps=[], weight=0))
        item["apps"].append(g.app)
        item["weight"] += g.weight
    return sorted(grouped.values(), key=lambda i: (-i["weight"], i["control"], i["fix"]))


def next_buys(company: dict, gap_list: list[Gap] | None = None, max_picks: int = 3) -> list[dict]:
    """Greedy 'minimum next purchase/build' over MISSING gaps (nothing owned for that control).

    Score = total weight of missing gaps a candidate would close. A cloud-native candidate
    only closes gaps for apps on that cloud (an app with no "cloud" accepts any). Vendors
    only if the company buys vendors. Ties go to the company's preferred kind, then name.
    Stops when no missing gap is left.
    """
    gap_list = gap_list if gap_list is not None else gaps(company)
    open_gaps = [g for g in gap_list if g.status == "missing"]
    app_cloud = {a["id"]: a.get("cloud") for a in company["apps"]}

    def closes(c, g):
        if g.control not in c["caps"]:
            return False
        return c["kind"] != "native" or app_cloud[g.app] in (None, c["cloud"])

    prefer = company.get("prefer", ["native", "oss", "vendor"])
    clouds = set(company.get("clouds", []))
    pool = [c for c in CANDIDATES
            if (c["kind"] != "native" or c["cloud"] in clouds)
            and (c["kind"] != "vendor" or company.get("buys_vendors", False))]
    picks = []
    while open_gaps and len(picks) < max_picks:
        def score(c):
            return sum(g.weight for g in open_gaps if closes(c, g))
        best = max(pool, key=lambda c: (score(c), -prefer.index(c["kind"]), _neg(c["name"])))
        s = score(best)
        if s == 0:
            break
        closed = [g for g in open_gaps if closes(best, g)]
        ctrl = sorted({g.control for g in closed})
        alts = sorted(c["name"] for c in pool if c is not best and set(ctrl) & set(c["caps"]))
        picks.append(dict(name=best["name"], kind=best["kind"], closes=ctrl,
                          apps=sorted({g.app for g in closed}), score=s, alternatives=alts))
        open_gaps = [g for g in open_gaps if g not in closed]
        pool = [c for c in pool if c is not best]
    return picks


def _neg(name: str) -> tuple:
    """Sort key so that max() prefers alphabetically FIRST names on ties."""
    return tuple(-ord(ch) for ch in name)


# ------------------------------------------------------------------ report


def render(company: dict) -> str:
    matrix = coverage_matrix(company)
    apps = company["apps"]
    lines = [f"== {company['name']} ({company['size']}, clouds: {', '.join(company['clouds']) or 'none'}) =="]
    lines.append("  apps: " + " | ".join(f"{a['id']} T{a['tier']} {a.get('cloud') or ''}".rstrip() for a in apps))
    lines.append("  tools: " + str(len(company["tools"])))
    lines.append("")
    w = max(len(a["id"]) for a in apps) + 1
    head = f"  {'control':<30}" + "".join(f"{a['id']:>{w}}" for a in apps) + "   org"
    lines.append(head)
    summary = control_summary(company, matrix)
    for cid, d in CONTROLS.items():
        row = f"  {cid} {d['stage']:<6} {d['name']:<19}"
        for a in apps:
            cell = matrix[(cid, a["id"])]
            mark = STATUS_CELL[cell.status]
            if cell.status != "n/a" and not cell.required:
                mark = mark.lower()
            row += f"{mark:>{w}}"
        row += f"   {summary[cid]}"
        lines.append(row)
    lines.append("  (UPPER = required at the app's tier, lower = not yet required, n/a = does not apply)")
    lines.append("  required controls covered: " + " | ".join(
        f"{k} {c}/{r}" for k, (c, r) in app_summary(company, matrix).items()))

    gap_list = gaps(company, matrix)
    lines.append("")
    lines.append(f"  gaps ranked by risk ({len(gap_list)}):")
    for g in gap_list[:10]:
        lines.append(f"    [{g.severity:<8}] T{g.tier} {g.app:<15} {g.control} {CONTROLS[g.control]['name']:<19} "
                     f"{g.status:<7} {g.reason.split('; ')[0][:80]}")
    if len(gap_list) > 10:
        lines.append(f"    ... and {len(gap_list) - 10} more")

    ov = overlaps(company, matrix)
    lines.append("")
    lines.append(f"  overlaps ({len(ov)}):")
    for o in ov:
        lines.append(f"    {o['control']} {CONTROLS[o['control']]['name']}: {' + '.join(o['tools'])} "
                     f"on {', '.join(o['apps'])} -> {o['verdict'].split(':')[0]}")
    if not ov:
        lines.append("    none")

    lv = layer_view(company, matrix)
    lines.append("")
    lines.append("  6-layer view of the same coverage (required cells covered):")
    for layer, v in lv.items():
        lines.append(f"    {layer:<27} {v['covered']:>2}/{v['required']:<2} ({', '.join(v['controls'])})")

    lines.append("")
    lines.append("  configure first (no purchase):")
    fixes = config_fixes(company, gap_list)
    for f in fixes[:5]:
        lines.append(f"    {f['control']} {CONTROLS[f['control']]['name']}: {FIX_TEXT[f['fix']]} "
                     f"({', '.join(f['apps'])})")
    if not fixes:
        lines.append("    none")
    lines.append("  minimum next purchase/build:")
    buys = next_buys(company, gap_list)
    for i, b in enumerate(buys, 1):
        alts = ", ".join(b["alternatives"][:3]) or "-"
        lines.append(f"    {i}. {b['name']} [{b['kind']}] closes {', '.join(b['closes'])} "
                     f"on {len(b['apps'])} app(s), score {b['score']}; alternatives: {alts}")
    if not buys:
        lines.append("    nothing missing: fix the partial gaps above")
    return "\n".join(lines)


FIXTURES = Path(__file__).resolve().with_name("fixtures")


def fixture(name: str) -> dict:
    return load_company(FIXTURES / f"{name}.json")
