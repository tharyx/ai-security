"""Offline component-by-component review of ONE Microsoft Foundry project.

``microsoft_ai_posture.py`` (same folder) checks the tenant-wide SC-500 settings.
This module goes one level down: a single Foundry resource and project, component by
component (resource, connections, model deployments, agents, tools, memory, tracing,
publishing, cost). It reads a JSON *export* of a FAKE project; in real life you would
build the export from ARM (``az rest`` on the project), the Foundry portal and Azure
Policy compliance results.

Same design rules as the tenant review:

* **Fail closed.** An export with an unknown key is rejected (exit code 2).
* **Missing evidence is not a pass.** A missing section gives ``NO_EVIDENCE``.
* **Deterministic.** Date maths uses the export's ``as_of`` date, never "today".

Run from the repository root::

    python 09-enterprise-architecture/lab/ai_posture/foundry_components.py \
        09-enterprise-architecture/lab/ai_posture/fixtures/foundry_vulnerable.json

Stdlib only. Product names, statuses and behaviours were checked on Microsoft Learn on
2026-12-31 (Foundry pages dated December 2026). Thresholds marked "our baseline" are
this course's choices, not Microsoft defaults.
"""

import json
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"

SEVERITY_ORDER = ("critical", "high", "medium", "low")
BLOCKING = {"critical", "high"}

# Microsoft Learn (Foundry GA overview): "Foundry is retiring workflows on December 1, 2026."
WORKFLOWS_RETIRED_ON = "2026-12-01"
KEY_AUTH_TYPES = {"api_key", "custom_key"}
PER_USER_MEMORY_SCOPE = "{{$userId}}"
MAX_EVALUATION_AGE_DAYS = 30        # our baseline
MAX_RED_TEAM_AGE_DAYS = 90          # our baseline
MIN_TRACE_RETENTION_DAYS = 90       # our baseline


class InvalidExport(ValueError):
    """The export file cannot be fully understood. Never treat it as a pass."""

    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


# A dict value = nested object; ("list", dict) = list of objects; None = scalar or list of scalars.
CONTROL = {"risk": None, "point": None, "action": None}
SCHEMA = {
    "project": None,
    "as_of": None,
    "environment": None,
    "resource": {
        "local_auth_disabled": None,
        "public_network_access": None,
        "preview_features_restricted": None,
        "router_auto_enabled": None,
    },
    "connections": ("list", {"name": None, "category": None, "auth": None, "exception": None}),
    "model_deployments": ("list", {
        "name": None, "model": None, "guardrail": None, "model_subset": None,
        "controls": ("list", CONTROL),
    }),
    "agents": ("list", {
        "name": None,
        "kind": None,
        "identity": None,
        "guardrail": None,
        "controls": ("list", CONTROL),
        "tools": ("list", {
            "type": None, "server_url": None, "via_toolbox": None, "allowed_tools": None,
            "require_approval": None, "writes": None, "runtime_enforces_approval": None,
        }),
        "memory": {"enabled": None, "scope": None, "default_ttl_seconds": None,
                   "procedural": None, "procedural_reviewed": None},
        "published": None,
        "publish_approved": None,
        "last_evaluation": None,
        "last_red_team": None,
        "env_secrets": None,
    }),
    "tool_governance": {
        "project_tool_controls": {"default_action": None, "allowed_tools": None},
        "approved_tools_policy": {"effect": None, "approved_tool_types": None,
                                  "approved_mcp_endpoints": None},
    },
    "tracing": {
        "app_insights_connected": None,
        "content_recording": None,
        "sensitive_content_restricted": None,
        "retention_days": None,
    },
    "cost_controls": ("list", {"name": None, "threshold": None, "action": None}),
}


def _validate(obj, schema, path, problems):
    if not isinstance(obj, dict):
        problems.append(f"{path or '<root>'}: expected an object")
        return
    for key, value in obj.items():
        where = f"{path}.{key}" if path else key
        if key not in schema:
            problems.append(f"{where}: unknown key (typo?)")
            continue
        rule = schema[key]
        if isinstance(rule, dict):
            _validate(value, rule, where, problems)
        elif isinstance(rule, tuple):
            if not isinstance(value, list):
                problems.append(f"{where}: expected a list")
                continue
            for i, item in enumerate(value):
                _validate(item, rule[1], f"{where}.{i}", problems)


def validate_export(data):
    problems = []
    _validate(data, SCHEMA, "", problems)
    if isinstance(data, dict):
        for required in ("project", "as_of", "environment"):
            if required not in data:
                problems.append(f"{required}: required")
        if "as_of" in data:
            try:
                date.fromisoformat(str(data["as_of"]))
            except ValueError:
                problems.append("as_of: not an ISO date (YYYY-MM-DD)")
        if data.get("environment") not in (None, "prod", "nonprod"):
            problems.append("environment: must be 'prod' or 'nonprod'")
    if problems:
        raise InvalidExport(problems)
    return data


def load_export(path):
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InvalidExport([f"not valid JSON: {exc}"]) from exc
    return validate_export(data)


@dataclass(frozen=True)
class Check:
    id: str
    component: str
    title: str
    severity: str
    section: str
    evidence: str


@dataclass
class Finding:
    check: Check
    status: str
    reasons: list = field(default_factory=list)

    @property
    def open(self):
        return self.status != "PASS"


CHECKS = (
    Check("FDRY-01", "Foundry resource", "Key auth is off, public access is off, previews are fenced in prod",
          "high", "resource",
          "az cognitiveservices account show: disableLocalAuth, publicNetworkAccess; preview-feature tags/RBAC"),
    Check("FDRY-02", "Workflows", "No agent depends on Foundry workflows (retired 2026-12-01)",
          "medium", "agents",
          "Foundry portal > Build > Agents (kind = workflow); migration plan to Microsoft Agent Framework"),
    Check("FDRY-03", "Agent identity", "Every agent has its own Entra agent identity (no shared project identity)",
          "high", "agents",
          "Entra admin center > Agent ID inventory; Foundry agent Details (identity)"),
    Check("FDRY-04", "Tools / MCP", "MCP tools expose an explicit tool list and writing tools need human approval",
          "critical", "agents",
          "Agent tool definition: allowed_tools, require_approval; toolbox runtime approval handler"),
    Check("FDRY-05", "Tool governance", "Runtime tool allow list is deny-by-default and the approved-tools policy enforces",
          "high", "tool_governance",
          "Project properties.toolControls; Azure Policy '[Preview]: ... should only use approved tools'"),
    Check("FDRY-06", "Connections", "Connections use Entra ID / managed identity, not stored keys",
          "medium", "connections",
          "Foundry portal > Manage > Project details > Connected resources (auth type)"),
    Check("FDRY-07", "Guardrails", "Every deployment and agent has a guardrail that checks input attacks and output",
          "high", "agents",
          "Foundry portal > Guardrails: assignment per deployment and agent; controls per intervention point"),
    Check("FDRY-08", "Tracing", "Tracing reaches Application Insights, prompt content is protected, retention is set",
          "high", "tracing",
          "Foundry project > Tracing (connected Application Insights); sensitive-content table access"),
    Check("FDRY-09", "Memory", "Agent memory is per user, expires, and procedural memory is reviewed",
          "medium", "agents",
          "Memory store config: scope, default TTL, procedural memory; memory item review log"),
    Check("FDRY-10", "Publishing", "Org-wide published agents are admin-approved and recently evaluated and red-teamed",
          "high", "agents",
          "Microsoft 365 admin center > Agents > Requests; Foundry evaluation and AI red teaming runs"),
    Check("FDRY-11", "Hosted agents", "Hosted agent images and environment variables carry no secrets",
          "high", "agents",
          "Agent version definition (environment variables); Key Vault connection; token-placeholder rules"),
    Check("FDRY-12", "Model router", "Model router in prod routes only to an approved model subset",
          "medium", "model_deployments",
          "model-router deployment: model subset; resource Auto setting; Azure Policy for model router"),
    Check("FDRY-13", "Cost / FinOps", "A cost control blocks usage at a threshold (a budget alone only alerts)",
          "low", "cost_controls",
          "Foundry portal > Manage > Cost > Cost Control (preview): threshold actions"),
)
CHECKS_BY_ID = {c.id: c for c in CHECKS}


def _age(earlier, as_of):
    return (date.fromisoformat(str(as_of)) - date.fromisoformat(str(earlier))).days


def _has_control(controls, risk, point):
    return any(c.get("risk") == risk and c.get("point") == point
               and c.get("action") == "annotate_and_block" for c in controls)


def _check_resource(data):
    sec, prod = data["resource"], data.get("environment") == "prod"
    reasons = []
    if sec.get("local_auth_disabled") is not True:
        reasons.append("key auth is still on: a copied key works from anywhere and Conditional Access never sees it")
    if sec.get("public_network_access") != "disabled":
        reasons.append(f"public network access is '{sec.get('public_network_access')}'")
    if prod and sec.get("preview_features_restricted") is not True:
        reasons.append("preview features are not restricted in a production project")
    return reasons


def _check_workflows(data):
    reasons = []
    for agent in data["agents"]:
        if agent.get("kind") == "workflow":
            if str(data["as_of"]) >= WORKFLOWS_RETIRED_ON:
                reasons.append(f"{agent.get('name')} is a workflow agent; Foundry workflows retired on "
                               f"{WORKFLOWS_RETIRED_ON} (move to Microsoft Agent Framework)")
            else:
                reasons.append(f"{agent.get('name')} is a workflow agent (preview, retiring {WORKFLOWS_RETIRED_ON})")
    return reasons


def _check_identity(data):
    reasons = []
    for agent in data["agents"]:
        if agent.get("identity") != "agent_identity":
            reasons.append(f"{agent.get('name')} uses '{agent.get('identity')}', not its own agent identity: "
                           "no per-agent permissions, Conditional Access or audit trail")
    return reasons


def _check_mcp_tools(data):
    reasons = []
    for agent in data["agents"]:
        for tool in agent.get("tools", []):
            if tool.get("type") != "mcp":
                continue
            label = f"{agent.get('name')} -> {tool.get('server_url')}"
            if not tool.get("allowed_tools"):
                reasons.append(f"{label}: allowed_tools is empty or missing, which exposes EVERY tool on the server")
            if tool.get("writes") and tool.get("require_approval") != "always":
                reasons.append(f"{label}: tool can write but require_approval is '{tool.get('require_approval')}'")
            if (tool.get("via_toolbox") and tool.get("require_approval") == "always"
                    and tool.get("runtime_enforces_approval") is not True):
                reasons.append(f"{label}: reached through a toolbox, which does not enforce require_approval; "
                               "the agent runtime must")
    return reasons


def _check_tool_governance(data):
    sec, prod = data["tool_governance"], data.get("environment") == "prod"
    reasons = []
    ptc = sec.get("project_tool_controls")
    if not ptc:
        reasons.append("no project toolControls: runtime tool use is not restricted at all")
    else:
        if ptc.get("default_action") != "deny":
            reasons.append("project toolControls defaultAction is not Deny")
        allowed = ptc.get("allowed_tools") or []
        if not allowed:
            reasons.append("project toolControls allow list is empty")
        if "mcp" in allowed:
            reasons.append("bare 'mcp' entry in toolControls: each MCP entry needs one serverUrl or connectorId")
    pol = sec.get("approved_tools_policy")
    if not pol:
        reasons.append("no approved-tools Azure Policy assignment: nothing checks agent and toolbox saves")
    else:
        effect = pol.get("effect")
        if prod and effect != "deny":
            reasons.append(f"approved-tools policy effect is '{effect}' in production (use Deny; Audit only reports)")
        if effect == "disabled":
            reasons.append("approved-tools policy is Disabled")
        if "mcp" in (pol.get("approved_tool_types") or []):
            reasons.append("'mcp' approved by type: that allows every MCP server, not just the listed endpoints")
        for pattern in pol.get("approved_mcp_endpoints") or []:
            if str(pattern).count("*") > 1:
                reasons.append(f"MCP endpoint pattern '{pattern}' has more than one '*' (not supported)")
    return reasons


def _check_connections(data):
    reasons = []
    for conn in data["connections"]:
        if conn.get("auth") in KEY_AUTH_TYPES and not conn.get("exception"):
            reasons.append(f"connection {conn.get('name')} ({conn.get('category')}) stores a key "
                           "with no recorded exception; use Entra ID / managed identity")
    return reasons


def _check_guardrails(data):
    reasons = []
    for dep in data.get("model_deployments", []):
        controls = dep.get("controls", [])
        if not dep.get("guardrail"):
            reasons.append(f"deployment {dep.get('name')} has no guardrail assigned")
        if not any(c.get("point") == "output" for c in controls):
            reasons.append(f"deployment {dep.get('name')}: no control checks the model output")
    for agent in data["agents"]:
        name, controls = agent.get("name"), agent.get("controls", [])
        if not agent.get("guardrail"):
            reasons.append(f"agent {name} has no guardrail of its own")
        if not _has_control(controls, "user_prompt_attacks", "user_input"):
            reasons.append(f"agent {name}: no 'User prompt attacks' control blocking at user input")
        if any(t.get("type") for t in agent.get("tools", [])) and not _has_control(
                controls, "indirect_attacks", "tool_response"):
            reasons.append(f"agent {name}: uses tools but no 'Indirect attacks' control at tool response")
        if not any(c.get("point") == "output" for c in controls):
            reasons.append(f"agent {name}: no control checks the agent output")
    return reasons


def _check_tracing(data):
    sec = data["tracing"]
    reasons = []
    if sec.get("app_insights_connected") is not True:
        return ["tracing is off (no Application Insights connected): nothing to investigate with"]
    rec = sec.get("content_recording")
    if rec == "full" and sec.get("sensitive_content_restricted") is not True:
        reasons.append("full prompt/tool content is recorded but access to it is not restricted")
    if rec not in {"off", "redacted", "full"}:
        reasons.append(f"content_recording '{rec}' is not a known setting")
    days = sec.get("retention_days")
    if not isinstance(days, int) or days < MIN_TRACE_RETENTION_DAYS:
        reasons.append(f"trace retention is {days} days (our baseline: {MIN_TRACE_RETENTION_DAYS})")
    return reasons


def _check_memory(data):
    reasons = []
    for agent in data["agents"]:
        mem = agent.get("memory") or {}
        if not mem.get("enabled"):
            continue
        name = agent.get("name")
        if mem.get("scope") != PER_USER_MEMORY_SCOPE:
            reasons.append(f"{name}: memory scope '{mem.get('scope')}' is shared, not per user "
                           f"({PER_USER_MEMORY_SCOPE})")
        ttl = mem.get("default_ttl_seconds")
        if not isinstance(ttl, int) or ttl <= 0:
            reasons.append(f"{name}: memory has no default TTL, so it never expires")
        if mem.get("procedural") and mem.get("procedural_reviewed") is not True:
            reasons.append(f"{name}: procedural memory is on and never reviewed (a stored instruction persists)")
    return reasons


def _check_publishing(data):
    reasons = []
    as_of = data["as_of"]
    for agent in data["agents"]:
        if agent.get("published") != "organization":
            continue
        name = agent.get("name")
        if agent.get("publish_approved") is not True:
            reasons.append(f"{name} is published org-wide without a recorded admin approval")
        ev, rt = agent.get("last_evaluation"), agent.get("last_red_team")
        if not ev or _age(ev, as_of) > MAX_EVALUATION_AGE_DAYS:
            reasons.append(f"{name}: no evaluation run in the last {MAX_EVALUATION_AGE_DAYS} days")
        if not rt or _age(rt, as_of) > MAX_RED_TEAM_AGE_DAYS:
            reasons.append(f"{name}: no AI red teaming run in the last {MAX_RED_TEAM_AGE_DAYS} days")
    return reasons


def _check_hosted(data):
    reasons = []
    for agent in data["agents"]:
        if agent.get("kind") == "hosted" and agent.get("env_secrets"):
            reasons.append(f"{agent.get('name')} keeps secrets in environment variables: "
                           + ", ".join(sorted(agent["env_secrets"])))
    return reasons


def _check_router(data):
    reasons = []
    prod = data.get("environment") == "prod"
    if not prod:
        return reasons
    for dep in data["model_deployments"]:
        if dep.get("model") == "model-router" and not dep.get("model_subset"):
            reasons.append(f"{dep.get('name')} routes across the full pool: new models join without review")
    if data.get("resource", {}).get("router_auto_enabled") is True:
        reasons.append("model router Auto is on for the resource (full model pool unless an admin limits it; "
                       "always Global Standard data processing)")
    return reasons


def _check_cost(data):
    if not any(c.get("action") == "block" for c in data["cost_controls"]):
        return ["no cost control with a Block usage action: spend alerts but never stops"]
    return []


CHECK_FUNCTIONS = {
    "FDRY-01": _check_resource,
    "FDRY-02": _check_workflows,
    "FDRY-03": _check_identity,
    "FDRY-04": _check_mcp_tools,
    "FDRY-05": _check_tool_governance,
    "FDRY-06": _check_connections,
    "FDRY-07": _check_guardrails,
    "FDRY-08": _check_tracing,
    "FDRY-09": _check_memory,
    "FDRY-10": _check_publishing,
    "FDRY-11": _check_hosted,
    "FDRY-12": _check_router,
    "FDRY-13": _check_cost,
}


@dataclass
class Report:
    project: str
    as_of: str
    findings: list

    def open_counts(self):
        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            if f.open:
                counts[f.check.severity] += 1
        return counts

    @property
    def gate_pass(self):
        return not any(f.open and f.check.severity in BLOCKING for f in self.findings)

    def by_id(self, check_id):
        return next(f for f in self.findings if f.check.id == check_id)


def review(data):
    """Validate the export and run every check. Raises InvalidExport on unknown keys."""
    validate_export(data)
    findings = []
    for check in CHECKS:
        if data.get(check.section) is None:
            findings.append(Finding(check, "NO_EVIDENCE", [f"section '{check.section}' missing from the export"]))
            continue
        reasons = CHECK_FUNCTIONS[check.id](data)
        findings.append(Finding(check, "FAIL" if reasons else "PASS", reasons))
    return Report(str(data["project"]), str(data["as_of"]), findings)


def render(report, show_pass=False):
    line = "-" * 78
    out = [f"Foundry component review: {report.project} (as of {report.as_of})", line]
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    for f in sorted(report.findings, key=lambda f: (not f.open, order[f.check.severity], f.check.id)):
        if not f.open and not show_pass:
            continue
        out.append(f"{f.status:<12} {f.check.severity:<8} {f.check.id}  [{f.check.component}] {f.check.title}")
        for reason in f.reasons:
            out.append(f"{'':<23}why: {reason}")
        if f.open:
            out.append(f"{'':<23}evidence: {f.check.evidence}")
    c = report.open_counts()
    out.append(line)
    passed = sum(1 for f in report.findings if not f.open)
    out.append(f"passed: {passed}/{len(report.findings)} | open: {c['critical']} critical, {c['high']} high, "
               f"{c['medium']} medium, {c['low']} low")
    out.append("GATE: PASS" if report.gate_pass else "GATE: FAIL (open critical/high findings)")
    return "\n".join(out)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    show_pass = "--all" in argv
    paths = [a for a in argv if a != "--all"]
    if len(paths) != 1:
        print("usage: foundry_components.py <export.json> [--all]")
        return 2
    try:
        report = review(load_export(paths[0]))
    except InvalidExport as exc:
        print(f"INVALID export {paths[0]}:")
        for p in exc.problems:
            print(f"  {p}")
        print("GATE: FAIL (fix the export first)")
        return 2
    print(render(report, show_pass=show_pass))
    return 0 if report.gate_pass else 1


if __name__ == "__main__":
    sys.exit(main())
