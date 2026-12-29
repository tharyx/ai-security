"""Offline "AI posture review" for a Microsoft tenant: SC-500 "Implement security for AI".

The SC-500 study guide lists eleven skills under "Implement security for AI" plus four
under "Implement Microsoft Security Copilot". Each one is a setting an admin turns on in
a portal (Purview, Defender, Entra, Foundry, Microsoft 365 admin center, Security
Copilot). This module reads a JSON *export* of those settings (a FAKE tenant here; in
real life you would build the export from Graph, ARM and portal evidence) and checks
each skill against a hardened baseline.

Design rules (same spirit as ``reviewer.py`` one folder up):

* **Fail closed.** An export with an unknown key is rejected (exit code 2): a typo must
  never read as "setting not present, so pass".
* **Missing evidence is not a pass.** A section that is absent gives ``NO_EVIDENCE``,
  which counts against the gate exactly like ``FAIL``.
* **Deterministic.** All date maths uses the export's ``as_of`` date, never "today".

Run from the repository root::

    python 09-enterprise-architecture/lab/ai_posture/microsoft_ai_posture.py \
        09-enterprise-architecture/lab/ai_posture/fixtures/vulnerable_tenant.json

Stdlib only. Product names and portal paths were checked on Microsoft Learn on
2026-12-30; they change often, so re-check before you rely on them.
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

# Graph application permissions that let an agent change the directory or reach all data.
# Real permission names; the list is a teaching subset, not a complete classification.
PRIVILEGED_GRAPH_PERMISSIONS = {
    "Directory.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "Sites.FullControl.All",
}
# Entra roles that must never be given to a Security Copilot agent identity.
PRIVILEGED_ENTRA_ROLES = {"Global Administrator", "Privileged Role Administrator", "Security Administrator"}

RTP_DETECTION_TYPES = {
    "secret_exfiltration",
    "malicious_content_propagation",
    "evasion_techniques",
    "unsafe_email_domain",
}
MAX_REPORT_AGE_DAYS = 30
MAX_INACTIVE_DAYS = 90
MAX_PENDING_REQUEST_DAYS = 30


class InvalidExport(ValueError):
    """The export file cannot be fully understood. Never treat it as a pass."""

    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


# ---------------------------------------------------------------------------------------
# Schema: every key the reviewer understands. Anything else is rejected.
# A value of a dict means "nested object"; a value of ("list", dict) means "list of
# objects with these keys"; None means "scalar or list of scalars".
# ---------------------------------------------------------------------------------------
SCHEMA = {
    "tenant": None,
    "as_of": None,
    "sharepoint": {
        "dag_report_last_run": None,
        "overshared_sites": ("list", {"site": None, "everyone_links": None, "action": None}),
    },
    "purview_dspm_ai": {
        "audit_enabled": None,
        "policies": None,
        "default_assessment_last_reviewed": None,
    },
    "defender_ai_agents": {
        "m365_app_connector": None,
        "legacy_copilot_studio_onboarding": None,
        "realtime_rules": ("list", {
            "name": None, "enabled": None, "action": None, "scope": None, "detection_types": None,
        }),
        "prompt_evidence_collection": None,
        "prompt_evidence_access_reviewed": None,
    },
    "entra_agents": {
        "conditional_access": ("list", {
            "name": None, "target": None, "condition": None, "grant": None, "state": None,
        }),
        "agents": ("list", {
            "id": None, "owner": None, "sponsor": None, "auth": None, "app_permissions": None,
            "blast_radius": None, "last_sign_in_days": None, "enabled": None,
        }),
    },
    "foundry": {
        "ai_gateway": {"enabled": None, "token_limit_policy": None, "direct_deployment_access": None},
        "agents": ("list", {
            "name": None,
            "guardrail": None,
            "calls_external_tools": None,
            "controls": ("list", {"risk": None, "point": None, "action": None}),
        }),
    },
    "defender_for_cloud": {
        "subscriptions": ("list", {
            "id": None, "has_ai_resources": None, "ai_services_plan": None,
            "cspm_plan": None, "sensitive_data_discovery": None,
        }),
        "dashboard": {"internet_exposed_grounding_resources": None, "last_reviewed": None},
    },
    "m365_agents": {
        "ownerless_agents": None,
        "publish_requires_admin_approval": None,
        "oldest_pending_request_days": None,
        "agents_at_risk_unreviewed": None,
    },
    "security_copilot": {
        "contributor_assignment": None,
        "custom_plugins_user_scope": None,
        "custom_plugins_tenant_scope": None,
        "agents": ("list", {"name": None, "identity": None, "identity_roles": None}),
    },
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
    """Return the export unchanged, or raise InvalidExport listing every problem."""
    problems = []
    _validate(data, SCHEMA, "", problems)
    if isinstance(data, dict):
        for required in ("tenant", "as_of"):
            if required not in data:
                problems.append(f"{required}: required")
        if "as_of" in data:
            try:
                date.fromisoformat(str(data["as_of"]))
            except ValueError:
                problems.append("as_of: not an ISO date (YYYY-MM-DD)")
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


# ---------------------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Check:
    id: str
    skill: str          # the SC-500 skill this check proves (study guide wording, shortened)
    title: str
    severity: str
    section: str        # export section that holds the evidence
    evidence: str       # where an admin finds the real setting


@dataclass
class Finding:
    check: Check
    status: str                      # PASS | FAIL | NO_EVIDENCE
    reasons: list = field(default_factory=list)

    @property
    def open(self):
        return self.status != "PASS"


CHECKS = (
    Check("AZAI-01", "Identify overexposure of data in SharePoint",
          "Overshared SharePoint sites are found and remediated before Copilot reads them",
          "high", "sharepoint",
          "SharePoint admin center > Reports > Data access governance; site access review"),
    Check("AZAI-02", "Identify risks of Copilot and AI apps with Purview DSPM",
          "Purview DSPM for AI collects AI activity and protects labelled data",
          "medium", "purview_dspm_ai",
          "Purview portal > DSPM for AI: Audit on, one-click policies, data risk assessments"),
    Check("AZAI-03", "Enable real-time protection for Copilot Studio agents",
          "Real-time protection blocks unsafe agent actions (not just audits them)",
          "high", "defender_ai_agents",
          "Defender portal > Settings > Security for AI > Policies & rules > Real-time protection"),
    Check("AZAI-04", "Implement Conditional Access for Entra Agent ID",
          "Conditional Access blocks risky agents and covers agent users separately",
          "high", "entra_agents",
          "Entra admin center > Conditional Access: assignments 'Agents' (identities, blueprints, agent users)"),
    Check("AZAI-05", "Analyze blast radius for Agent ID risks with Defender XDR",
          "No agent combines a large blast radius with missing ownership or tenant-wide write rights",
          "critical", "entra_agents",
          "Defender portal > Assets > AI agents; Entra ID Protection > Risky agents (blast radius)"),
    Check("AZAI-06", "Manage Entra Agent ID access",
          "Every agent identity has a sponsor, uses Entra tokens, and is disabled when idle",
          "high", "entra_agents",
          "Entra admin center > Agent ID: owners and sponsors, access packages, inactivity policy"),
    Check("AZAI-07", "Configure AI Gateway in API Management for Foundry",
          "Model traffic goes through the AI gateway with token limits; no direct path",
          "medium", "foundry",
          "Foundry > Manage > Gateways / connected models; APIM llm-token-limit policy"),
    Check("AZAI-08", "Enable Defender for AI Services in Defender for Cloud",
          "Every subscription with AI resources has the AI services plan on",
          "high", "defender_for_cloud",
          "Defender for Cloud > Environment settings > subscription > Defender plans > AI services"),
    Check("AZAI-09", "Configure guardrails for agent security in Foundry",
          "Every Foundry agent has a guardrail that blocks prompt attacks and indirect attacks",
          "high", "foundry",
          "Foundry portal > Guardrails: risks, intervention points, Annotate and block"),
    Check("AZAI-10", "Monitor AI security with the Data and AI security dashboard",
          "The Data and AI security dashboard has full data and is reviewed",
          "medium", "defender_for_cloud",
          "Defender for Cloud > Data and AI security (needs Defender CSPM + sensitive data discovery)"),
    Check("AZAI-11", "Manage agents in Microsoft 365 admin center",
          "Agents are approved before publishing, all have owners, and at-risk agents are reviewed",
          "medium", "m365_agents",
          "Microsoft 365 admin center > Agents > Overview / Registry / Requests / Settings"),
    Check("AZAI-12", "Manage permissions and roles in Security Copilot",
          "Security Copilot contributor access is not granted to Everyone",
          "medium", "security_copilot",
          "Security Copilot > Role assignment (Copilot owner / Copilot contributor)"),
    Check("AZAI-13", "Enable and configure plugins (Security Copilot)",
          "Only owners can publish custom plugins for the whole tenant",
          "high", "security_copilot",
          "Security Copilot > Owner > Plugin settings"),
    Check("AZAI-14", "Enable and configure Microsoft and Security Store agents",
          "Security Copilot agents run as dedicated, least-privilege identities",
          "high", "security_copilot",
          "Security Copilot agent setup > identity step; agent library / Security Store"),
)
CHECKS_BY_ID = {c.id: c for c in CHECKS}


def _days_between(earlier, later):
    return (date.fromisoformat(str(later)) - date.fromisoformat(str(earlier))).days


def _check_sharepoint(sec, as_of):
    reasons = []
    last = sec.get("dag_report_last_run")
    if not last:
        reasons.append("no data access governance report has been run")
    elif _days_between(last, as_of) > MAX_REPORT_AGE_DAYS:
        reasons.append(f"data access governance report is {_days_between(last, as_of)} days old "
                       f"(max {MAX_REPORT_AGE_DAYS})")
    for site in sec.get("overshared_sites", []):
        if site.get("action", "none") == "none":
            reasons.append(f"{site.get('site')} is overshared ({site.get('everyone_links', '?')} "
                           "org-wide links) with no remediation")
    return reasons


def _check_dspm(sec, as_of):
    reasons = []
    if sec.get("audit_enabled") is not True:
        reasons.append("Microsoft Purview Audit is off, so DSPM for AI sees no Copilot or agent activity")
    policies = set(sec.get("policies", []))
    if "dlp_copilot_label_restriction" not in policies:
        reasons.append("no DLP policy stops Copilot and agents from processing highly labelled items")
    if "detect_sensitive_info_to_ai" not in policies:
        reasons.append("no policy detects sensitive data sent to AI apps")
    last = sec.get("default_assessment_last_reviewed")
    if not last or _days_between(last, as_of) > MAX_REPORT_AGE_DAYS:
        reasons.append("the weekly default data risk assessment has not been reviewed in the last "
                       f"{MAX_REPORT_AGE_DAYS} days")
    return reasons


def _check_realtime_protection(sec, as_of):
    reasons = []
    if sec.get("m365_app_connector") != "connected":
        reasons.append("Microsoft 365 app connector is not connected (agent alerts will not reach Defender)")
    if sec.get("legacy_copilot_studio_onboarding") is True and as_of >= "2026-12-23":
        reasons.append("still on the legacy Copilot Studio onboarding, retired 2026-12-23; "
                       "recreate blocking as real-time protection rules")
    blocking = [r for r in sec.get("realtime_rules", [])
                if r.get("enabled") is True and r.get("action") == "block"]
    if not blocking:
        reasons.append("no enabled blocking rule: the Default rule only audits")
    else:
        covered = set()
        for rule in blocking:
            covered |= set(rule.get("detection_types", []))
        missing = sorted(RTP_DETECTION_TYPES - covered)
        if missing:
            reasons.append("blocking rules do not cover: " + ", ".join(missing))
    if sec.get("prompt_evidence_collection") is True and sec.get("prompt_evidence_access_reviewed") is not True:
        reasons.append("prompt evidence is collected in alerts but who can read it was never reviewed")
    return reasons


def _check_conditional_access(sec, as_of):
    reasons = []
    policies = [p for p in sec.get("conditional_access", []) if p.get("state") == "enabled"]
    agent_targets = {"agent_identities", "agent_blueprint"}
    if not any(p.get("target") in agent_targets and p.get("condition") == "agent_risk_high"
               and p.get("grant") == "block" for p in policies):
        reasons.append("no enabled policy blocks high-risk agent identities (or their blueprint)")
    if not any(p.get("target") == "agent_users" for p in policies):
        reasons.append("no enabled policy targets agent users; 'Users' policies do not apply to them")
    for p in sec.get("conditional_access", []):
        if p.get("state") == "report_only" and p.get("target") in agent_targets | {"agent_users"}:
            reasons.append(f"policy '{p.get('name')}' is still report-only")
    return reasons


def _check_blast_radius(sec, as_of):
    reasons = []
    for agent in sec.get("agents", []):
        privileged = sorted(set(agent.get("app_permissions", [])) & PRIVILEGED_GRAPH_PERMISSIONS)
        if privileged:
            reasons.append(f"{agent.get('id')} holds tenant-wide high-privilege permissions: {', '.join(privileged)}")
        if agent.get("blast_radius") == "high" and not (agent.get("owner") and agent.get("sponsor")):
            reasons.append(f"{agent.get('id')} has a high blast radius but is missing an owner or a sponsor")
    return reasons


def _check_agent_access(sec, as_of):
    reasons = []
    for agent in sec.get("agents", []):
        aid = agent.get("id")
        if not agent.get("sponsor"):
            reasons.append(f"{aid} has no sponsor (nobody is accountable for its access)")
        if agent.get("auth") != "entra_token":
            reasons.append(f"{aid} authenticates with '{agent.get('auth')}'; Conditional Access "
                           "never sees API-key calls")
        idle = agent.get("last_sign_in_days")
        if agent.get("enabled", True) and isinstance(idle, int) and idle > MAX_INACTIVE_DAYS:
            reasons.append(f"{aid} has been idle {idle} days but is still enabled")
    return reasons


def _check_ai_gateway(sec, as_of):
    reasons = []
    gw = sec.get("ai_gateway")
    if not gw:
        return ["no AI gateway is configured for Foundry model traffic"]
    if gw.get("enabled") is not True:
        reasons.append("AI gateway is not enabled")
    if gw.get("token_limit_policy") is not True:
        reasons.append("no token limit policy (cost abuse / unbounded consumption)")
    if gw.get("direct_deployment_access") is not False:
        reasons.append("apps can still call model deployments directly and bypass the gateway")
    return reasons


def _check_defender_ai_plan(sec, as_of):
    reasons = []
    for sub in sec.get("subscriptions", []):
        if sub.get("has_ai_resources") and sub.get("ai_services_plan") != "on":
            reasons.append(f"subscription {sub.get('id')} has AI resources but the AI services plan is off")
    if not sec.get("subscriptions"):
        reasons.append("no subscriptions listed in the export")
    return reasons


def _check_foundry_guardrails(sec, as_of):
    reasons = []
    for agent in sec.get("agents", []):
        name = agent.get("name")
        controls = agent.get("controls", [])
        if not agent.get("guardrail"):
            reasons.append(f"{name} has no guardrail of its own (inherits the model's, check it)")

        def has(risk, point):
            return any(c.get("risk") == risk and c.get("point") == point
                       and c.get("action") == "annotate_and_block" for c in controls)

        if not has("user_prompt_attacks", "user_input"):
            reasons.append(f"{name}: no 'User prompt attacks' control blocking at user input")
        if agent.get("calls_external_tools") and not has("indirect_attacks", "tool_response"):
            reasons.append(f"{name}: calls tools but no 'Indirect attacks' control blocking at tool response")
        for c in controls:
            if c.get("risk") in {"spotlighting", "groundedness"}:
                reasons.append(f"{name}: control '{c.get('risk')}' does not take effect for agents")
    return reasons


def _check_dashboard(sec, as_of):
    reasons = []
    subs = sec.get("subscriptions", [])
    if any(s.get("cspm_plan") != "on" or s.get("sensitive_data_discovery") is not True for s in subs):
        reasons.append("Defender CSPM or sensitive data discovery is off somewhere: the dashboard is partial")
    dash = sec.get("dashboard", {})
    exposed = dash.get("internet_exposed_grounding_resources")
    if exposed is None:
        reasons.append("no dashboard evidence exported")
    elif exposed > 0:
        reasons.append(f"{exposed} internet-exposed resources are used for grounding")
    last = dash.get("last_reviewed")
    if not last or _days_between(last, as_of) > 7:
        reasons.append("dashboard not reviewed in the last 7 days")
    return reasons


def _check_m365_agents(sec, as_of):
    reasons = []
    if sec.get("publish_requires_admin_approval") is not True:
        reasons.append("users can publish agents tenant-wide without admin approval")
    if (sec.get("ownerless_agents") or 0) > 0:
        reasons.append(f"{sec.get('ownerless_agents')} agents have no owner")
    if (sec.get("oldest_pending_request_days") or 0) > MAX_PENDING_REQUEST_DAYS:
        reasons.append(f"a publish request has waited {sec.get('oldest_pending_request_days')} days")
    if (sec.get("agents_at_risk_unreviewed") or 0) > 0:
        reasons.append(f"{sec.get('agents_at_risk_unreviewed')} agents at risk were not reviewed")
    return reasons


def _check_copilot_roles(sec, as_of):
    if sec.get("contributor_assignment") == "everyone":
        return ["the Everyone group has Copilot contributor access"]
    if "contributor_assignment" not in sec:
        return ["no role assignment evidence"]
    return []


def _check_copilot_plugins(sec, as_of):
    reasons = []
    if sec.get("custom_plugins_tenant_scope") != "owners_only":
        reasons.append("contributors can publish custom plugins for everyone in the tenant")
    if "custom_plugins_user_scope" not in sec:
        reasons.append("no plugin settings evidence")
    return reasons


def _check_copilot_agents(sec, as_of):
    reasons = []
    for agent in sec.get("agents", []):
        roles = sorted(set(agent.get("identity_roles", [])) & PRIVILEGED_ENTRA_ROLES)
        if roles:
            reasons.append(f"{agent.get('name')} runs with privileged roles: {', '.join(roles)}")
        if agent.get("identity") == "user_account":
            reasons.append(f"{agent.get('name')} runs as a human user account, not a dedicated agent identity")
    return reasons


CHECK_FUNCTIONS = {
    "AZAI-01": _check_sharepoint,
    "AZAI-02": _check_dspm,
    "AZAI-03": _check_realtime_protection,
    "AZAI-04": _check_conditional_access,
    "AZAI-05": _check_blast_radius,
    "AZAI-06": _check_agent_access,
    "AZAI-07": _check_ai_gateway,
    "AZAI-08": _check_defender_ai_plan,
    "AZAI-09": _check_foundry_guardrails,
    "AZAI-10": _check_dashboard,
    "AZAI-11": _check_m365_agents,
    "AZAI-12": _check_copilot_roles,
    "AZAI-13": _check_copilot_plugins,
    "AZAI-14": _check_copilot_agents,
}


@dataclass
class Report:
    tenant: str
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
    as_of = str(data["as_of"])
    findings = []
    for check in CHECKS:
        section = data.get(check.section)
        if section is None:
            findings.append(Finding(check, "NO_EVIDENCE",
                                    [f"section '{check.section}' missing from the export"]))
            continue
        reasons = CHECK_FUNCTIONS[check.id](section, as_of)
        findings.append(Finding(check, "FAIL" if reasons else "PASS", reasons))
    return Report(str(data["tenant"]), as_of, findings)


def render(report, show_pass=False):
    line = "-" * 78
    out = [f"AI posture review: {report.tenant} (as of {report.as_of})", line]
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    for f in sorted(report.findings, key=lambda f: (not f.open, order[f.check.severity], f.check.id)):
        if not f.open and not show_pass:
            continue
        out.append(f"{f.status:<12} {f.check.severity:<8} {f.check.id}  {f.check.title}")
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
        print("usage: microsoft_ai_posture.py <export.json> [--all]")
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
