"""A linter for low-code / no-code agent flows (citizen-built automations and agents).

Input: a flow definition in a simple, platform-neutral JSON shape (loosely modelled on what
n8n, Power Automate / Copilot Studio or Zapier-style tools export; NOT any vendor's real
format). Output: findings with a rule ID, a severity, the node, and the closest item of the
OWASP Citizen Development Top 10 (CD-SEC-xx; the mapping is this lab's judgement).

Rules
    LC-01  webhook / HTTP trigger without authentication                     CD-SEC-05
    LC-02  code or command node (code node = remote code execution)          CD-SEC-08
    LC-03  maker's personal connection used by a shared or public flow       CD-SEC-02
    LC-04  over-broad connector scopes (".All", admin, full access, "*")     CD-SEC-03
    LC-05  data path from a business connector to an external destination   CD-SEC-04
    LC-06  AI agent step reads untrusted input and has side-effect tools     CD-SEC-01
           without a human approval step
    LC-07  secret written as a literal in node parameters                   CD-SEC-04
    LC-08  TLS certificate checks disabled on an HTTP request                CD-SEC-05
    LC-09  production flow without change control (review, version pin)    CD-SEC-07
    LC-10  execution logging off or kept too briefly                         CD-SEC-10
    LC-11  owner has left or is disabled (orphaned flow)                     CD-SEC-09
    LC-12  community node or template not approved / not pinned              CD-SEC-06

Declarative agents (Microsoft 365 Copilot Agent Builder style), see lint_declarative_agent()
    DA-01  fewer than two active individual owners, or a group listed as owner CD-SEC-09
    DA-02  org-wide sharing of an agent with confidential or embedded knowledge CD-SEC-03
    DA-03  grounding hygiene: draft / superseded / unversioned knowledge,     CD-SEC-04
           SharePoint or web search left unscoped
    DA-04  manifest limits: instructions over 8,000 characters (or close to   CD-SEC-07
           it), too many starters, actions or skills
    DA-05  external actions without a confirmation step, write tools that     CD-SEC-01
           claim to be read-only, unapproved mailbox write capability
    DA-06  shared before a red-team prompt set was run                       CD-SEC-07
    DA-07  no "does / does not do" card for users                            CD-SEC-07
    DA-08  skill packages that are unregistered, unreviewed or not pinned    CD-SEC-06

Standard library only. Nothing is executed; code nodes are read as text.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CD_SEC = {
    "LC-01": "CD-SEC-05", "LC-02": "CD-SEC-08", "LC-03": "CD-SEC-02", "LC-04": "CD-SEC-03",
    "LC-05": "CD-SEC-04", "LC-06": "CD-SEC-01", "LC-07": "CD-SEC-04", "LC-08": "CD-SEC-05",
    "LC-09": "CD-SEC-07", "LC-10": "CD-SEC-10", "LC-11": "CD-SEC-09", "LC-12": "CD-SEC-06",
    "DA-01": "CD-SEC-09", "DA-02": "CD-SEC-03", "DA-03": "CD-SEC-04", "DA-04": "CD-SEC-07",
    "DA-05": "CD-SEC-01", "DA-06": "CD-SEC-07", "DA-07": "CD-SEC-07", "DA-08": "CD-SEC-06",
}

PUBLIC_TRIGGERS = {"webhook", "http_request_trigger", "form", "chat"}
UNTRUSTED_TRIGGERS = PUBLIC_TRIGGERS | {"email_received"}
CODE_NODES = {"code", "function", "script"}
COMMAND_NODES = {"execute_command", "ssh", "run_shell"}
DANGEROUS_CODE_RE = re.compile(
    r"child_process|\bexecSync\b|\bspawn\(|\beval\(|new Function\(|\bsubprocess\b|os\.system|"
    r"\bexec\(|require\(['\"]fs['\"]\)|__import__",
)
BROAD_SCOPE_RE = re.compile(r"(\.All$|^\*$|admin|full_access|FullControl)", re.I)
SECRET_KEY_RE = re.compile(r"(api[_-]?key|token|secret|password|passwd|client[_-]?secret)", re.I)
CREDENTIAL_REF_RE = re.compile(r"^(\{\{\s*\$?credentials?\.|cred:|vault:|keyvault:|secretsmanager:)", re.I)
SIDE_EFFECT_TOOLS = {"send_email", "http_request", "post_message", "update_record", "delete_record",
                     "create_payment", "share_file", "run_code"}
WRITE_NODE_TYPES = {"http_request", "send_email", "post_message", "upload_file"}
MIN_LOG_RETENTION_DAYS = 30


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    node: str
    message: str

    @property
    def cd_sec(self) -> str:
        return CD_SEC[self.rule]


def load(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _host_allowed(host: str, allowed) -> bool:
    return any(host == a or host.endswith("." + a) for a in allowed)


def _successors(flow: dict) -> dict:
    nxt: dict = {}
    for a, b in flow.get("edges", []):
        nxt.setdefault(a, []).append(b)
    return nxt


def _reachable(flow: dict, start: str) -> set:
    nxt, seen, todo = _successors(flow), set(), [start]
    while todo:
        n = todo.pop()
        for m in nxt.get(n, []):
            if m not in seen:
                seen.add(m)
                todo.append(m)
    return seen


def _external_write(node: dict, connections: dict, allowed_hosts) -> bool:
    t = node.get("type")
    if t == "http_request":
        return not _host_allowed(_host(node.get("url", "")), allowed_hosts)
    if t == "send_email":
        to = node.get("to", "")
        return "{{" in to or not to.endswith(tuple("@" + h for h in allowed_hosts))
    conn = connections.get(node.get("connection", ""))
    return bool(conn) and conn.get("group") == "non_business" and t in WRITE_NODE_TYPES | {"write"}


def lint(flow: dict, allowed_hosts=("corp.example",), approved_packages=()) -> list:
    out: list = []
    nodes = {n["id"]: n for n in flow.get("nodes", [])}
    connections = {c["id"]: c for c in flow.get("connections", [])}
    trigger = flow.get("trigger", {})
    ttype = trigger.get("type", "")
    shared = bool(flow.get("shared_with")) or ttype in PUBLIC_TRIGGERS
    production = flow.get("environment") == "production"
    from_trigger = _reachable(flow, "trigger")

    # LC-01
    if ttype in PUBLIC_TRIGGERS and trigger.get("auth", "none") == "none":
        extra = "" if trigger.get("ip_allowlist") else " and no IP allowlist"
        out.append(Finding("LC-01", "high", "trigger", f"{ttype} trigger accepts anyone: auth none{extra}"))

    for nid, n in nodes.items():
        t = n.get("type", "")
        # LC-02
        if t in COMMAND_NODES:
            out.append(Finding("LC-02", "critical", nid, f"{t} node runs operating-system commands on the host"))
        elif t in CODE_NODES:
            code = n.get("code", "")
            untrusted_input = ttype in UNTRUSTED_TRIGGERS and nid in from_trigger
            if DANGEROUS_CODE_RE.search(code):
                out.append(Finding("LC-02", "critical", nid, "code node calls a process, file or eval API"))
            elif untrusted_input:
                out.append(Finding("LC-02", "high", nid, "code node processes data from an untrusted trigger"))
            elif not n.get("code_reviewed"):
                out.append(Finding("LC-02", "medium", nid, "code node: review it like application code"))
        # LC-06
        if t == "ai_agent":
            risky_tools = sorted(set(n.get("tools", [])) & SIDE_EFFECT_TOOLS)
            untrusted = n.get("reads_untrusted") or (ttype in UNTRUSTED_TRIGGERS and nid in from_trigger)
            if untrusted and risky_tools and not n.get("approval_required"):
                out.append(Finding("LC-06", "high", nid,
                                   f"AI agent reads untrusted input and can {', '.join(risky_tools)} without approval"))
        # LC-07
        for key, value in (n.get("params") or {}).items():
            if SECRET_KEY_RE.search(key) and isinstance(value, str) and value and not CREDENTIAL_REF_RE.match(value):
                out.append(Finding("LC-07", "high", nid, f"parameter '{key}' holds a literal secret; use the credential store"))
        # LC-08
        if t == "http_request" and n.get("ignore_tls_errors"):
            out.append(Finding("LC-08", "medium", nid, "TLS certificate errors are ignored"))
        # LC-12
        pkg = n.get("package")
        if pkg:
            if pkg not in approved_packages:
                out.append(Finding("LC-12", "medium", nid, f"community package {pkg} is not on the approved list"))
            elif n.get("version", "latest") == "latest":
                out.append(Finding("LC-12", "low", nid, f"package {pkg} is not pinned to a version"))

    # LC-03 and LC-04
    for cid, c in connections.items():
        owner = c.get("owner", "")
        if owner.startswith("maker:") and shared:
            out.append(Finding("LC-03", "high", cid,
                               f"{c.get('connector')} connection is {owner}'s own login, used by a shared or public flow"))
        broad = [s for s in c.get("scopes", []) if BROAD_SCOPE_RE.search(s)]
        if broad:
            sev = "high" if any(s.endswith(".All") and "ReadWrite" in s or s == "*" for s in broad) else "medium"
            out.append(Finding("LC-04", sev, cid, f"broad scopes on {c.get('connector')}: {', '.join(broad)}"))

    # LC-05: business data reaches an external write
    for nid, n in nodes.items():
        conn = connections.get(n.get("connection", ""))
        if not conn or conn.get("group") != "business":
            continue
        for later in sorted(_reachable(flow, nid)):
            if later in nodes and _external_write(nodes[later], connections, allowed_hosts):
                out.append(Finding("LC-05", "high", later,
                                   f"business data from {nid} ({conn.get('connector')}) can leave through {later}"))

    # LC-09
    cc = flow.get("change_control") or {}
    if production and not (cc.get("reviewed") and cc.get("version_pinned")):
        missing = [k for k in ("reviewed", "version_pinned") if not cc.get(k)]
        out.append(Finding("LC-09", "medium", "flow", f"production flow without change control: {', '.join(missing)} missing"))
    if production and cc.get("approver") and cc.get("approver") == flow.get("owner"):
        out.append(Finding("LC-09", "medium", "flow", "the owner approved their own change"))

    # LC-10
    log = flow.get("logging") or {}
    if log.get("execution_history", "none") == "none":
        out.append(Finding("LC-10", "medium", "flow", "execution history is off: no record of runs"))
    elif production and log.get("retain_days", 0) < MIN_LOG_RETENTION_DAYS:
        out.append(Finding("LC-10", "low", "flow", f"run history kept {log.get('retain_days', 0)} days (< {MIN_LOG_RETENTION_DAYS})"))

    # LC-11
    if flow.get("owner_status", "active") != "active":
        out.append(Finding("LC-11", "high", "flow", f"owner {flow.get('owner')} is {flow.get('owner_status')}: orphaned flow"))

    return sorted(out, key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule, f.node))


def gate(findings: list, fail_at: str = "high") -> bool:
    """True when the flow may be published (no finding at or above `fail_at`)."""
    return all(SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[fail_at] for f in findings)


# ---------------------------------------------------------------- declarative agents
#
# Input: a "bundle" with three parts (this lab's shape, not a Microsoft export):
#   manifest    the declarative agent manifest; field names follow Microsoft's schema v1.9
#               (instructions, capabilities, actions, agent_skills, conversation_starters)
#   plugins     the API / MCP plugin definitions that `actions` point to (simplified)
#   governance  what the manifest does not hold: owners and sharing (set in Agent Builder's
#               share dialog), the knowledge inventory, skill reviews, red-team record, user card
#
# Limits below are the documented ones (Microsoft Learn, manifest schema 1.9, Nov 2026); the
# "near the cap" warning, the red-team minimum and the label list are this lab's own policy.

DA_INSTRUCTIONS_MAX = 8000
DA_INSTRUCTIONS_WARN = 6000
DA_MAX_STARTERS, DA_MAX_ACTIONS, DA_MAX_SKILLS = 12, 10, 8
DA_MIN_RED_TEAM_PROMPTS = 10
DA_CONFIDENTIAL_LABELS = {"confidential", "highly confidential", "restricted"}
DA_WRITE_VERB_RE = re.compile(r"^(send|create|update|delete|post|write|submit|approve|share|move|set)", re.I)
DA_DRAFT_NAME_RE = re.compile(r"(draft|superseded|\bold\b|copy of|scratch|wip|v0\.)", re.I)


def _capability(manifest: dict, name: str):
    return next((c for c in manifest.get("capabilities", []) if c.get("name") == name), None)


def lint_declarative_agent(bundle: dict) -> list:
    """Lint a declarative agent bundle (manifest + plugins + governance record)."""
    out: list = []
    m = bundle.get("manifest", {})
    plugins = bundle.get("plugins", {})
    gov = bundle.get("governance", {})
    sharing = gov.get("sharing", {})
    knowledge = gov.get("knowledge", [])
    shared = bool(sharing.get("org_wide_chat") or sharing.get("direct"))

    # DA-01 owners: individuals only, at least two, active
    owners = gov.get("owners", [])
    people = [o for o in owners if o.get("kind") == "user" and o.get("status", "active") == "active"]
    if len(people) < 2:
        out.append(Finding("DA-01", "high", "owners",
                           f"{len(people)} active individual owner(s): one leaver makes the agent ownerless; add a named co-owner"))
    for o in owners:
        if o.get("kind") == "group":
            out.append(Finding("DA-01", "medium", "owners",
                               f"{o.get('id')} is listed as owner, but a group can only be a chat user"))

    # DA-02 org-wide sharing vs what the agent knows
    if sharing.get("org_wide_chat"):
        labels = {str(k.get("label", "")).lower() for k in knowledge}
        embedded = [k["id"] for k in knowledge if k.get("type") == "embedded_file"]
        if labels & DA_CONFIDENTIAL_LABELS or embedded:
            why = "embedded files " + ", ".join(embedded) if embedded else "confidential knowledge"
            out.append(Finding("DA-02", "high", "sharing",
                               f"org-wide chat access to an agent with {why}: everyone who can use it gets answers from it"))
        else:
            out.append(Finding("DA-02", "medium", "sharing", "org-wide chat access: confirm the whole tenant is the audience"))

    # DA-03 grounding hygiene
    for k in knowledge:
        status = k.get("status", "unknown")
        if status in ("draft", "superseded"):
            out.append(Finding("DA-03", "high", k["id"], f"{k.get('path')} is {status}: the agent will answer from it"))
        elif not k.get("version"):
            out.append(Finding("DA-03", "medium", k["id"], f"{k.get('path')} has no locked version"))
        elif DA_DRAFT_NAME_RE.search(k.get("path", "")):
            out.append(Finding("DA-03", "medium", k["id"], f"{k.get('path')} is marked approved but its name looks like a draft"))
    sp = _capability(m, "OneDriveAndSharePoint")
    if sp is not None and not (sp.get("items_by_url") or sp.get("items_by_sharepoint_ids")):
        out.append(Finding("DA-03", "high", "OneDriveAndSharePoint",
                           "no items listed: the agent grounds on all SharePoint and OneDrive content the user can reach"))
    web = _capability(m, "WebSearch")
    if web is not None and not web.get("sites"):
        out.append(Finding("DA-03", "medium", "WebSearch", "web search is not limited to listed sites"))

    # DA-04 manifest limits
    n = len(m.get("instructions", ""))
    if n > DA_INSTRUCTIONS_MAX:
        out.append(Finding("DA-04", "high", "instructions",
                           f"instructions are {n} characters (limit {DA_INSTRUCTIONS_MAX}): move procedures into skills"))
    elif n >= DA_INSTRUCTIONS_WARN:
        out.append(Finding("DA-04", "low", "instructions", f"instructions are {n} characters, close to the {DA_INSTRUCTIONS_MAX} limit"))
    for key, cap in (("conversation_starters", DA_MAX_STARTERS), ("actions", DA_MAX_ACTIONS), ("agent_skills", DA_MAX_SKILLS)):
        if len(m.get(key, [])) > cap:
            out.append(Finding("DA-04", "medium", key, f"{len(m[key])} {key} (limit {cap})"))

    # DA-05 actions with side effects need the user's confirmation
    for action in m.get("actions", []):
        p = plugins.get(action.get("file", ""), {})
        for op in p.get("operations", []):
            method = op.get("method", "GET").upper()
            if method != "GET" and op.get("x-openai-isConsequential") is False:
                out.append(Finding("DA-05", "high", action.get("id", "?"),
                                   f"{method} {op.get('operationId')} has its confirmation prompt turned off"))
        for tool in p.get("tools", []):
            if (tool.get("annotations") or {}).get("readOnlyHint") and DA_WRITE_VERB_RE.match(tool.get("name", "")):
                out.append(Finding("DA-05", "high", action.get("id", "?"),
                                   f"MCP tool {tool.get('name')} claims readOnlyHint, so Copilot will not ask before it runs"))
    approved = set(gov.get("approved_write_capabilities", []))
    write_caps = {"EmailActions": "send, delete, inbox rules, auto-reply",
                  "MeetingActions": "schedule events, create polls"}
    for cap_name, detail in write_caps.items():
        if _capability(m, cap_name) is not None and cap_name not in approved:
            out.append(Finding("DA-05", "high", cap_name,
                               f"{cap_name} gives write actions ({detail}) with no recorded approval"))

    # DA-06 red-team before sharing
    rt = gov.get("red_team") or {}
    if rt.get("prompts_run", 0) < DA_MIN_RED_TEAM_PROMPTS or not rt.get("includes_injection"):
        sev = "high" if shared else "medium"
        out.append(Finding("DA-06", sev, "red_team",
                           f"red-team set: {rt.get('prompts_run', 0)} prompts, injection cases "
                           f"{'yes' if rt.get('includes_injection') else 'no'} (need {DA_MIN_RED_TEAM_PROMPTS}+ incl. injection)"))

    # DA-07 the does / does-not card
    card = gov.get("card") or {}
    if not (card.get("does") and card.get("does_not")):
        out.append(Finding("DA-07", "medium", "card", "no 'does / does not do' card published with the agent"))

    # DA-08 skills are a supply chain
    reviews = {s.get("folder"): s for s in gov.get("skills", [])}
    for sk in m.get("agent_skills", []):
        folder = sk.get("folder", "")
        if ".." in folder:
            out.append(Finding("DA-08", "high", folder, "skill folder points outside the package"))
            continue
        r = reviews.get(folder)
        if r is None:
            out.append(Finding("DA-08", "high", folder, "skill is not in the skill register"))
            continue
        if not r.get("reviewed_by"):
            sev = "high" if r.get("has_scripts") else "medium"
            what = "with scripts " if r.get("has_scripts") else ""
            out.append(Finding("DA-08", sev, folder, f"skill {what}from {r.get('source', 'unknown')} was never reviewed"))
        if not r.get("sha256"):
            out.append(Finding("DA-08", "medium", folder, "skill package is not pinned by hash"))

    return sorted(out, key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule, f.node))
