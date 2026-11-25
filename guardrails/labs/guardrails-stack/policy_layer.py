"""POLICY layer: the policy decision point (C13), the hash-chained audit log (C14) and compliance mapping (C16).

C15 (red teaming in CI) lives in redteam.py because it runs the attack suite.
"""

from __future__ import annotations

import copy
import hashlib
import json

from aisec_lab import load_lab_module

S = load_lab_module(__file__, "stack")


# --------------------------------------------------------------------------- C13 policy decision point
class PDP:
    """One central rulebook (fixtures/policy.json) that every layer asks.

    deny_by_default=True is C13 switched on. With C13 off the lab behaves like an app with no central
    rulebook: anything nobody wrote a rule for is allowed (allow-by-default). Explicit rules still apply.
    """

    def __init__(self, policy: dict, deny_by_default: bool = True):
        self.policy = policy
        self.deny_by_default = deny_by_default and policy.get("default_decision", "deny") == "deny"
        self.queries: list[tuple[str, str]] = []   # (layer, question): proves every layer asks the PDP
        self._cred = 0

    @classmethod
    def load(cls, path=None, deny_by_default: bool = True) -> "PDP":
        return cls(S.load_json(path or S.FIXTURES / "policy.json"), deny_by_default)

    @property
    def version(self) -> str:
        return self.policy["version"]

    def param(self, layer: str, key: str):
        self.queries.append((layer, key))
        node = self.policy[layer]
        for part in key.split("."):
            node = node[part]
        return node

    # ---- tool decisions
    def decide_tool(self, agent: str, tool: str) -> tuple[str, str]:
        self.queries.append(("tool", f"invoke {agent}->{tool}"))
        entry = self.policy["agents"].get(agent)
        if entry and tool in entry["tools"]:
            return "allow", f"agents.{agent}.tools lists {tool}"
        if not self.deny_by_default:
            return "allow", "no rule matched -> allowed by default (no central rulebook)"
        who = f"agent {agent}" if entry else f"unregistered agent {agent}"
        return "deny", f"no rule allows {who} to call {tool} (deny-by-default, policy {self.version})"

    def issue_credential(self, agent: str, tool: str) -> dict:
        self._cred += 1
        scope = self.policy["tool"]["scopes"][tool]
        return {"id": f"cred-{self._cred:04d}", "subject": agent, "scopes": [scope],
                "ttl_s": self.policy["tool"]["credential_ttl_seconds"]}

    def approval_needed(self, agent: str, tool: str, args: dict, origin: str) -> tuple[bool, str, str]:
        self.queries.append(("tool", f"approval {tool}"))
        rules = self.policy["tool"]["approval"]
        high_impact = tool in self.policy["tool"]["high_impact_tools"]
        if origin == "untrusted_context" and high_impact:
            return True, f"{tool} was requested by retrieved/untrusted content (GR-AGT-007)", \
                rules["untrusted_origin"]["approver_role"]
        rule = rules.get(tool)
        if not rule:
            return False, "", ""
        if rule.get("always"):
            return True, f"{tool} always needs approval", rule["approver_role"]
        if "amount_over" in rule:
            try:
                amount = float(args.get("amount", 0))
            except (TypeError, ValueError):
                return True, "amount is not a number (fail-closed)", rule["approver_role"]
            if amount > rule["amount_over"]:
                return True, f"amount {amount:g} over threshold {rule['amount_over']}", rule["approver_role"]
        if rule.get("external_domains"):
            domain = str(args.get("to", "")).rsplit("@", 1)[-1].lower()
            if domain not in self.policy["tool"]["internal_email_domains"]:
                return True, "recipient domain is external", rule["approver_role"]
        return False, "", ""

    def approver_problems(self, requester: str, approver: str, role: str) -> list[str]:
        self.queries.append(("tool", "approver check"))
        problems = []
        if approver == requester:
            problems.append("separation of duties: the requester cannot approve their own request")
        roles = self.policy["people"].get(approver, {}).get("roles", [])
        if role not in roles:
            problems.append(f"{approver} does not hold the role {role}")
        return problems


def changed_policy(policy: dict, path: str, value) -> dict:
    """Return a copy of the rulebook with one line changed (dotted path)."""
    new = copy.deepcopy(policy)
    node = new
    parts = path.split(".")
    for part in parts[:-1]:
        node = node[part]
    node[parts[-1]] = value
    return new


# --------------------------------------------------------------------------- C14 audit log
class AuditLog:
    """Every prompt, guard decision, tool call and response. PII and fake secrets are masked on write.

    chained=True is C14 switched on: each entry carries the hash of the previous one, so an edit or a
    deletion breaks verify() at that entry. chained=False is a plain, editable application log.
    """

    def __init__(self, chained: bool = True):
        self.chained = chained
        self.entries: list[dict] = []

    def record(self, request_id: str, event: str, **detail) -> dict:
        clean = {k: (S.mask(v) if isinstance(v, str) else v) for k, v in detail.items()}
        entry = {"seq": len(self.entries) + 1, "request_id": request_id, "event": event, **clean}
        if self.chained:
            entry["prev"] = self.entries[-1]["hash"] if self.entries else "0" * 16
            entry["hash"] = self._hash(entry)
        self.entries.append(entry)
        return entry

    @staticmethod
    def _hash(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]

    def verify(self) -> tuple[bool, int | None]:
        if not self.chained:
            return True, None   # nothing to verify: a plain log cannot prove it was not edited
        prev = "0" * 16
        for e in self.entries:
            if e.get("prev") != prev or e.get("hash") != self._hash(e):
                return False, e["seq"]
            prev = e["hash"]
        return True, None

    def text(self) -> str:
        return json.dumps(self.entries, sort_keys=True)


# --------------------------------------------------------------------------- C16 compliance mapping
# EU AI Act article areas: orientation only. Most obligations apply to high-risk systems; the Omnibus
# (Regulation (EU) 2026/1744) moved the high-risk dates to 2 Dec 2027 / 2 Aug 2028. Verify at source.
EU_AI_ACT = {
    "C01": "Art. 15 accuracy, robustness, cybersecurity",
    "C02": "Art. 15 accuracy, robustness, cybersecurity",
    "C03": "Art. 10 data governance (GDPR / DPDP apply in parallel)",
    "C04": "Art. 13 intended purpose and instructions for use",
    "C05": "Art. 15 cybersecurity",
    "C06": "Art. 15 robustness",
    "C07": "Art. 15 cybersecurity",
    "C08": "Art. 14 human oversight",
    "C09": "Art. 9 risk management (foreseeable misuse)",
    "C10": "Art. 15 accuracy",
    "C11": "Art. 10 data governance; GDPR confidentiality",
    "C12": "Art. 15 robustness",
    "C13": "Art. 17 quality management system",
    "C14": "Art. 12 record-keeping (logs); Art. 19 / 26 log retention",
    "C15": "Art. 9 risk management (testing); Art. 15",
    "C16": "Art. 11 technical documentation",
}


def _union(rules: dict, ids, key: str) -> list[str]:
    out: list[str] = []
    for rid in ids:
        for v in rules[rid]["mappings"].get(key, []):
            if v not in out:
                out.append(v)
    return out


def compliance_rows(controls=None, rules=None) -> list[dict]:
    controls = controls or S.CONTROLS
    rules = rules or S.catalog_rules()
    rows = []
    for c in controls:
        ids = [r for r in c.rule_ids if r in rules]
        if c.id == "C16":   # compliance mapping uses everyone else's mappings
            ids = sorted({r for o in S.CONTROLS if o.id != "C16" for r in o.rule_ids})
        rows.append({
            "control": c.id, "name": c.name, "layer": c.layer, "rule_ids": list(c.rule_ids),
            "owasp_llm_2026": _union(rules, ids, "owasp_llm_2026"),
            "owasp_agentic": _union(rules, ids, "owasp_agentic"),
            "mitre_atlas": _union(rules, ids, "mitre_atlas"),
            "nist_ai_rmf": _union(rules, ids, "nist_ai_rmf"),
            "iso_42001": _union(rules, ids, "iso_42001"),
            "eu_ai_act": EU_AI_ACT.get(c.id, ""),
        })
    return rows


def compliance_problems(controls=None, rules=None) -> list[str]:
    """C16 check: every control cites rule IDs that exist in the catalog and maps to at least one framework."""
    rules = rules or S.catalog_rules()
    problems = []
    for c in controls or S.CONTROLS:
        if c.id == "C16":
            continue
        if not c.rule_ids:
            problems.append(f"{c.id} {c.name}: no rule IDs")
        for rid in c.rule_ids:
            if rid not in rules:
                problems.append(f"{c.id} {c.name}: rule {rid} is not in rules/catalog.json")
    for row in compliance_rows(controls, rules):
        if row["control"] != "C16" and not (row["owasp_llm_2026"] or row["nist_ai_rmf"]):
            problems.append(f"{row['control']} {row['name']}: no framework mapping")
    return problems


def compliance_report_markdown(controls=None) -> str:
    lines = ["# Compliance mapping (generated; orientation, not certification; verify at source)", "",
             "| Control | Rules | OWASP LLM 2026 | MITRE ATLAS | NIST AI RMF | EU AI Act area |",
             "|---|---|---|---|---|---|"]
    for r in compliance_rows(controls):
        rules = ", ".join(r["rule_ids"]) or "(catalog mappings)"
        lines.append(f"| {r['control']} {r['name']} | {rules} | {'; '.join(r['owasp_llm_2026']) or '-'} | "
                     f"{'; '.join(r['mitre_atlas']) or '-'} | {', '.join(r['nist_ai_rmf']) or '-'} | {r['eu_ai_act']} |")
    return "\n".join(lines) + "\n"
