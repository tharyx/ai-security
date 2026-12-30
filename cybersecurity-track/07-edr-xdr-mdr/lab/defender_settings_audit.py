"""Offline auditor for a JSON export of Microsoft Defender XDR / Defender for Endpoint settings.

The JSON shape is OUR OWN teaching format (see defender_settings_vulnerable.json). Microsoft
has no single "export all settings" file: in real life you would build this from several
places (portal screenshots, Graph / Defender APIs, Intune or Terraform state). The point of
the lab is the review logic, not the export.

What it does:
  1. audit(settings)            -> list[Finding], one per risky setting.
  2. new_findings(before, after) -> findings that a change introduced (review an AI-made or
                                   pipeline-made change before you approve it).
  3. report(findings)           -> text report, worst first.

Facts used by the checks were read on Microsoft Learn on 2026-12-30 (pages updated
2026-12-05 to 2026-12-14). Rule names, modes and limits change: re-check before you rely on
them. Our own policy choices (for example "an Allow indicator needs an expiry") are marked
POLICY in the check text.

Standard library only. Does not import sibling files. Fake data only.
"""

import copy
import ipaddress
import json
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

# ---------- facts from Microsoft Learn (checked 2026-12-30) --------------------------------

# ASR rule modes used by Intune custom profiles, the Policy CSP, Group Policy and PowerShell.
ASR_MODES = {0: "Off", 1: "Block", 2: "Audit", 5: "Not configured", 6: "Warn"}

# Public rule GUIDs from the ASR rules reference page. Our JSON uses the short names on the
# left so the fixtures stay readable.
ASR_RULES = {
    "vulnerable_signed_drivers": "56a863a9-875e-4185-98a7-b882c64b5ce5",  # leak-scan: ignore (public Microsoft ASR rule GUID)
    "lsass_credential_theft": "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",  # leak-scan: ignore (public Microsoft ASR rule GUID)
    "wmi_event_persistence": "e6db77e5-3df2-4cf1-b95a-636979351e5b",  # leak-scan: ignore (public Microsoft ASR rule GUID)
    "office_child_processes": "d4f940ab-401b-4efc-aadc-ad5f3c50688a",  # leak-scan: ignore (public Microsoft ASR rule GUID)
    "office_code_injection": "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",  # leak-scan: ignore (public Microsoft ASR rule GUID)
    "email_executable_content": "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",  # leak-scan: ignore (public Microsoft ASR rule GUID)
    "obfuscated_scripts": "5beb7efe-fd9a-4556-801d-275e5ffc04cc",  # leak-scan: ignore (public Microsoft ASR rule GUID)
    "psexec_wmi_process_creation": "d1e49aac-8f56-4280-b9ba-993a6d77406c",  # leak-scan: ignore (public Microsoft ASR rule GUID)
    "advanced_ransomware_protection": "c1db55ab-c21a-4637-bb3f-a12568109d35",  # leak-scan: ignore (public Microsoft ASR rule GUID)
}
# Microsoft calls these three "standard protection" rules.
STANDARD_PROTECTION = ("vulnerable_signed_drivers", "lsass_credential_theft", "wmi_event_persistence")
# The reference page says these two rules do not support Warn mode.
NO_WARN_MODE = ("lsass_credential_theft", "office_code_injection")

INDICATOR_LIMIT = 15_000          # indicators per tenant; increases are not supported
INDICATOR_ACTIONS = {
    "file_sha256": {"allow", "audit", "warn", "block_execution", "block_and_remediate"},
    "ip": {"allow", "audit", "warn", "block_execution"},
    "domain": {"allow", "audit", "warn", "block_execution"},
    "url": {"allow", "audit", "warn", "block_execution"},
    "certificate": {"allow", "block_and_remediate"},
}
NETWORK_TYPES = {"ip", "domain", "url"}

REMEDIATION_LEVELS = {
    "No automated response",
    "Semi - Approval required for all folders",
    "Semi - Approval required for non-temporary folders",
    "Semi - Approval required for system folders",
    "Full remediation",
}

CDC_TABLES = {"DeviceCustomProcessEvents", "DeviceCustomImageLoadEvents", "DeviceCustomFileEvents",
              "DeviceCustomNetworkEvents", "DeviceCustomScriptEvents"}

INCIDENT_CLASSIFICATIONS = {"True positive", "Informational, expected activity", "False positive"}

# ---------- our own policy thresholds (POLICY, not Microsoft rules) ------------------------

MAX_AUDIT_DAYS = 30                 # an ASR rule should not sit in Audit longer than this
INDICATOR_HEADROOM = 0.9            # warn at 90% of the tenant indicator limit
UNASSIGNED_HIGH_HOURS = 4           # an unassigned High incident older than this is a finding
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Finding:
    check_id: str
    severity: str          # critical | high | medium | low | info
    target: str            # which rule, group, feature or indicator
    message: str
    fix: str

    def key(self):
        return (self.check_id, self.target)


# ---------- helpers ------------------------------------------------------------------------

def _d(value):
    return date.fromisoformat(value) if value else None


def _external(address, org_domains):
    domain = address.rsplit("@", 1)[-1].lower()
    return not any(domain == d or domain.endswith("." + d) for d in org_domains)


# ---------- checks -------------------------------------------------------------------------

def check_notifications(s):
    out = []
    notif = s.get("email_notifications", {})
    org = [d.lower() for d in s.get("org_email_domains", [])]
    groups = {g["name"] for g in s.get("device_groups", [])} | {"All"}

    incident_rules = [r for r in notif.get("incidents", []) if r.get("enabled")]
    if not any("high" in [x.lower() for x in r.get("severities", [])] for r in incident_rules):
        out.append(Finding("NOTIF-001", "high", "incident notifications",
                           "No enabled incident email rule covers High severity.",
                           "Settings > Microsoft Defender XDR > Email notifications > Incidents: "
                           "add a rule for High (and Medium) with an on-call distribution list."))

    for kind in ("incidents", "actions", "threat_analytics"):
        for r in notif.get(kind, []):
            for rcpt in r.get("recipients", []):
                if _external(rcpt, org):
                    out.append(Finding("NOTIF-002", "high", f"{kind}:{r['name']}",
                                       f"Recipient {rcpt} is outside the organisation's mail domains. "
                                       "These mails carry incident names, severities and hosts.",
                                       "Send to an internal distribution list; give an MDR its own "
                                       "portal access instead of forwarded mail."))
            for g in r.get("device_groups", []):
                if g not in groups:
                    out.append(Finding("NOTIF-003", "medium", f"{kind}:{r['name']}",
                                       f"Rule is scoped to device group '{g}', which does not exist. "
                                       "Deleting a device group removes it from notification rules "
                                       "(and deletes a rule whose only group it was).",
                                       "Re-scope the rule and send a test email."))

    action_rules = [r for r in notif.get("actions", []) if r.get("enabled")]
    if not any("failed" in [x.lower() for x in r.get("statuses", [])] for r in action_rules):
        out.append(Finding("NOTIF-004", "medium", "action notifications",
                           "No enabled response-action rule mails on FAILED actions. A failed "
                           "isolation looks like a contained host.",
                           "Email notifications > Actions: add a rule for status Failed, "
                           "manual and automated sources."))
    return out


def check_advanced_features(s):
    out = []
    f = s.get("advanced_features", {})
    if not f.get("tamper_protection"):
        out.append(Finding("FEAT-001", "critical", "tamper_protection",
                           "Tamper protection is off: an attacker with admin rights can switch "
                           "Defender Antivirus settings off.",
                           "Settings > Endpoints > Advanced features: turn Tamper protection on."))
    if f.get("live_response_unsigned_scripts"):
        out.append(Finding("FEAT-002", "high", "live_response_unsigned_scripts",
                           "Unsigned script execution in live response is on. Anyone with "
                           "advanced live response rights can run any script as SYSTEM.",
                           "Turn it off and sign the scripts you upload to the library."))
    if not f.get("edr_block_mode"):
        out.append(Finding("FEAT-003", "medium", "edr_block_mode",
                           "EDR in block mode is off: if Defender Antivirus runs in passive mode, "
                           "post-breach detections are not blocked.",
                           "Turn on EDR in block mode (Advanced features)."))
    if f.get("custom_network_indicators") is False and _has_network_block(s):
        out.append(Finding("FEAT-004", "high", "custom_network_indicators",
                           "IP/URL/domain block indicators exist but 'Custom network indicators' "
                           "is off, so they are not enforced.",
                           "Turn on Custom network indicators (Advanced features)."))
    if _has_network_block(s) and s.get("network_protection_mode") != "block":
        out.append(Finding("FEAT-005", "high", "network_protection_mode",
                           "Network protection is not in block mode, so network indicators do "
                           "not block in non-Microsoft browsers and other processes.",
                           "Set network protection to block mode (Intune / Defender policy)."))
    if f.get("restrict_correlation_to_device_groups"):
        out.append(Finding("FEAT-006", "low", "restrict_correlation_to_device_groups",
                           "Correlation is restricted to scoped device groups: one attack across "
                           "groups becomes several incidents for the global SOC.",
                           "Turn it on only if a local SOC really needs it, and document why."))
    return out


def _has_network_block(s):
    return any(i["type"] in NETWORK_TYPES and i["action"] in ("block_execution", "warn")
               for i in s.get("indicators", []))


def check_indicators(s):
    out = []
    today = _d(s["exported_on"])
    indicators = s.get("indicators", [])
    for i in indicators:
        target = f"{i['type']}:{i['value']}"
        allowed = INDICATOR_ACTIONS.get(i["type"], set())
        if i["action"] not in allowed:
            out.append(Finding("IND-001", "medium", target,
                               f"Action '{i['action']}' is not available for {i['type']} indicators.",
                               f"Use one of: {', '.join(sorted(allowed))}."))
        if i["action"] == "allow" and not i.get("expires"):
            out.append(Finding("IND-002", "high", target,
                               "Allow indicator with no expiry (POLICY: every allow expires).",
                               "Set an expiry and a review owner; prefer a narrow per-rule "
                               "exclusion over a tenant-wide allow."))
        if i["action"] == "allow" and i["type"] == "certificate":
            out.append(Finding("IND-003", "high", target,
                               "Certificate allow: every file signed with this certificate runs.",
                               "Allow single file hashes, or scope the certificate allow to a "
                               "small device group with an expiry."))
        exp = _d(i.get("expires"))
        if exp and exp < today:
            out.append(Finding("IND-004", "low", target,
                               f"Indicator expired on {exp.isoformat()} but is still in the list.",
                               "Remove it: expired entries still count towards the limit."))
        if i["type"] == "ip":
            ip = ipaddress.ip_address(i["value"])
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                out.append(Finding("IND-005", "low", target,
                                   "Indicator for a loopback / link-local / unspecified address "
                                   "(only external IPs can be indicators).",
                                   "Delete it and block the traffic another way."))

    by_value = {}
    for i in indicators:
        by_value.setdefault((i["type"], i["value"].lower()), set()).add(i["action"])
    for (typ, val), actions in sorted(by_value.items()):
        if "allow" in actions and actions & {"warn", "block_execution", "block_and_remediate"}:
            out.append(Finding("IND-006", "high", f"{typ}:{val}",
                               f"Conflicting indicators {sorted(actions)}. For IP/URL/domain "
                               "indicators Allow wins over Warn and Block, so the block does nothing.",
                               "Delete the allow (or the block) so one decision remains."))

    total = s.get("indicator_count_total", len(indicators))
    if total >= INDICATOR_LIMIT * INDICATOR_HEADROOM:
        out.append(Finding("IND-007", "medium", "indicator list",
                           f"{total} indicators: near the tenant limit of {INDICATOR_LIMIT} "
                           "(increases are not supported).",
                           "Remove expired and duplicate entries; move bulk feeds to Sentinel TI."))
    return out


def check_alert_tuning(s):
    out = []
    for r in s.get("alert_tuning", []):
        if not r.get("enabled"):
            continue
        target = f"tuning:{r['name']}"
        conds = r.get("conditions", [])
        broad = not conds or all(str(c.get("value", "")).strip() in ("", "*") for c in conds)
        if broad and r.get("action") in ("hide", "resolve"):
            out.append(Finding("TUNE-001", "critical", target,
                               f"Rule {r['action']}s alerts with no real condition (empty or '*').",
                               "Add exact conditions (full path, signer, command line, device "
                               "group). Wildcards only as prefix* or *suffix."))
        if "all" in [x.lower() for x in r.get("service_sources", [])] and r.get("action") == "resolve":
            out.append(Finding("TUNE-002", "high", target,
                               "Resolve action over a whole service source: it also resolves "
                               "custom detection alerts from that source.",
                               "Pick the detection sources the noise really comes from."))
        if not r.get("comment") or not r.get("review_by"):
            out.append(Finding("TUNE-003", "low", target,
                               "No comment or review date (POLICY: every tuning rule has an owner "
                               "reason and a review date).",
                               "Add a comment with ticket number and a review date."))
        elif _d(r["review_by"]) < _d(s["exported_on"]):
            out.append(Finding("TUNE-004", "medium", target,
                               f"Review date {r['review_by']} has passed.",
                               "Re-check the rule: is the business reason still true?"))
    return out


def check_asr(s):
    out = []
    today = _d(s["exported_on"])
    rules = s.get("asr", {}).get("rules", {})
    for name, cfg in sorted(rules.items()):
        mode = cfg.get("mode", 5)
        if name not in ASR_RULES:
            out.append(Finding("ASR-000", "low", name, "Unknown ASR rule name in the export.",
                               "Check the name against the ASR rules reference."))
            continue
        if mode not in ASR_MODES:
            out.append(Finding("ASR-001", "medium", name, f"Mode value {mode} is not a valid ASR mode.",
                               "Valid values: 0 Off, 1 Block, 2 Audit, 5 Not configured, 6 Warn."))
            continue
        if mode == 6 and name in NO_WARN_MODE:
            out.append(Finding("ASR-002", "high", name,
                               "Warn mode is set on a rule that does not support Warn.",
                               "Use Block (1), after an Audit (2) period if needed."))
        if mode == 2 and cfg.get("audit_since"):
            days = (today - _d(cfg["audit_since"])).days
            if days > MAX_AUDIT_DAYS:
                out.append(Finding("ASR-003", "medium", name,
                                   f"In Audit for {days} days (POLICY: max {MAX_AUDIT_DAYS}). "
                                   "Audit blocks nothing.",
                                   "Read the ASR report, add narrow exclusions, move to Block."))
    for name in STANDARD_PROTECTION:
        mode = rules.get(name, {}).get("mode", 5)
        if mode not in (1, 6):
            out.append(Finding("ASR-004", "high", name,
                               f"Standard protection rule is {ASR_MODES.get(mode, mode)}, not Block.",
                               "Microsoft says standard protection rules can usually go straight "
                               "to Block (test the WMI rule first if you use Configuration Manager)."))
    for exc in s.get("asr", {}).get("global_exclusions", []):
        leaf = exc.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]
        if "*" in exc or "." not in leaf:
            out.append(Finding("ASR-005", "high", f"exclusion:{exc}",
                               "Global ASR exclusion of a folder or wildcard: files there run with "
                               "no ASR event at all.",
                               "Use a per-rule exclusion for one signed file."))
    return out


def check_device_groups(s):
    out = []
    for g in s.get("device_groups", []):
        target = f"group:{g['name']}"
        if g.get("remediation_level") not in REMEDIATION_LEVELS:
            out.append(Finding("DG-001", "low", target,
                               f"Unknown remediation level '{g.get('remediation_level')}'.",
                               "Use a current level name from the device groups page."))
        if g.get("remediation_level") == "No automated response":
            out.append(Finding("DG-002", "high", target,
                               "No automated response: AIR does not remediate and attack "
                               "disruption cannot contain these devices automatically.",
                               "Use a Semi level for fragile servers instead of switching off."))
        if not g.get("user_groups"):
            out.append(Finding("DG-003", "medium", target,
                               "No Microsoft Entra user group assigned: the device group is "
                               "accessible to all users with portal access.",
                               "Assign the user groups (with RBAC roles) that should see it."))
    ranks = [g.get("rank") for g in s.get("device_groups", [])]
    if len(ranks) != len(set(ranks)):
        out.append(Finding("DG-004", "low", "device group ranks",
                           "Two groups share a rank; a device joins only the highest-ranked match.",
                           "Give every group a unique rank and check where key servers land."))
    return out


def check_custom_data_collection(s):
    out = []
    for r in s.get("custom_data_collection", []):
        target = f"cdc:{r['name']}"
        if r.get("table") not in CDC_TABLES:
            out.append(Finding("CDC-001", "medium", target,
                               f"Table '{r.get('table')}' is not a custom data collection table.",
                               f"Use one of: {', '.join(sorted(CDC_TABLES))}."))
        scope = r.get("scope", {})
        if scope.get("type") == "manual_tag":
            out.append(Finding("CDC-002", "medium", target,
                               "Scoped by a manual tag: custom data collection supports dynamic "
                               "tags only, so the rule will not target devices as expected.",
                               "Create a dynamic tag in Asset Rule Management and run it once."))
        conds = r.get("conditions", [])
        always_true = not conds or all(c.get("op") == "not_equals" and c.get("value") in ("", 0, "0")
                                       for c in conds)
        if always_true and scope.get("type") == "all":
            out.append(Finding("CDC-003", "high", target,
                               "Collects every event on all devices: large Sentinel ingestion cost, "
                               "and each rule stops at 75,000 events per device per 24 hours.",
                               "Pilot on 5-10 devices with a dynamic tag and real filters."))
    return out


def check_incidents(s):
    out = []
    now = _d(s["exported_on"])
    for inc in s.get("incidents", []):
        target = f"incident:{inc['id']}"
        if inc.get("status") == "Resolved":
            if inc.get("classification") not in INCIDENT_CLASSIFICATIONS:
                out.append(Finding("INC-001", "medium", target,
                                   "Resolved with classification 'Not set': metrics and tuning "
                                   "lose this outcome.",
                                   "Set True positive / Informational, expected activity / "
                                   "False positive, with the determination."))
            if not (inc.get("resolution_note") or "").strip():
                out.append(Finding("INC-002", "low", target, "Resolved without a resolution note.",
                                   "Write why it is resolved (fact, decision, evidence link)."))
        elif inc.get("severity", "").lower() == "high" and not inc.get("assigned_to"):
            age_h = (now - _d(inc["created"])).days * 24
            if age_h >= UNASSIGNED_HIGH_HOURS:
                out.append(Finding("INC-003", "high", target,
                                   f"High incident unassigned for about {age_h} hours.",
                                   "Assign an owner (automation rule or on-call), then triage."))
    return out


CHECKS = (check_notifications, check_advanced_features, check_indicators, check_alert_tuning,
          check_asr, check_device_groups, check_custom_data_collection, check_incidents)


def audit(settings):
    findings = []
    for check in CHECKS:
        findings.extend(check(settings))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.check_id, f.target))


def new_findings(before, after):
    """Findings present after a change that were not there before (review a proposed change)."""
    old = {f.key() for f in audit(before)}
    return [f for f in audit(after) if f.key() not in old]


def report(findings, title="Defender settings audit"):
    lines = [title, "=" * len(title)]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines)
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append(", ".join(f"{k}: {counts[k]}" for k in SEVERITY_ORDER if k in counts))
    for f in findings:
        lines.append(f"[{f.severity.upper():8}] {f.check_id:9} {f.target}")
        lines.append(f"           {f.message}")
    return "\n".join(lines)


def proposed_change(settings):
    """A FAKE change an AI triage skill might open as a pull request to 'stop the noise'."""
    after = copy.deepcopy(settings)
    after["indicators"].append({
        "id": "IOC-99", "type": "domain", "value": "bad-updates.example", "action": "allow",
        "expires": None, "scope": ["All"], "description": "user cannot reach update site",
        "created_by": "ai-triage-bot@contoso.example"})
    after["alert_tuning"].append({
        "name": "Auto-close repeated phishing alerts", "enabled": True, "service_sources": ["all"],
        "conditions": [{"field": "Alert:Title", "op": "equals", "value": "*"}],
        "action": "resolve", "comment": "Too many alerts", "review_by": None})
    return after


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv):
    here = Path(__file__).resolve().parent
    vulnerable = load(here / "defender_settings_vulnerable.json")
    hardened = load(here / "defender_settings_hardened.json")
    if len(argv) > 1 and argv[1] == "diff":
        after = proposed_change(hardened)
        print(report(new_findings(hardened, after), "Findings the proposed change would add"))
        return 0
    for name, data in (("vulnerable", vulnerable), ("hardened", hardened)):
        findings = audit(data)
        print(report(findings, f"Defender settings audit: {name} fixture"))
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
