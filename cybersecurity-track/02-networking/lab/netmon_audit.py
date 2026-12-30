"""Network monitoring config auditor: SNMP, syslog, NTP and flow export (NetFlow / IPFIX / sFlow).

Input is a vendor-neutral JSON description of one device (see fixtures/netmon_*.json). This is the
shape you get if you ask an AI tool or a script to "export the monitoring settings of every switch";
the auditor is how you check that export instead of trusting a summary.

    .venv/Scripts/python cybersecurity-track/02-networking/lab/netmon_audit.py lab/fixtures/netmon_weak.json

Also: syslog PRI decoding (facility * 8 + severity) and the "is this event forwarded?" check.
Standard library only. Fake devices, documentation IP ranges only.
"""

import json
import sys
from dataclasses import dataclass
from pathlib import Path

__all__ = ["Finding", "SEVERITY_NAMES", "decode_pri", "encode_pri", "parse_syslog_pri",
           "is_forwarded", "audit", "audit_file", "summary"]

# Syslog severities (RFC 5424): lower number = more severe.
SEVERITY_NAMES = ["emergency", "alert", "critical", "error", "warning", "notice",
                  "informational", "debug"]

DEFAULT_COMMUNITIES = {"public", "private", "community", "snmp", "cisco", "admin", "manager"}
WEAK_AUTH = {"MD5", "SHA", "SHA1", "SHA-1"}     # HMAC-MD5 / HMAC-SHA-1: prefer SHA-2 family
WEAK_PRIV = {"DES", "3DES"}
MIN_REMOTE_LEVEL = 5      # notice: logins, config changes and interface up/down usually live at 5-6
MAX_SAMPLING = 1000       # 1 in N packets; sparser sampling misses small flows such as beacons
MAX_ACTIVE_TIMEOUT_S = 300


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str      # critical | high | medium | low
    area: str          # snmp | syslog | ntp | flow
    message: str
    fix: str


def decode_pri(pri: int) -> tuple:
    """<PRI> -> (facility, severity). PRI = facility * 8 + severity."""
    if not 0 <= pri <= 191:
        raise ValueError("PRI must be 0..191")
    return divmod(pri, 8)


def encode_pri(facility: int, severity: int) -> int:
    if not (0 <= facility <= 23 and 0 <= severity <= 7):
        raise ValueError("facility 0..23, severity 0..7")
    return facility * 8 + severity


def parse_syslog_pri(line: str) -> dict:
    """Read the <PRI> at the start of a syslog line and name the severity."""
    if not line.startswith("<") or ">" not in line[:5]:
        raise ValueError("no <PRI> at the start of the line")
    pri = int(line[1:line.index(">")])
    facility, severity = decode_pri(pri)
    return {"pri": pri, "facility": facility, "severity": severity,
            "severity_name": SEVERITY_NAMES[severity], "message": line[line.index(">") + 1:]}


def is_forwarded(event_severity: int, configured_level: int) -> bool:
    """A device configured at level N sends severities 0..N. Level 4 (warning) drops notices (5)."""
    return event_severity <= configured_level


def _snmp(cfg: dict) -> list:
    out = []
    snmp = cfg.get("snmp") or {}
    versions = {v.lower() for v in snmp.get("versions", [])}
    if versions & {"v1", "v2c"}:
        out.append(Finding("snmp_v1_v2c", "high", "snmp",
                           f"SNMP {', '.join(sorted(versions & {'v1', 'v2c'}))} enabled: community strings cross the network in clear text",
                           "Disable v1/v2c; use SNMPv3 with authPriv"))
        for c in snmp.get("communities", []):
            name = c.get("name", "")
            if name.lower() in DEFAULT_COMMUNITIES:
                out.append(Finding("snmp_default_community", "critical", "snmp",
                                   f"default community string '{name}' in use",
                                   "Remove it; move to SNMPv3 users"))
            if c.get("access", "ro").lower() == "rw":
                out.append(Finding("snmp_rw_community", "high", "snmp",
                                   f"read-write community '{name}' lets anyone who sniffs it change the config",
                                   "Remove RW access; make changes through SSH/API with named accounts"))
            if not c.get("acl"):
                out.append(Finding("snmp_no_acl", "medium", "snmp",
                                   f"community '{name}' accepts requests from any source",
                                   "Allow only the monitoring server(s) and use the management VLAN"))
    for u in snmp.get("v3_users", []):
        level = u.get("level", "")
        if level != "authPriv":
            out.append(Finding("snmpv3_level", "high" if level == "noAuthNoPriv" else "medium", "snmp",
                               f"SNMPv3 user '{u.get('user')}' uses {level or 'no level'}",
                               "Use authPriv (authentication and encryption)"))
        if str(u.get("auth", "")).upper() in WEAK_AUTH:
            out.append(Finding("snmpv3_weak_auth", "medium", "snmp",
                               f"SNMPv3 user '{u.get('user')}' authenticates with {u.get('auth')}",
                               "Use an SHA-2 HMAC (e.g. SHA-256) if the device supports it"))
        if str(u.get("priv", "")).upper() in WEAK_PRIV:
            out.append(Finding("snmpv3_weak_priv", "medium", "snmp",
                               f"SNMPv3 user '{u.get('user')}' encrypts with {u.get('priv')}",
                               "Use AES (128 or larger)"))
    if snmp and not snmp.get("trap_targets"):
        out.append(Finding("snmp_no_traps", "low", "snmp", "no trap/inform receiver configured",
                           "Send traps or informs to the NMS so link-down and auth-failure events are seen"))
    return out


def _syslog(cfg: dict) -> list:
    out = []
    sl = cfg.get("syslog") or {}
    servers = sl.get("servers", [])
    if not servers:
        return [Finding("syslog_no_remote", "high", "syslog",
                        "logs stay on the device only: lost on reboot and invisible to the SIEM",
                        "Send to at least one (better two) central collectors")]
    level = sl.get("level", 6)
    if level < MIN_REMOTE_LEVEL:
        out.append(Finding("syslog_level_too_low", "medium", "syslog",
                           f"remote level {level} ({SEVERITY_NAMES[level]}) drops notice and informational "
                           "events such as logins and config changes",
                           f"Set the remote level to at least {MIN_REMOTE_LEVEL} ({SEVERITY_NAMES[MIN_REMOTE_LEVEL]})"))
    if level == 7:
        out.append(Finding("syslog_debug_remote", "low", "syslog",
                           "debug level sent to the collector: noise, cost and CPU load",
                           "Use debug only for a short troubleshooting window"))
    if all(s.get("transport", "udp").lower() == "udp" for s in servers):
        out.append(Finding("syslog_udp_only", "low", "syslog",
                           "UDP syslog only: no delivery guarantee, no encryption, spoofable",
                           "Use TLS (RFC 5425, port 6514) or a local relay; at least restrict who can send"))
    if len(servers) < 2:
        out.append(Finding("syslog_single_collector", "low", "syslog",
                           "one collector: a single point of failure for your evidence",
                           "Add a second collector or a relay with buffering"))
    return out


def _ntp(cfg: dict) -> list:
    ntp = cfg.get("ntp") or {}
    if not ntp.get("servers"):
        return [Finding("ntp_missing", "medium", "ntp",
                        "no NTP: timestamps drift and cannot be correlated with other logs",
                        "Configure two or more internal NTP sources")]
    if not ntp.get("auth"):
        return [Finding("ntp_no_auth", "low", "ntp", "NTP without authentication can be spoofed",
                        "Enable NTP authentication (or NTS where supported)")]
    return []


def _flow(cfg: dict) -> list:
    out = []
    fl = cfg.get("flow") or {}
    exporter = (fl.get("exporter") or "").lower()
    if not exporter:
        return [Finding("flow_missing", "medium", "flow",
                        "no flow export: you cannot answer 'who talked to whom, how much' after an incident",
                        "Export NetFlow v9 or IPFIX (or sFlow) to a collector")]
    if not fl.get("collector"):
        out.append(Finding("flow_no_collector", "medium", "flow", "flow exporter has no collector",
                           "Point it at the collector / SIEM ingestion"))
    if exporter == "netflow-v5":
        out.append(Finding("flow_v5", "low", "flow",
                           "NetFlow v5 is IPv4-only with fixed fields",
                           "Use NetFlow v9 or IPFIX (templates, IPv6, more fields)"))
    sampling = fl.get("sampling", 1)
    if sampling > MAX_SAMPLING:
        out.append(Finding("flow_sparse_sampling", "low", "flow",
                           f"sampling 1:{sampling} will miss small flows such as beacons",
                           f"Sample 1:{MAX_SAMPLING} or denser on security-relevant links"))
    if fl.get("active_timeout_s", 60) > MAX_ACTIVE_TIMEOUT_S:
        out.append(Finding("flow_long_active_timeout", "low", "flow",
                           f"active timeout {fl['active_timeout_s']} s: long connections appear very late",
                           "Use an active timeout of 60 s (common default) to 300 s"))
    return out


_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def audit(cfg: dict) -> list:
    findings = _snmp(cfg) + _syslog(cfg) + _ntp(cfg) + _flow(cfg)
    return sorted(findings, key=lambda f: (_ORDER[f.severity], f.area, f.rule))


def audit_file(path) -> list:
    return audit(json.loads(Path(path).read_text(encoding="utf-8")))


def summary(findings) -> dict:
    out = {k: 0 for k in _ORDER}
    for f in findings:
        out[f.severity] += 1
    return out


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    worst = 0
    for p in argv:
        cfg = json.loads(Path(p).read_text(encoding="utf-8"))
        findings = audit(cfg)
        print(f"{cfg.get('device', p)}: {summary(findings)}")
        for f in findings:
            print(f"  {f.severity:<8} {f.rule:<24} {f.message}")
        if any(f.severity in ("critical", "high") for f in findings):
            worst = 1
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
