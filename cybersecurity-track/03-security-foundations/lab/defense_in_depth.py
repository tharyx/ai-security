"""Defense in depth: test 40 controls in 5 layers, then walk an attack chain through them.

The estate (``samples/estate.json``) is a FAKE small company: data stores, apps,
endpoints, network segments, identities, backups, the date each control was last
tested, and which management plane each control depends on.

Three ideas, one per part of the lab:

1. **Control testing.** Each of the 40 controls has a config check. A control that
   is configured but whose last test is stale (older than its test interval) or
   failed is only PARTIAL: "configured" is not "proven" (control drift).
2. **Layer scorecard.** Each layer answers its defense-check question with
   yes / partial / no, plus the evidence.
3. **Attack chain.** A phishing-to-ransomware chain is walked step by step. A step is
   blocked only by a control that is PASS (proven). Removing one layer should still
   leave the chain stopped. Controls that share one dependency fail together, so
   five layers on paper can be one layer in practice.

Everything is offline and synthetic.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
ESTATE_PATH = HERE / "samples" / "estate.json"

PASS, PARTIAL, FAIL = "PASS", "PARTIAL", "FAIL"

LAYERS = {
    "data": ("Data security", "Can data remain secure and recoverable?"),
    "application": ("Application security", "Can software resist exploitation?"),
    "endpoint": ("Endpoint security", "Can malicious execution be restricted?"),
    "network": ("Network security", "Can malicious traffic and movement be limited?"),
    "people": ("People and access", "Can unauthorized access be prevented?"),
}

DEFAULT_TEST_INTERVAL_DAYS = 90
TEST_INTERVAL_DAYS = {"P7": 180}  # physical access reviews: twice a year in this estate

ADMIN_PORTS = {22, 3389, 1521, 1433, 3306, 5432, 5985, 5986, 445}


def load_estate(path: Path | str = ESTATE_PATH) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _days(estate: dict, iso: str) -> int:
    return (date.fromisoformat(estate["as_of"]) - date.fromisoformat(iso)).days


# ---------------------------------------------------------------------------
# The 40 config checks. Each returns (status, evidence).
# ---------------------------------------------------------------------------

Check = Callable[[dict], tuple[str, str]]


def _all(items, pred) -> list:
    """Return the items that FAIL the predicate."""
    return [i for i in items if not pred(i)]


# ----- Layer 1: data -----

def d1_access(e):
    bad = []
    for s in e["data"]["stores"]:
        if s["public_access"] or s["grants_to_public"]:
            bad.append(f"{s['name']} public")
        elif _days(e, s["access_review"]) > 90:
            bad.append(f"{s['name']} review {_days(e, s['access_review'])}d old")
    return (FAIL, "; ".join(bad)) if bad else (PASS, "no public access; access reviews < 90 days")


def d2_encryption(e):
    bad = [s["name"] for s in e["data"]["stores"] if not (s["encrypted_at_rest"] and s.get("key_id"))]
    return (FAIL, f"unencrypted: {', '.join(bad)}") if bad else (PASS, "all stores encrypted at rest")


def d3_keys(e):
    bad = []
    for k in e["data"]["keys"]:
        if k["rotation_days"] > 365:
            bad.append(f"{k['id']} rotation {k['rotation_days']}d")
        if set(k["key_admins"]) & set(k["key_users"]):
            bad.append(f"{k['id']} admins are also users")
        if not k["deletion_protection"]:
            bad.append(f"{k['id']} no deletion protection")
    return (FAIL, "; ".join(bad)) if bad else (PASS, "rotation <= 365d, admins != users, deletion protected")


def d4_masking(e):
    stores = {s["name"]: s for s in e["data"]["stores"]}
    bad = []
    for s in e["data"]["stores"]:
        if s["env"] != "nonprod" or "copied_from" not in s:
            continue
        missing = sorted(set(stores[s["copied_from"]].get("pii_columns", [])) - set(s.get("masked_columns", [])))
        if missing:
            bad.append(f"{s['name']} unmasked PII: {', '.join(missing)}")
    return (FAIL, "; ".join(bad)) if bad else (PASS, "every non-prod copy masks all PII columns")


def d5_dlp(e):
    modes = e["data"]["dlp"]
    if all(v == "block" for v in modes.values()):
        return PASS, "email, endpoint and cloud apps in block mode"
    if all(v in ("block", "audit") for v in modes.values()):
        return PARTIAL, "some channels audit-only: " + ", ".join(k for k, v in modes.items() if v != "block")
    return FAIL, "channels off: " + ", ".join(k for k, v in modes.items() if v not in ("block", "audit"))


def d6_integrity(e):
    bad = [s["name"] for s in e["data"]["stores"] if s["env"] == "prod"
           and not (s.get("integrity", {}).get("block_checksums") and s.get("integrity", {}).get("tamper_evident_audit"))]
    return (FAIL, f"no integrity checks: {', '.join(bad)}") if bad else (PASS, "checksums and tamper-evident audit on prod stores")


def d7_immutable_backups(e):
    worst, notes = PASS, []
    for b in e["data"]["backups"]:
        if b["immutability"] == "none" or b["same_admins_as_prod"] or b["retention_days"] < 30:
            worst = FAIL
            notes.append(f"{b['name']}: lock={b['immutability']}, same admins={b['same_admins_as_prod']}, "
                         f"retention={b['retention_days']}d")
        elif b["immutability"] == "governance":
            worst = PARTIAL if worst == PASS else worst
            notes.append(f"{b['name']}: governance mode (privileged users can still delete)")
    if worst == PASS:
        return PASS, "compliance-mode lock, separate admins, retention >= 30d"
    return worst, "; ".join(notes)


def d8_recovery(e):
    bad = []
    for b in e["data"]["backups"]:
        age = _days(e, b["last_restore_test"])
        if age > 90:
            bad.append(f"{b['name']} last restore test {age}d ago")
        elif b["restore_test_result"] != "pass":
            bad.append(f"{b['name']} restore test failed")
        elif b["measured_restore_hours"] > b["rto_hours"]:
            bad.append(f"{b['name']} restore {b['measured_restore_hours']}h > RTO {b['rto_hours']}h")
        elif b["measured_data_loss_minutes"] > b["rpo_minutes"]:
            bad.append(f"{b['name']} data loss {b['measured_data_loss_minutes']}m > RPO {b['rpo_minutes']}m")
    return (FAIL, "; ".join(bad)) if bad else (PASS, "every backup restored < 90d ago, within RTO and RPO")


# ----- Layer 2: application -----

def _apps(e, pred, ok, why):
    bad = [a["name"] for a in e["apps"] if not pred(a)]
    return (FAIL, f"{why}: {', '.join(bad)}") if bad else (PASS, ok)


def a1_input(e):
    return _apps(e, lambda a: a["input_validation"] == "allowlist-schema", "schema/allowlist validation on every app", "no allowlist validation")


def a2_sql(e):
    return _apps(e, lambda a: a["sql"] == "parameterized", "all SQL parameterized", "string-built SQL")


def a3_authz(e):
    return _apps(e, lambda a: a["authz"]["object_level_checks"] and a["authz"]["default_deny"],
                 "object-level checks, default deny", "missing object-level authorization")


def a4_secrets(e):
    return _apps(e, lambda a: a["secrets"]["store"] in ("vault", "cloud-secret-manager") and a["secrets"]["hardcoded_found"] == 0,
                 "secrets in a vault, none hard-coded", "secrets not managed")


def a5_dependencies(e):
    off = [a["name"] for a in e["apps"] if not a["dependency_scan"]["enabled"]]
    if off:
        return FAIL, f"no dependency scanning: {', '.join(off)}"
    open_ = [f"{a['name']} ({a['dependency_scan']['open_critical']})" for a in e["apps"] if a["dependency_scan"]["open_critical"]]
    if open_:
        return PARTIAL, f"scanning on, open critical findings: {', '.join(open_)}"
    return PASS, "scanning with a pipeline gate, no open critical"


def a6_builds(e):
    return _apps(e, lambda a: a["build"]["signed"] and a["build"]["verify_at_deploy"],
                 "signed builds, signature verified at deploy", "unsigned or unverified builds")


def a7_isolation(e):
    return _apps(e, lambda a: not a["isolation"]["runs_as_root"] and a["isolation"]["read_only_fs"] and a["isolation"]["own_namespace"],
                 "non-root, read-only filesystem, own namespace", "weak isolation")


def a8_edge(e):
    return _apps(e, lambda a: a["edge"]["waf"] == "block" and a["edge"]["rate_limit"],
                 "WAF in block mode plus rate limiting", "WAF not blocking or no rate limit")


# ----- Layer 3: endpoint -----

def e1_secure_boot(e):
    ep = e["endpoints"]
    if ep["secure_boot_on"] == ep["fleet"] and ep["health_attestation_required"]:
        return PASS, f"Secure Boot on {ep['fleet']}/{ep['fleet']}, health attestation required"
    if ep["secure_boot_on"] >= 0.95 * ep["fleet"]:
        return PARTIAL, f"Secure Boot on {ep['secure_boot_on']}/{ep['fleet']}, attestation={ep['health_attestation_required']}"
    return FAIL, f"Secure Boot on only {ep['secure_boot_on']}/{ep['fleet']}"


def e2_patching(e):
    p, n = e["endpoints"]["patching"], e["endpoints"]["fleet"]
    if p["overdue_critical"] == 0:
        return PASS, f"no device past the {p['critical_sla_days']}-day critical SLA"
    if p["overdue_critical"] <= 0.05 * n:
        return PARTIAL, f"{p['overdue_critical']} devices past SLA"
    return FAIL, f"{p['overdue_critical']} devices past SLA"


def e3_allowlisting(e):
    ac = e["endpoints"]["app_control"]
    if ac["mode"] == "enforce":
        return PASS, f"{ac['tool']} enforced"
    return FAIL, f"{ac['tool']} in {ac['mode']} mode: it logs but does not block"


def e4_macros(e):
    m = e["endpoints"]["macros"]
    if m["block_from_internet"] and m["exceptions"] == 0:
        return PASS, "macros from the internet (Mark-of-the-Web) blocked, no exceptions"
    if m["block_from_internet"]:
        return PARTIAL, f"blocked, but {m['exceptions']} exception groups"
    return FAIL, "macros from the internet allowed"


REQUIRED_ASR = ("block_office_child_processes", "block_lsass_credential_stealing", "advanced_ransomware_protection")


def e5_edr(e):
    ep = e["endpoints"]
    edr = ep["edr"]
    if edr["onboarded"] == ep["fleet"] and edr["tamper_protection"] and edr["mode"] == "block":
        return PASS, f"EDR on {edr['onboarded']}/{ep['fleet']}, tamper protection, block mode"
    return FAIL, f"EDR on {edr['onboarded']}/{ep['fleet']}, tamper={edr['tamper_protection']}, mode={edr['mode']}"


def e6_exploit_asr(e):
    ep = e["endpoints"]
    weak = [r for r in REQUIRED_ASR if ep["asr_rules"].get(r) != "block"]
    if not weak and ep["exploit_protection_baseline"]:
        return PASS, "exploit protection baseline + 3 key ASR rules in block mode"
    if all(ep["asr_rules"].get(r) in ("block", "audit", "warn") for r in REQUIRED_ASR):
        return PARTIAL, f"not blocking: {', '.join(weak) or 'exploit protection baseline'}"
    return FAIL, f"ASR rules off: {', '.join(weak)}"


def e7_host_firewall(e):
    fw = e["endpoints"]["host_firewall"]
    if fw["all_profiles_on"] and fw["inbound_default"] == "block":
        return PASS, "on for all profiles, inbound default block"
    return FAIL, f"profiles on={fw['all_profiles_on']}, inbound default={fw['inbound_default']}"


def e8_usb(e):
    u = e["endpoints"]["usb"]
    if u["removable_storage"] == "block":
        return PASS, f"removable storage blocked ({u['exception_devices']} approved exception devices)"
    if u["removable_storage"] == "read_only":
        return PARTIAL, "read-only: stops copying data out, not malware coming in"
    return FAIL, f"removable storage: {u['removable_storage']}"


# ----- Layer 4: network -----

def n1_ingress(e):
    bad = [f"{x['name']}:{p}" for x in e["network"]["ingress"]["internet_exposed"] for p in x["ports"] if p in ADMIN_PORTS]
    return (FAIL, f"admin/DB ports open to the internet: {', '.join(bad)}") if bad else (PASS, "only 443 via the WAF is internet-facing")


def n2_microsegmentation(e):
    net = e["network"]
    bad = [f"{f['from']}->db-tier:{f['port']}" for f in net["allowed_flows"]
           if f["to"] == "db-tier" and f["from"] not in net["db_allowed_sources"]]
    bad += [f"{f['from']}->{f['to']}:{f['port']}" for f in net["allowed_flows"] if f["from"] == "any" or f["to"] == "any"]
    if bad:
        return FAIL, f"unexpected paths: {', '.join(bad)}"
    return PASS, f"db-tier reachable only from {', '.join(net['db_allowed_sources'])}"


def n3_dns(e):
    d = e["network"]["dns_filtering"]
    need = {"malware", "phishing", "newly_registered"}
    if not d["enabled"]:
        return FAIL, "DNS filtering off"
    if need <= set(d["categories"]) and d["direct_dns_blocked"]:
        return PASS, "malware, phishing, newly registered blocked; direct DNS to the internet blocked"
    return PARTIAL, f"categories={sorted(d['categories'])}, direct DNS blocked={d['direct_dns_blocked']}"


def n4_ids(e):
    i = e["network"]["ids_ips"]
    if i["mode"] == "prevent" and {"internet-edge", "east-west"} <= set(i["coverage"]):
        return PASS, "IPS in prevent mode at the edge and east-west"
    if i["mode"] in ("prevent", "detect"):
        return PARTIAL, f"mode={i['mode']}, coverage={i['coverage']}"
    return FAIL, "no IDS/IPS"


def n5_egress(e):
    eg = e["network"]["egress"]
    if eg["default"] == "deny":
        return PASS, "egress default deny, allow-list through the proxy"
    return FAIL, f"egress default {eg['default']} ({eg.get('note', '')})"


def n6_transport(e):
    t = e["network"]["transport"]
    if t["min_tls"] in ("1.2", "1.3") and not t["plaintext_listeners"]:
        return PASS, f"TLS {t['min_tls']}+ everywhere, no plaintext listeners"
    return FAIL, f"min TLS {t['min_tls']}, plaintext: {', '.join(t['plaintext_listeners'])}"


def n7_nac(e):
    n = e["network"]["nac"]
    if n["wired_8021x"] and n["wifi"].endswith("enterprise") and n["unknown_device_action"] == "quarantine":
        return PASS, "802.1X wired, enterprise Wi-Fi, unknown devices quarantined"
    return FAIL, f"wired 802.1X={n['wired_8021x']}, wifi={n['wifi']}, unknown={n['unknown_device_action']}"


def n8_flows(e):
    fl, segs = e["network"]["flow_logs"], set(e["network"]["segments"])
    missing = sorted(segs - set(fl["segments"]))
    if not missing and fl["to_siem"]:
        return PASS, "flow logs on every segment, sent to the SIEM"
    return FAIL, f"no flow logs for {', '.join(missing) or '-'}; to SIEM={fl['to_siem']}"


# ----- Layer 5: people and access -----

def p1_fido2(e):
    m = e["people"]["phishing_resistant_mfa"]
    if m["admins"] and m["all_users"]:
        return PASS, "FIDO2/passkeys required for admins and all users"
    if m["admins"]:
        return PARTIAL, "phishing-resistant MFA for admins only"
    return FAIL, "admins can sign in without phishing-resistant MFA"


def p2_least_privilege(e):
    lp = e["people"]["least_privilege"]
    if lp["users_with_local_admin"] == 0 and lp["overprivileged_service_accounts"] == 0:
        return PASS, "no local admin for users, no over-privileged service accounts"
    return FAIL, f"local admins={lp['users_with_local_admin']}, over-privileged service accounts={lp['overprivileged_service_accounts']}"


def p3_time_limited_admin(e):
    p = e["people"]
    standing = sorted(set(p["standing_admin_assignments"]) - set(p["breakglass_accounts"]))
    bad = []
    if standing:
        bad.append(f"standing admin: {', '.join(standing)}")
    if p["pim"]["max_activation_hours"] > 8:
        bad.append(f"max activation {p['pim']['max_activation_hours']}h > 8h")
    if not p["pim"]["mfa_on_activation"]:
        bad.append("no MFA on activation")
    return (FAIL, "; ".join(bad)) if bad else (PASS, f"only break-glass is standing; JIT max {p['pim']['max_activation_hours']}h with MFA")


def p4_revocation(e):
    bad = [l["user"] for l in e["people"]["leavers"]
           if not l["disabled"] or _days(e, l["left"]) - _days(e, l["disabled"]) > 1 or not l["sessions_revoked"]]
    return (FAIL, f"late or incomplete: {', '.join(bad)}") if bad else (PASS, "leavers disabled within 1 day, sessions revoked")


def p5_separate_admin(e):
    adm = e["people"]["admins"]
    shared = [a["person"] for a in adm if a["admin_account"] == a["daily_account"]]
    if shared:
        return FAIL, f"admin rights on daily account: {', '.join(shared)}"
    no_paw = [a["person"] for a in adm if not a["uses_paw"]]
    if no_paw:
        return PARTIAL, f"separate accounts, but no PAW for: {', '.join(no_paw)}"
    return PASS, "separate admin accounts used only from PAWs"


def p6_phishing(e):
    ph = e["people"]["phishing_program"]
    age = _days(e, ph["last_campaign"])
    if not (ph["agreed_with_hr_and_legal"] and ph["no_public_shaming"]):
        return FAIL, "programme rules not agreed with HR/legal"
    if age > 90:
        return FAIL, f"last campaign {age}d ago"
    if ph["report_rate"] >= ph["click_rate"]:
        return PASS, f"report rate {ph['report_rate']:.0%} >= click rate {ph['click_rate']:.0%}"
    return FAIL, f"report rate {ph['report_rate']:.0%} < click rate {ph['click_rate']:.0%}"


def p7_facility(e):
    f = e["people"]["facility"]
    if f["badge_access"] and f["server_room_restricted"] and f["visitors_logged"]:
        return PASS, "badges, restricted server room, visitor log"
    return FAIL, f"badge={f['badge_access']}, server room={f['server_room_restricted']}, visitors={f['visitors_logged']}"


def p8_sod(e):
    c = e["people"]["separation_of_duties_conflicts"]
    return (FAIL, f"conflicts: {'; '.join(c)}") if c else (PASS, "no toxic role combinations")


# ---------------------------------------------------------------------------
# Catalog
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Control:
    id: str
    layer: str
    name: str
    check: Check


CONTROLS: list[Control] = [
    Control("D1", "data", "Data access permissions", d1_access),
    Control("D2", "data", "Storage encryption", d2_encryption),
    Control("D3", "data", "Key management", d3_keys),
    Control("D4", "data", "Data masking", d4_masking),
    Control("D5", "data", "Data loss prevention", d5_dlp),
    Control("D6", "data", "Integrity verification", d6_integrity),
    Control("D7", "data", "Immutable backups", d7_immutable_backups),
    Control("D8", "data", "Recovery validation", d8_recovery),
    Control("A1", "application", "Input validation", a1_input),
    Control("A2", "application", "Parameterized queries", a2_sql),
    Control("A3", "application", "API authorization", a3_authz),
    Control("A4", "application", "Secrets management", a4_secrets),
    Control("A5", "application", "Dependency scanning", a5_dependencies),
    Control("A6", "application", "Verified software builds", a6_builds),
    Control("A7", "application", "Workload isolation", a7_isolation),
    Control("A8", "application", "WAF and rate limiting (added)", a8_edge),
    Control("E1", "endpoint", "Secure boot", e1_secure_boot),
    Control("E2", "endpoint", "OS patching", e2_patching),
    Control("E3", "endpoint", "Application allowlisting", e3_allowlisting),
    Control("E4", "endpoint", "Macro restrictions", e4_macros),
    Control("E5", "endpoint", "EDR", e5_edr),
    Control("E6", "endpoint", "Exploit protection and ASR", e6_exploit_asr),
    Control("E7", "endpoint", "Host firewall", e7_host_firewall),
    Control("E8", "endpoint", "USB device control", e8_usb),
    Control("N1", "network", "Ingress filtering", n1_ingress),
    Control("N2", "network", "Microsegmentation", n2_microsegmentation),
    Control("N3", "network", "DNS filtering", n3_dns),
    Control("N4", "network", "Network IDS/IPS", n4_ids),
    Control("N5", "network", "Egress filtering", n5_egress),
    Control("N6", "network", "Encrypted transport", n6_transport),
    Control("N7", "network", "Network access control", n7_nac),
    Control("N8", "network", "Flow monitoring", n8_flows),
    Control("P1", "people", "FIDO2 authentication", p1_fido2),
    Control("P2", "people", "Least privilege", p2_least_privilege),
    Control("P3", "people", "Time-limited admin access", p3_time_limited_admin),
    Control("P4", "people", "Account revocation", p4_revocation),
    Control("P5", "people", "Separate admin accounts", p5_separate_admin),
    Control("P6", "people", "Phishing exercises", p6_phishing),
    Control("P7", "people", "Facility access controls", p7_facility),
    Control("P8", "people", "Separation of duties", p8_sod),
]
BY_ID = {c.id: c for c in CONTROLS}


@dataclass(frozen=True)
class Result:
    id: str
    layer: str
    name: str
    status: str          # final: PASS / PARTIAL / FAIL
    config_status: str   # what the config check alone said
    evidence: str
    drift: str = ""      # why a configured control was downgraded


def drift_check(estate: dict, control_id: str, config_status: str) -> tuple[str, str]:
    """Downgrade a configured control to PARTIAL if its last test is missing, stale or failed."""
    if config_status != PASS:
        return config_status, ""
    t = estate.get("control_tests", {}).get(control_id)
    if not t:
        return PARTIAL, "never tested"
    limit = TEST_INTERVAL_DAYS.get(control_id, DEFAULT_TEST_INTERVAL_DAYS)
    age = _days(estate, t["date"])
    if t["result"] != "pass":
        return PARTIAL, f"last test FAILED ({t['date']}: {t['how']})"
    if age > limit:
        return PARTIAL, f"last test stale: {age}d ago, limit {limit}d"
    return PASS, ""


def run_controls(estate: dict) -> dict[str, Result]:
    out = {}
    for c in CONTROLS:
        cfg, evidence = c.check(estate)
        status, drift = drift_check(estate, c.id, cfg)
        out[c.id] = Result(c.id, c.layer, c.name, status, cfg, evidence, drift)
    return out


# ---------------------------------------------------------------------------
# Scorecard: answer the five defense-check questions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LayerScore:
    layer: str
    question: str
    answer: str  # yes / partial / no
    passed: int
    total: int
    gaps: list[str]


def scorecard(results: dict[str, Result]) -> list[LayerScore]:
    rows = []
    for layer, (_, question) in LAYERS.items():
        rs = [r for r in results.values() if r.layer == layer]
        passed = sum(r.status == PASS for r in rs)
        if passed == len(rs):
            answer = "yes"
        elif passed * 2 < len(rs):
            answer = "no"
        else:
            answer = "partial"
        gaps = [f"{r.id} {r.status}: {r.drift or r.evidence}" for r in rs if r.status != PASS]
        rows.append(LayerScore(layer, question, answer, passed, len(rs), gaps))
    return rows


# ---------------------------------------------------------------------------
# Attack chain
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Step:
    n: int
    name: str
    attack: str              # MITRE ATT&CK technique (verify IDs on attack.mitre.org)
    blockers: tuple[str, ...]
    detectors: tuple[str, ...] = ()


KILL_CHAIN: list[Step] = [
    Step(1, "phishing email with a macro document opened", "T1566.001", (), ("P6",)),
    Step(2, "macro runs and starts a script", "T1204.002", ("E4", "E6"), ("E5",)),
    Step(3, "payload downloaded and executed", "T1105", ("E3", "N3", "N5"), ("E5", "N4")),
    Step(4, "command-and-control beacon", "T1071", ("N3", "N5"), ("N4", "N8")),
    Step(5, "credential theft from the laptop", "T1003.001", ("E6", "P1", "P5"), ("E5",)),
    Step(6, "lateral movement to app and DB tiers", "T1021", ("N2", "E7"), ("N4", "N8")),
    Step(7, "privilege escalation to admin", "T1068", ("P2", "P3", "E2"), ("E5",)),
    Step(8, "data exfiltration", "T1041", ("D5", "N5"), ("N8",)),
    Step(9, "ransomware encrypts files", "T1486", ("E3", "E6"), ("E5",)),
]


@dataclass
class StepOutcome:
    step: Step
    holding: list[str]
    detected_by: list[str]


@dataclass
class ChainReport:
    outcomes: list[StepOutcome]
    stopped_at: int | None             # first step with a holding blocker
    stopping_layers: list[str]         # layers that block at least one step
    recovery: str                      # recoverable / unproven / not recoverable
    disabled: frozenset = field(default_factory=frozenset)

    @property
    def stopped(self) -> bool:
        return self.stopped_at is not None

    @property
    def steps_blocked(self) -> int:
        return sum(bool(o.holding) for o in self.outcomes)


def holds(results: dict[str, Result], cid: str, disabled: frozenset) -> bool:
    """A control counts only if it is PASS (configured AND recently proven) and not knocked out."""
    return cid not in disabled and results[cid].status == PASS


def simulate(results: dict[str, Result], disabled=frozenset()) -> ChainReport:
    disabled = frozenset(disabled)
    outcomes = []
    for s in KILL_CHAIN:
        outcomes.append(StepOutcome(
            s,
            [c for c in s.blockers if holds(results, c, disabled)],
            [c for c in s.detectors if holds(results, c, disabled)],
        ))
    stopped_at = next((o.step.n for o in outcomes if o.holding), None)
    layers = sorted({BY_ID[c].layer for o in outcomes for c in o.holding},
                    key=list(LAYERS).index)
    if holds(results, "D7", disabled) and holds(results, "D8", disabled):
        recovery = "recoverable"
    elif holds(results, "D7", disabled):
        recovery = "unproven"
    else:
        recovery = "not recoverable"
    return ChainReport(outcomes, stopped_at, layers, recovery, disabled)


def layer_controls(layer: str) -> frozenset:
    return frozenset(c.id for c in CONTROLS if c.layer == layer)


def dependency_controls(estate: dict, *deps: str) -> frozenset:
    """All controls that fail together when one shared dependency fails."""
    return frozenset(cid for d in deps for cid in estate["dependencies"].get(d, []))


def must_defeat(results: dict[str, Result]) -> list[str]:
    """Controls the attacker must defeat to get through every prevention step (the union of holders)."""
    rep = simulate(results)
    return sorted({c for o in rep.outcomes for c in o.holding}, key=list(BY_ID).index)


def dependency_report(estate: dict, results: dict[str, Result]) -> list[tuple[str, list[str], list[str]]]:
    """For each dependency: which must-defeat controls hang off it, and which layers they span."""
    need = must_defeat(results)
    rows = []
    for dep, ids in estate["dependencies"].items():
        hit = [c for c in need if c in ids]
        if hit:
            layers = sorted({BY_ID[c].layer for c in hit}, key=list(LAYERS).index)
            rows.append((dep, hit, layers))
    independent = [c for c in need if not any(c in ids for ids in estate["dependencies"].values())]
    if independent:
        rows.append(("(no shared dependency)", independent,
                     sorted({BY_ID[c].layer for c in independent}, key=list(LAYERS).index)))
    return rows


# ---------------------------------------------------------------------------
# Formatting for the demo
# ---------------------------------------------------------------------------

def format_results(results: dict[str, Result]) -> str:
    lines = [f"{'id':3} {'control':32} {'status':8} evidence"]
    for r in results.values():
        note = f"{r.evidence}" + (f"  [drift: {r.drift}]" if r.drift else "")
        lines.append(f"{r.id:3} {r.name:32} {r.status:8} {note}")
    return "\n".join(lines)


def format_scorecard(rows: list[LayerScore]) -> str:
    out = []
    for s in rows:
        out.append(f"{LAYERS[s.layer][0]:22} {s.answer:8} {s.passed}/{s.total}  {s.question}")
        out.extend(f"    - {g}" for g in s.gaps)
    return "\n".join(out)


def format_chain(rep: ChainReport) -> str:
    lines = [f"{'#':2} {'step':44} {'ATT&CK':10} {'blocked by':14} detected by"]
    for o in rep.outcomes:
        lines.append(f"{o.step.n:<2} {o.step.name:44} {o.step.attack:10} "
                     f"{', '.join(o.holding) or '-':14} {', '.join(o.detected_by) or '-'}")
    if rep.stopped:
        lines.append(f"verdict: STOPPED at step {rep.stopped_at}; {rep.steps_blocked}/{len(rep.outcomes)} steps "
                     f"blocked across {len(rep.stopping_layers)} layers ({', '.join(rep.stopping_layers)}); "
                     f"impact: {rep.recovery}")
    else:
        lines.append(f"verdict: NOT STOPPED; no step has a proven blocker; impact: {rep.recovery}")
    return "\n".join(lines)


def fixed_estate(estate: dict) -> dict:
    """Return a copy with the four baseline gaps fixed and stale/failed tests re-run."""
    e = copy.deepcopy(estate)
    e["endpoints"]["app_control"]["mode"] = "enforce"
    e["network"]["egress"] = {"default": "deny", "note": "allow-list through the proxy"}
    uat = next(s for s in e["data"]["stores"] if s["name"] == "ORA-SALES-UAT")
    uat["masked_columns"] = ["CUSTOMERS.EMAIL", "CUSTOMERS.CARD_NO", "CUSTOMERS.PHONE"]
    next(a for a in e["apps"] if a["name"] == "reporting-portal")["sql"] = "parameterized"
    for cid in ("D4", "A2", "E3", "E7", "N4", "N5"):
        e["control_tests"][cid] = {"date": e["as_of"], "result": "pass", "how": "re-test after fix"}
    return e
