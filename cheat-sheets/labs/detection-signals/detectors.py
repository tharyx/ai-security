"""One detection rule per attack on the "23 cyberattacks and detection signals" infographic.

Each rule reads one or more log sources (see make_fixtures.SOURCES), implements the
infographic's "what to watch for" signal, and returns Alert objects with an ATT&CK tag,
a severity, the evidence and the sources it used. Rules declare which sources they
REQUIRE; if a required source is not onboarded, the rule cannot run, and the demo shows
what that costs you. A few rules also have OPTIONAL sources that add context.

The logic is deliberately small (stdlib only) so you can read every rule and translate
it to KQL or SPL. Thresholds live in CONFIG. ATT&CK IDs are hints: verify them at
attack.mitre.org, because techniques get added, renamed and split between versions.
"""

from __future__ import annotations

import json
import math
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Callable
from urllib.parse import unquote_plus

from aisec_lab import load_lab_module

FX = load_lab_module(__file__, "make_fixtures")
FIXTURES = Path(__file__).resolve().parent / "fixtures"
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

CONFIG = {
    "spray_window_min": 30, "spray_min_users": 10, "spray_max_per_user": 3, "spray_max_unknown_ratio": 0.3,
    "stuff_window_min": 10, "stuff_min_attempts": 30, "stuff_min_unknown_ratio": 0.3,
    "push_window_min": 30, "push_min_denies": 5,
    "lateral_window_min": 60, "lateral_min_new_dsts": 2,
    "ransom_window_s": 60, "ransom_min_renames": 30, "ransom_min_same_ext_share": 0.8,
    "dns_min_unique": 50, "dns_min_label_len": 25, "dns_min_entropy": 3.5,
    "dns_allowlist": {"avlookup.example"},
    "beacon_min_conns": 20, "beacon_max_cv": 0.1, "beacon_min_period_s": 10, "beacon_max_period_s": 3600,
    "beacon_allowlist": {"198.51.100.10"},
    "sqli_min_hits": 3,
    "api_window_min": 10, "api_surge_factor": 5, "api_min_calls": 50,
    "exfil_factor": 20, "exfil_min_bytes": 200 * 1024 * 1024,
    "edge_window_min": 60, "edge_known_admins": {"netadmin"}, "edge_mgmt_prefix": "10.20.0.",
    "ddos_factor": 10, "ddos_min_rpm": 50, "ddos_min_minutes": 3, "ddos_min_5xx": 0.2,
    "phish_window_min": 30, "vish_reset_window_min": 60, "vish_signin_window_min": 120,
    "insider_min_rows": 100_000, "insider_dlp_window_min": 120,
}


# ------------------------------------------------------------------ data model
@dataclass
class Alert:
    rule: str
    attack: str
    severity: str
    entity: str
    summary: str
    attck: list[str]
    sources: list[str]
    event_ids: list[str]
    evidence: dict = field(default_factory=dict)


@dataclass
class Rule:
    key: str
    attack: str
    group: str
    signal: str
    required: tuple[str, ...]
    optional: tuple[str, ...]
    attck: list[str]
    also: str  # other sources that can catch it in real life
    func: Callable[[dict, dict], list[Alert]]


RULES: list[Rule] = []


def rule(key, attack, group, signal, required, attck, also, optional=()):
    def deco(fn):
        RULES.append(Rule(key, attack, group, signal, tuple(required), tuple(optional), attck, also, fn))
        return fn
    return deco


def _alert(r_key: str, severity: str, entity: str, summary: str, events: list[dict], sources, **evidence) -> Alert:
    meta = next(r for r in RULES if r.key == r_key)
    return Alert(r_key, meta.attack, severity, entity, summary, meta.attck, sorted(sources),
                 [e["id"] for e in events], evidence)


# ------------------------------------------------------------------ helpers
@lru_cache(maxsize=None)
def ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def T(e: dict) -> datetime:
    return ts(e["ts"])


def shannon_entropy(text: str) -> float:
    """Bits per character. 'aaaa' -> 0.0, 'abab' -> 1.0, 'abcd' -> 2.0."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def inter_arrival(times: list[datetime]) -> list[float]:
    times = sorted(times)
    return [(b - a).total_seconds() for a, b in zip(times, times[1:])]


def coefficient_of_variation(values: list[float]) -> float:
    """Population standard deviation / mean. 0 = perfectly regular. Needs >= 2 values."""
    if len(values) < 2:
        raise ValueError("need at least two intervals")
    mean = statistics.fmean(values)
    return statistics.pstdev(values) / mean if mean else float("inf")


def base_domain(name: str) -> str:
    """Last two labels. Lab simplification: real code needs the Public Suffix List (co.uk, etc.)."""
    return ".".join(name.rstrip(".").split(".")[-2:])


def windows(events: list[dict], minutes: float):
    """Yield every sliding window (list of events) that ends at an event and spans <= minutes."""
    j = 0
    span = timedelta(minutes=minutes)
    for i, e in enumerate(events):
        while T(e) - T(events[j]) > span:
            j += 1
        yield events[j:i + 1]


def by(events, *keys):
    groups = defaultdict(list)
    for e in events:
        groups[tuple(e.get(k) for k in keys) if len(keys) > 1 else e.get(keys[0])].append(e)
    return groups


def first_seen_history(signins: list[dict]) -> Callable[[str, datetime], set]:
    """ASNs a user had successful interactive sign-ins from, before a given time."""
    hist = defaultdict(list)
    for e in signins:
        if e.get("event_type") == "signin" and e.get("result") == "success":
            hist[e["user"]].append((T(e), e["asn"]))

    def known(user: str, before: datetime) -> set:
        return {asn for t, asn in hist[user] if t < before}
    return known


# ================================================================== identity & access
@rule("password_spraying", "Password spraying", "Identity & access",
      "One source fails against many accounts, only a few tries each (low and slow)",
      ["idp"], ["T1110.003"], "VPN/edge auth logs, on-prem AD 4625/4771, Okta ThreatInsight")
def r_spray(ds, c):
    fails = [e for e in ds["idp"] if e.get("event_type") == "signin" and e.get("result") == "failure"]
    out = []
    for src, evs in by(fails, "src_ip").items():
        best = None
        for w in windows(evs, c["spray_window_min"]):
            per_user = Counter(e["user"] for e in w)
            unknown = sum(e.get("error") == "unknown_user" for e in w) / len(w)
            if (len(per_user) >= c["spray_min_users"] and max(per_user.values()) <= c["spray_max_per_user"]
                    and unknown < c["spray_max_unknown_ratio"]):
                if best is None or len(w) > len(best):
                    best = w
        if best:
            users = sorted({e["user"] for e in best})
            most = max(Counter(e["user"] for e in best).values())
            mins = (T(best[-1]) - T(best[0])).total_seconds() / 60
            out.append(_alert("password_spraying", "high", src, f"{src} failed against {len(users)} accounts "
                              f"in {mins:.0f} min, at most {most} attempt(s) per account", best,
                              ["idp"], users=len(users), attempts=len(best)))
    return out


@rule("credential_stuffing", "Credential stuffing", "Identity & access",
      "Rapid tests of breached username/password pairs: high rate, many unknown users, rotating IPs",
      ["idp"], ["T1110.004"], "WAF/CDN bot management on /login, API gateway auth endpoints")
def r_stuffing(ds, c):
    auth = [e for e in ds["idp"] if e.get("event_type") == "signin" and e.get("auth") == "password"]
    out = []
    for (asn, ua), evs in by(auth, "asn", "user_agent").items():
        for w in windows(evs, c["stuff_window_min"]):
            unknown = sum(e.get("error") == "unknown_user" for e in w) / len(w)
            if len(w) >= c["stuff_min_attempts"] and unknown >= c["stuff_min_unknown_ratio"]:
                full = [e for e in evs if T(w[0]) <= T(e) <= T(w[0]) + timedelta(minutes=c["stuff_window_min"])]
                hits = sorted({e["user"] for e in full if e["result"] == "success"})
                out.append(_alert("credential_stuffing", "critical" if hits else "high", f"ASN {asn} / {ua}",
                                  f"{len(full)} password attempts, {unknown:.0%} unknown users, "
                                  f"{len({e['src_ip'] for e in full})} IPs, successes: {hits or 'none'}",
                                  full, ["idp"], compromised=hits, ips=sorted({e['src_ip'] for e in full})))
                break
    return out


@rule("mfa_push_bombing", "MFA push bombing", "Identity & access",
      "Many denied / timed-out MFA pushes for one user, then an approval",
      ["idp"], ["T1621"], "Authenticator app logs, help-desk calls about 'random prompts'")
def r_push(ds, c):
    mfa = [e for e in ds["idp"] if e.get("event_type") == "mfa_challenge"]
    out = []
    for user, evs in by(mfa, "user").items():
        for e in evs:
            if e["result"] != "approved":
                continue
            before = [x for x in evs if x["result"] in ("denied", "timeout")
                      and timedelta(0) <= T(e) - T(x) <= timedelta(minutes=c["push_window_min"])]
            if len(before) >= c["push_min_denies"]:
                out.append(_alert("mfa_push_bombing", "high", user, f"{len(before)} denied/timed-out pushes, "
                                  f"then approved at {e['ts'][11:16]} UTC from {e['src_ip']}", before + [e], ["idp"],
                                  denies=len(before), src_ip=e["src_ip"]))
    return out


@rule("session_hijacking", "Session hijacking", "Identity & access",
      "The same session/token used from a new IP AND new ASN, without a fresh sign-in",
      ["idp"], ["T1539", "T1550.004", "T1557"], "CASB / M365 audit (MailItemsAccessed), app logs with session IDs")
def r_session(ds, c):
    out = []
    sess = [e for e in ds["idp"] if e.get("event_type") == "signin" and e.get("session_id")]
    for sid, evs in by(sess, "session_id").items():
        origin = evs[0]
        for e in evs[1:]:
            if e.get("auth") == "token" and e["src_ip"] != origin["src_ip"] and e["asn"] != origin["asn"]:
                out.append(_alert("session_hijacking", "high", e["user"],
                                  f"session {sid} began at {origin['src_ip']} (AS{origin['asn']}) and was replayed "
                                  f"from {e['src_ip']} (AS{e['asn']}, {e['country']}) with no re-auth",
                                  [origin, e], ["idp"], session_id=sid))
    return out


HIGH_RISK_SCOPES = {"Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.Read.All", "Files.ReadWrite.All",
                    "Sites.ReadWrite.All", "Directory.ReadWrite.All", "MailboxSettings.ReadWrite", "Contacts.Read"}


@rule("oauth_consent_abuse", "OAuth consent abuse", "Identity & access",
      "A user consents to an unverified (multi-tenant) app that asks for high-risk scopes",
      ["idp"], ["T1528", "T1550.001"], "Defender for Cloud Apps / app governance, M365 unified audit log")
def r_consent(ds, c):
    out = []
    for e in ds["idp"]:
        if e.get("event_type") != "consent_grant" or e.get("app_publisher_verified"):
            continue
        risky = sorted(set(e.get("scopes", [])) & HIGH_RISK_SCOPES)
        if risky:
            sev = "critical" if "offline_access" in e["scopes"] else "high"
            out.append(_alert("oauth_consent_abuse", sev, e["user"], f"consented to unverified app "
                              f"'{e['app']}' with {', '.join(risky)}" + (" + offline_access" if sev == "critical" else ""),
                              [e], ["idp"], app=e["app"], scopes=e["scopes"]))
    return out


# ================================================================== endpoint & server
CRADLE_RE = re.compile(r"(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|net\.webclient|"
                       r"start-bitstransfer|curl\s|wget\s|mshta\s+https?:|https?://)", re.I)
ENCODED_RE = re.compile(r"\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I)
SHELLS = {"powershell.exe", "pwsh.exe", "mshta.exe", "cmd.exe", "wscript.exe", "cscript.exe"}


@rule("clickfix", "ClickFix", "Endpoint & server",
      "explorer.exe starts a shell with a download cradle / encoded command AND a matching RunMRU (Win+R) write",
      ["edr"], ["T1204.004", "T1059.001"], "Proxy/DNS (the cradle URL), email/web gateway (the lure page)")
def r_clickfix(ds, c):
    edr = ds["edr"]
    mru = [e for e in edr if e.get("event_type") == "registry" and "\\RunMRU" in e.get("key", "")]
    out = []
    for p in edr:
        if (p.get("event_type") != "process" or not p["parent_image"].lower().endswith("explorer.exe")
                or p["image"].lower() not in SHELLS):
            continue
        cmd = p["command_line"]
        if not (CRADLE_RE.search(cmd) or ENCODED_RE.search(cmd)):
            continue
        match = [m for m in mru if m["host"] == p["host"] and abs((T(p) - T(m)).total_seconds()) <= 120
                 and m["value"].split()[0].lower() == cmd.split()[0].lower()]
        if match:
            child = [x for x in edr if x.get("event_type") == "process" and x["host"] == p["host"]
                     and x["parent_image"].lower() == p["image"].lower() and timedelta(0) <= T(x) - T(p) <= timedelta(minutes=5)]
            out.append(_alert("clickfix", "high", p["host"], f"{p['user']} pasted a command into Win+R: "
                              f"{cmd[:70]}...", match + [p] + child, ["edr"],
                              runmru=match[0]["value"][:90], children=[x["image"] for x in child]))
    return out


WEB_PARENTS = {"w3wp.exe", "httpd", "nginx", "java", "tomcat9.exe", "php-cgi.exe", "apache2", "node"}
WEB_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "whoami.exe", "net.exe", "net1.exe", "dash"}


@rule("web_shell", "Web shell", "Endpoint & server",
      "A web server process (w3wp, httpd, nginx, java) spawns a command shell",
      ["edr"], ["T1505.003"], "WAF (POSTs to new .aspx/.jsp files), file-integrity monitoring on web roots")
def r_webshell(ds, c):
    hits = [e for e in ds["edr"] if e.get("event_type") == "process"
            and e["parent_image"].lower() in WEB_PARENTS and e["image"].lower() in WEB_CHILDREN]
    return [_alert("web_shell", "high", f"{host} ({evs[0]['parent_image']})",
                   f"{evs[0]['parent_image']} spawned {len(evs)} shell(s): "
                   + "; ".join(e["command_line"] for e in evs), evs, ["edr"])
            for (host, _p), evs in by(hits, "host", "parent_image").items()]


LOLBIN_ARGS = {
    "certutil.exe": re.compile(r"-urlcache|-decode|-encode|-verifyctl.*http", re.I),
    "mshta.exe": re.compile(r"https?:|javascript:|vbscript:", re.I),
    "regsvr32.exe": re.compile(r"/i:\s*https?:|scrobj\.dll", re.I),
    "rundll32.exe": re.compile(r"javascript:|https?:|url\.dll|advpack\.dll.*launchinf", re.I),
    "bitsadmin.exe": re.compile(r"/transfer|/addfile", re.I),
    "msbuild.exe": re.compile(r"\\(temp|public|appdata)\\", re.I),
}


@rule("lolbin_abuse", "LOLBin abuse", "Endpoint & server",
      "A signed Windows tool (certutil, mshta, regsvr32, rundll32...) with network or unusual arguments",
      ["edr"], ["T1218", "T1105"], "Proxy/DNS (the download), AppLocker/WDAC logs")
def r_lolbin(ds, c):
    out = []
    for e in ds["edr"]:
        if e.get("event_type") == "process":
            pat = LOLBIN_ARGS.get(e["image"].lower())
            if pat and pat.search(e["command_line"]):
                out.append(_alert("lolbin_abuse", "high", e["host"], f"{e['image']}: {e['command_line'][:80]}",
                                  [e], ["edr"]))
    return out


@rule("ransomware", "Ransomware", "Endpoint & server",
      "One process renames many files to one new extension within a minute (plus shadow-copy deletion)",
      ["edr"], ["T1486", "T1490"], "File-server audit (4663), backup alerts, canary files, SMB volume in NDR")
def r_ransom(ds, c):
    files = [e for e in ds["edr"] if e.get("event_type") == "file" and e["action"] == "rename" and e.get("old_path")]
    out = []
    for (host, image), evs in by(files, "host", "image").items():
        for w in windows(evs, c["ransom_window_s"] / 60):
            changed = [e for e in w if e["path"].rsplit(".", 1)[-1] != e["old_path"].rsplit(".", 1)[-1]]
            if len(changed) < c["ransom_min_renames"]:
                continue
            ext, n = Counter("." + e["path"].rsplit(".", 1)[-1] for e in changed).most_common(1)[0]
            if n / len(changed) >= c["ransom_min_same_ext_share"]:
                allp = [e for e in evs if T(e) >= T(w[0])]
                vss = [p for p in ds["edr"] if p.get("event_type") == "process" and p["host"] == host
                       and "shadows" in p["command_line"].lower() and "delete" in p["command_line"].lower()]
                out.append(_alert("ransomware", "critical", host, f"{image} renamed {len(allp)} files to '{ext}'"
                                  + (" after deleting shadow copies" if vss else ""), vss + allp, ["edr"],
                                  extension=ext, renames=len(allp)))
                break
    return out


# ================================================================== network
@rule("lateral_movement", "Lateral movement", "Network",
      "An admin account logs on from a source to >= 2 destinations it never used before, within an hour",
      ["edr"], ["T1021", "T1078"], "Windows Security 4624 type 3/10 in the SIEM, NDR (SMB/RDP/WinRM east-west)")
def r_lateral(ds, c):
    logons = [e for e in ds["edr"] if e.get("event_type") == "logon" and e.get("is_admin")]
    day0 = FX.DAY
    known = {(e["account"], e["src_host"], e["host"]) for e in logons if T(e) < day0}
    new = [e for e in logons if T(e) >= day0 and (e["account"], e["src_host"], e["host"]) not in known]
    out = []
    for (acct, src), evs in by(new, "account", "src_host").items():
        best = max(windows(evs, c["lateral_window_min"]), key=lambda w: len({e["host"] for e in w}))
        dsts = sorted({e["host"] for e in best})
        if len(dsts) >= c["lateral_min_new_dsts"]:
            out.append(_alert("lateral_movement", "high" if len(dsts) >= 3 else "medium", f"{acct} from {src}",
                              f"{acct} logged on from {src} to {len(dsts)} hosts it never used before: "
                              f"{', '.join(dsts)}", best, ["edr"], new_destinations=dsts))
    return out


@rule("dns_tunnelling", "DNS tunnelling", "Network",
      "Many unique, long, high-entropy subdomains under one base domain (volume + entropy per base domain)",
      ["dns"], ["T1071.004", "T1048", "T1572"], "EDR DNS events (Sysmon 22), Zeek dns.log in NDR, firewall DNS inspection")
def r_dns(ds, c):
    out = []
    for base, evs in by([dict(e, _base=base_domain(e["query"])) for e in ds["dns"]], "_base").items():
        if base in c["dns_allowlist"]:
            continue
        subs = {e["query"][: -len(base) - 1] for e in evs}
        if len(subs) < c["dns_min_unique"]:
            continue
        labels = [max(s.split("."), key=len) for s in subs]
        avg_len = statistics.fmean(len(x) for x in labels)
        avg_ent = statistics.fmean(shannon_entropy(x) for x in labels)
        if avg_len >= c["dns_min_label_len"] and avg_ent >= c["dns_min_entropy"]:
            clients = Counter(e["client"] for e in evs).most_common()
            out.append(_alert("dns_tunnelling", "high", base, f"{len(subs)} unique subdomains, avg longest label "
                              f"{avg_len:.0f} chars, entropy {avg_ent:.2f} bits/char, top client {clients[0][0]} "
                              f"({clients[0][1]} queries, {len(clients)} client(s))",
                              [{"id": e["id"]} for e in evs], ["dns"], unique=len(subs), avg_len=round(avg_len, 1),
                              entropy=round(avg_ent, 2), clients=len(clients), qtypes=sorted({e["qtype"] for e in evs})))
    return out


def suppressed(ds, c=CONFIG) -> dict[str, list[str]]:
    """What WOULD alert without the allow-lists (shown in the demo, so tuning stays visible)."""
    dns = [a.entity for a in r_dns(ds, dict(c, dns_allowlist=set())) if a.entity in c["dns_allowlist"]]
    beacon = [a.entity for a in r_beacon(ds, c, allowlist=set())
              if a.entity.split(" -> ")[1].split(":")[0] in c["beacon_allowlist"]]
    return {"dns_tunnelling": dns, "c2_beaconing": beacon}


@rule("c2_beaconing", "C2 beaconing", "Network",
      "Periodic outbound connections to one destination with low jitter (coefficient of variation)",
      ["netflow"], ["T1071.001", "T1573"], "Proxy logs, EDR network events (Sysmon 3), DNS (periodic lookups)")
def r_beacon(ds, c, *, allowlist=None):
    allow = c["beacon_allowlist"] if allowlist is None else allowlist
    out = []
    for (src, dst, port), evs in by(ds["netflow"], "src", "dst", "dst_port").items():
        if dst in allow or len(evs) < c["beacon_min_conns"]:
            continue
        gaps = inter_arrival([T(e) for e in evs])
        mean = statistics.fmean(gaps)
        cv = coefficient_of_variation(gaps)
        if cv <= c["beacon_max_cv"] and c["beacon_min_period_s"] <= mean <= c["beacon_max_period_s"]:
            out.append(_alert("c2_beaconing", "high", f"{src} -> {dst}:{port}", f"{len(evs)} connections, "
                              f"every {mean:.0f}s, CV {cv:.3f}, avg {statistics.fmean(e['bytes_out'] for e in evs):.0f} B out",
                              evs, ["netflow"], period_s=round(mean, 1), cv=round(cv, 4)))
    return out


# ================================================================== cloud, web & API
SQLI_PATTERNS = [re.compile(p, re.I) for p in (
    r"\bunion\b(\s+all)?\s+select\b", r"'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+", r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(",
    r"information_schema|sys\.objects|all_tables|v\$version", r"'\s*;\s*(drop|delete|update|insert|shutdown)\b",
    r"\b(and|or)\s+\d+\s*=\s*\d+")]


def sqli_match(uri: str) -> list[str]:
    text = unquote_plus(uri)
    return [p.pattern for p in SQLI_PATTERNS if p.search(text)]


@rule("sql_injection", "SQL injection", "Cloud, web & API",
      "SQL syntax payloads (UNION SELECT, ' OR '1'='1, SLEEP(), information_schema) from one source",
      ["waf"], ["T1190"], "App/DB error logs (ORA-00933/ORA-01756 spikes), DAM, RASP")
def r_sqli(ds, c):
    hits = [e for e in ds["waf"] if sqli_match(e["uri"])]
    out = []
    for src, evs in by(hits, "src_ip").items():
        if len(evs) >= c["sqli_min_hits"]:
            errs = sum(e["status"] >= 500 for e in evs)
            out.append(_alert("sql_injection", "high", src, f"{len(evs)} requests with SQL payloads, "
                              f"{errs} returned 5xx (the app may be passing input to the DB)", evs, ["waf"],
                              samples=[unquote_plus(e["uri"])[:60] for e in evs[:3]]))
    return out


@rule("api_token_abuse", "API token abuse", "Cloud, web & API",
      "A token suddenly used from a new IP/ASN with a call-rate surge far above its own baseline",
      ["api"], ["T1550.001", "T1528"], "Secrets-scanning alerts (the leak), WAF, cloud audit for the token's identity")
def r_api(ds, c):
    out = []
    for tok, evs in by(ds["api"], "token_id").items():
        seen, ten = set(), timedelta(minutes=c["api_window_min"])
        buckets = Counter()
        for e in evs:
            if e["src_ip"] in seen or not seen:
                seen.add(e["src_ip"])
                buckets[(e["src_ip"], T(e).replace(second=0, minute=T(e).minute // 10 * 10))] += 1
                continue
            first = T(e)
            burst = [x for x in evs if x["src_ip"] == e["src_ip"] and first <= T(x) <= first + ten]
            baseline = statistics.median(buckets.values())
            if len(burst) >= max(c["api_surge_factor"] * baseline, c["api_min_calls"]):
                out.append(_alert("api_token_abuse", "critical", tok, f"{tok} used from new IP {e['src_ip']} "
                                  f"(AS{e['asn']}): {len(burst)} calls in {c['api_window_min']} min vs baseline "
                                  f"{baseline:.0f}", burst, ["api"], paths=sorted({x['path'] for x in burst})[:3]))
            seen.add(e["src_ip"])  # a new IP at a normal rate becomes known (partner migrated)
    return out


@rule("data_exfiltration", "Data exfiltration", "Cloud, web & API",
      "Today's bytes to non-corporate destinations far above the user's own daily baseline",
      ["dlp"], ["T1567.002", "T1052.001"], "CASB/proxy upload volume, NDR egress bytes, cloud storage audit")
def r_exfil(ds, c):
    out = []
    for user, evs in by(ds["dlp"], "user").items():
        daily = Counter()
        for e in evs:
            if T(e) < FX.DAY:
                daily[T(e).date()] += e["bytes"]
        base = statistics.median(daily.values()) if daily else 0
        today = [e for e in evs if T(e) >= FX.DAY and e["destination_type"] != "corporate"]
        total = sum(e["bytes"] for e in today)
        if total >= max(c["exfil_factor"] * base, c["exfil_min_bytes"]):
            mb = 1024 * 1024
            out.append(_alert("data_exfiltration", "high", user, f"{total // mb} MB to "
                              f"{sorted({e['destination'] for e in today})} vs daily median {int(base) // mb} MB",
                              today, ["dlp"], baseline_mb=int(base) // mb, today_mb=total // mb))
    return out


ADMIN_PORTS = {22, 3389, 1433, 1521, 3306, 5432, 5985, 5986, 27017, 6379, 9200}


def _public_policy(policy: dict) -> bool:
    for s in policy.get("Statement", []):
        p = s.get("Principal")
        if s.get("Effect") == "Allow" and (p == "*" or p == {"AWS": "*"}) and not s.get("Condition"):
            return True
    return False


@rule("cloud_misconfiguration", "Cloud misconfiguration", "Cloud, web & API",
      "Control-plane changes that make data or admin ports public (bucket policy '*', 0.0.0.0/0 on 22/3389/1521)",
      ["cloud"], ["T1530", "T1562.007"], "CSPM findings (posture, not the change event), IaC scan in CI")
def r_cloud(ds, c):
    out = []
    for e in ds["cloud"]:
        n, p, why = e["event_name"], e.get("params", {}), None
        if n in ("DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock"):  # bucket-level / account-level (verify)
            why = "S3 Block Public Access removed"
        elif n == "PutBucketPolicy" and _public_policy(p.get("policy", {})):
            why = "bucket policy allows Principal '*' with no condition"
        elif n == "AuthorizeSecurityGroupIngress" and p.get("cidrIp") == "0.0.0.0/0" and \
                any(p["fromPort"] <= port <= p["toPort"] for port in ADMIN_PORTS):
            why = f"0.0.0.0/0 opened to admin/DB port {p['fromPort']}"
        elif n.endswith("storageAccounts/write") and p.get("allowBlobPublicAccess") is True:
            why = "Azure storage account allows public blob access"
        if why:
            out.append(_alert("cloud_misconfiguration", "high", e["resource"], f"{e['actor'].split('/')[-1]}: {why}",
                              [e], ["cloud"], event=n))
    return out


@rule("edge_exploitation", "Edge exploitation", "Cloud, web & API",
      "A critical exploit signature on a VPN/firewall, then a new admin or config change by an unknown actor",
      ["edge"], ["T1190", "T1136", "T1098"], "NDR (odd traffic from the appliance), vendor integrity-check tool, EDR if supported")
def r_edge(ds, c):
    out = []
    for dev, evs in by(ds["edge"], "device").items():
        for sig in [e for e in evs if e.get("event_type") == "ips_signature" and e.get("severity") == "critical"]:
            follow = [e for e in evs if e["event_type"] in ("admin_account_created", "config_change", "admin_login")
                      and timedelta(0) < T(e) - T(sig) <= timedelta(minutes=c["edge_window_min"])
                      and (e.get("actor") not in c["edge_known_admins"]
                           or not e.get("src_ip", "").startswith(c["edge_mgmt_prefix"]))]
            if any(e["event_type"] != "admin_login" for e in follow):
                out.append(_alert("edge_exploitation", "critical", dev, f"'{sig['signature']}' from {sig['src_ip']} "
                                  f"then {', '.join(e['event_type'] for e in follow)} within "
                                  f"{c['edge_window_min']} min", [sig] + follow, ["edge"]))
    return out


@rule("ddos", "DDoS", "Cloud, web & API",
      "Request rate >> baseline for several minutes AND a rising share of 5xx errors",
      ["waf"], ["T1498", "T1499.002"], "CDN/load-balancer metrics, NetFlow volume, upstream provider alerts")
def r_ddos(ds, c):
    per_min = defaultdict(list)
    for e in ds["waf"]:
        per_min[T(e).replace(second=0)].append(e)
    base = statistics.median(len(v) for v in per_min.values())
    hot = sorted(m for m, v in per_min.items() if len(v) >= max(c["ddos_factor"] * base, c["ddos_min_rpm"]))
    out, run = [], []
    for m in hot + [None]:
        if run and (m is None or m - run[-1] != timedelta(minutes=1)):
            evs = [e for k in run for e in per_min[k]]
            err = sum(e["status"] >= 500 for e in evs) / len(evs)
            if len(run) >= c["ddos_min_minutes"] and err >= c["ddos_min_5xx"]:
                out.append(_alert("ddos", "high", evs[0]["host"], f"{len(run)} minutes at up to "
                                  f"{max(len(per_min[k]) for k in run)} req/min (baseline {base:.0f}), "
                                  f"{err:.0%} 5xx, {len({e['src_ip'] for e in evs})} sources", evs, ["waf"]))
            run = []
        if m is not None:
            run.append(m)
    return out


# ================================================================== other high-impact
@rule("spearphishing", "Spearphishing", "Other high-impact",
      "A user clicks an email link, then an interactive sign-in from an ASN never seen for that user",
      ["email", "idp"], ["T1566.002", "T1557", "T1078.004"], "Proxy/DNS (the lure domain), mailbox audit (new inbox rules)")
def r_phish(ds, c):
    known = first_seen_history(ds["idp"])
    out = []
    for click in ds["email"]:
        for s in ds["idp"]:
            if (s.get("event_type") == "signin" and s.get("result") == "success" and s.get("user") == click["user"]
                    and "password" in s.get("auth", "")
                    and timedelta(0) <= T(s) - T(click) <= timedelta(minutes=c["phish_window_min"])):
                hist = known(s["user"], T(s))
                if len(hist) and s["asn"] not in hist:
                    out.append(_alert("spearphishing", "high", s["user"], f"clicked {click['url'].split('?')[0]} "
                                      f"(sender {click['sender_domain']}), then signed in from {s['src_ip']} "
                                      f"(AS{s['asn']}, new) {int((T(s) - T(click)).total_seconds() // 60)} min later",
                                      [click, s], ["email", "idp"]))
    return out


@rule("vishing_mfa_reset", "Vishing", "Other high-impact",
      "Help-desk call -> MFA reset -> new device sign-in from a new ASN (callback not verified)",
      ["idp"], ["T1566.004", "T1656", "T1098.005"], "Telephony/IVR logs, ITSM ticket notes", optional=["helpdesk"])
def r_vishing(ds, c):
    known = first_seen_history(ds["idp"])
    calls = ds.get("helpdesk")
    out = []
    for reset in [e for e in ds["idp"] if e.get("event_type") == "mfa_method_reset"]:
        after = [e for e in ds["idp"] if e.get("user") == reset["user"]
                 and e.get("event_type") in ("device_registered", "signin") and e.get("result", "success") == "success"
                 and timedelta(0) < T(e) - T(reset) <= timedelta(minutes=c["vish_signin_window_min"])]
        new_asn = [e for e in after if e["asn"] not in known(reset["user"], T(reset))]
        if calls is None:  # degraded mode: IdP only
            if new_asn:
                out.append(_alert("vishing_mfa_reset", "medium", reset["user"], "MFA reset then new-device sign-in "
                                  f"from AS{new_asn[0]['asn']} (no help-desk data: cannot see the call)",
                                  [reset] + new_asn, ["idp"], degraded=True))
            continue
        call = [h for h in calls if h["claimed_user"] == reset["user"] and h["request"] == "mfa_reset"
                and timedelta(0) <= T(reset) - T(h) <= timedelta(minutes=c["vish_reset_window_min"])]
        unverified = [h for h in call if not h["callback_verified"]]
        if call and (unverified or new_asn) and new_asn:
            out.append(_alert("vishing_mfa_reset", "critical" if unverified else "high", reset["user"],
                              f"call {call[0]['call_id']} from {call[0]['caller_number']} (callback verified: "
                              f"{call[0]['callback_verified']}) -> MFA reset by {reset.get('actor')} -> "
                              f"sign-in from AS{new_asn[0]['asn']}", call + [reset] + new_asn, ["helpdesk", "idp"],
                              degraded=False))
    return out


@rule("supply_chain", "Supply-chain attack", "Other high-impact",
      "A dependency's digest differs from the lockfile, its signature is invalid, or provenance is untrusted",
      ["ci"], ["T1195.002", "T1195.001"], "Registry audit logs, SBOM diff, EDR on build runners")
def r_supply(ds, c):
    out = []
    for e in ds["ci"]:
        if e.get("step") != "dependency_verify":
            continue
        why = [w for w, bad in (("digest != lockfile", e["fetched_digest"] != e["lock_digest"]),
                                (f"signature {e['signature']}", e["signature"] != "valid"),
                                ("untrusted builder", "unknown" in e["provenance_builder"])) if bad]
        if why:
            out.append(_alert("supply_chain", "critical", f"{e['pipeline']}#{e['build']}",
                              f"{e['package']}=={e['version']}: {'; '.join(why)}", [e], ["ci"]))
    return out


SINK_TOOLS = {"send_email", "http_post", "http_get", "write_file", "create_share_link", "run_shell"}


@rule("indirect_prompt_injection", "Indirect prompt injection", "Other high-impact",
      "After reading external content, an agent calls a tool that is not in its approved plan",
      ["agent"], ["ATLAS AML.T0051.001"], "MCP/agent gateway egress logs, DLP on the sink (mail, HTTP)")
def r_ipi(ds, c):
    out = []
    for trace, evs in by(ds["agent"], "trace_id").items():
        plan = next((e["approved_plan"] for e in evs if e["event"] == "plan"), [])
        tainted = None
        for e in evs:
            if e["event"] == "read" and e.get("content_origin") == "external":
                tainted = tainted or e
            if e["event"] == "tool_call" and e["tool"] not in plan and tainted:
                sev = "critical" if e["tool"] in SINK_TOOLS else "high"
                plan_ev = [x for x in evs if x["event"] == "plan"]
                out.append(_alert("indirect_prompt_injection", sev, f"{e['agent']} {trace}",
                                  f"read external content ({tainted.get('sender_domain', tainted['source'])}), then "
                                  f"called off-plan tool '{e['tool']}' -> {e.get('destination')}",
                                  plan_ev + [tainted, e], ["agent"], plan=plan))
    return out


@rule("insider_threat", "Insider threat", "Other high-impact",
      "A DBA pulls/exports bulk sensitive data outside their own baseline hours (DLP copy raises it)",
      ["db"], ["T1213", "T1005", "T1052.001"], "UEBA over DB audit + DLP + HR signals, PAM session recordings",
      optional=["dlp"])
def r_insider(ds, c):
    out = []
    hours = defaultdict(set)
    for e in ds["db"]:
        if T(e) < FX.DAY:
            hours[e["db_user"]].add(T(e).hour)
    today = [e for e in ds["db"] if T(e) >= FX.DAY and e["rows"] >= c["insider_min_rows"]
             and T(e).hour not in hours[e["db_user"]]]
    for user, evs in by(today, "db_user").items():
        dlp = [d for d in ds.get("dlp", []) if d["user"].split("@")[0] == evs[0]["os_user"]
               and d["destination_type"] != "corporate"
               and timedelta(0) <= T(d) - T(evs[0]) <= timedelta(minutes=c["insider_dlp_window_min"])]
        srcs = ["db", "dlp"] if dlp else ["db"]
        out.append(_alert("insider_threat", "critical" if dlp else "high", user,
                          f"{sum(e['rows'] for e in evs):,} rows from {sorted({e['object'] for e in evs})} at "
                          f"{evs[0]['ts'][11:16]} UTC (baseline hours {min(hours[user])}-{max(hours[user])})"
                          + (f"; then {dlp[0]['action']} to {dlp[0]['destination']}" if dlp else ""),
                          evs + dlp, srcs, baseline_hours=sorted(hours[user])))
    return out


# ------------------------------------------------------------------ running and scoring
def load_datasets(directory: Path = FIXTURES) -> dict[str, list[dict]]:
    out = {}
    for src, (fname, _desc) in FX.SOURCES.items():
        path = Path(directory) / fname
        out[src] = [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]
    return out


def load_truth(directory: Path = FIXTURES) -> dict[str, dict]:
    return json.loads((Path(directory) / "ground_truth.json").read_text("utf-8"))


@dataclass
class RunResult:
    alerts: list[Alert]
    skipped: list[str]  # rule keys that could not run (a required source is missing)
    sources: list[str]


def run_all(datasets: dict[str, list[dict]], sources: set[str] | None = None, config: dict | None = None) -> RunResult:
    c = dict(CONFIG, **(config or {}))
    use = set(datasets) if sources is None else set(sources) & set(datasets)
    ds = {k: v for k, v in datasets.items() if k in use}
    alerts, skipped = [], []
    for r in RULES:
        if not set(r.required) <= use:
            skipped.append(r.key)
            continue
        alerts.extend(r.func(ds, c))
    return RunResult(alerts, skipped, sorted(use))


def classify(alert: Alert, truth: dict[str, dict]) -> str:
    """TP = touches its own planted scenario; CROSS = touches another planted scenario; FP = benign only."""
    ids = set(alert.event_ids)
    if ids & set(truth.get(alert.rule, {}).get("event_ids", [])):
        return "TP"
    if any(ids & set(t["event_ids"]) for t in truth.values()):
        return "CROSS"
    return "FP"


def scorecard(result: RunResult, truth: dict[str, dict]) -> list[dict]:
    rows = []
    for r in RULES:
        mine = [a for a in result.alerts if a.rule == r.key]
        kinds = Counter(classify(a, truth) for a in mine)
        tps = [a for a in mine if classify(a, truth) == "TP"]
        rows.append({
            "key": r.key, "attack": r.attack, "group": r.group, "ran": r.key not in result.skipped,
            "detected": bool(tps), "alerts": len(mine), "tp": kinds["TP"], "cross": kinds["CROSS"], "fp": kinds["FP"],
            "precision": (kinds["TP"] + kinds["CROSS"]) / len(mine) if mine else None,
            "severity": max((a.severity for a in tps), key=SEVERITY_ORDER.get, default="-"),
            "sources": sorted({s for a in tps for s in a.sources}) or list(r.required),
            "attck": r.attck,
        })
    return rows
