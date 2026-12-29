"""Approved AI tools: allow, redirect or block. The enforcement half of shadow-AI discovery.

secure_register.discover_shadow_ai() FINDS AI services that no registered system declares.
This module ENFORCES the approved-tools list at the egress point (web proxy / SSE / AI gateway)
and feeds what it sees back to discovery. One decision per request:

    ALLOW                approved tool, approved for this user's department and data class
    ALLOW_WITH_CONTROLS  approved only through the enterprise tenant or gateway (tenant header
                         matches), or a valid time-boxed exception: forwarded with controls
                         (tenant restriction, prompt DLP up to a class, logging)
    REDIRECT             unapproved tool (or the consumer tenant of an approved vendor) and an
                         approved alternative exists for this category and department: the user
                         gets a coaching page that points at the approved tool; logged
    BLOCK                unapproved with no alternative, data class too high (restricted data
                         never goes to a non-enterprise tenant), IP-literal or look-alike host
    PASS                 not AI traffic as far as the policy knows: normal web policy applies

The approved-tools list is driven by the AI system register: every tool names a register
system, and build_policy() honours it only while that system is live (pilot or production)
and, when gate decisions are supplied, approved by secure_register's release gate. The tool's
data-class limit is capped by the data classes the register says the system may process.

Pitfalls this code handles (and the tests prove):
  * substring matching ("chat.vendor.example" inside "notchat..." or "chat.vendor.example.evil.example")
    -> match the parsed host exactly or on a dot boundary;
  * URL tricks ("https://approved.example@evil.example/") -> parse with urllib, use .hostname;
  * IDN / punycode hosts -> normalise to ASCII, decode, and block look-alikes of approved names;
  * IP-literal access (dotted or decimal) bypasses every domain rule -> flag, block AI ranges/paths;
  * a different host of the same vendor (browser extension backend, alternate API host)
    -> not approved just because the vendor is; flagged as newly seen;
  * new AI domains the category feed does not know -> AI API path signal, treated as unapproved.

Real products (SSE / CASB / secure web gateways, browser controls, AI gateways) implement
categories, tenant restrictions and coaching pages in their own ways: verify product features
and header names with your vendor. Educational lab: FAKE data, hosts under .example only.
"""

import argparse
import copy
import ipaddress
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ALLOW = "ALLOW"
ALLOW_WITH_CONTROLS = "ALLOW_WITH_CONTROLS"
REDIRECT = "REDIRECT"
BLOCK = "BLOCK"
PASS = "PASS"
ACTIONS = [ALLOW, ALLOW_WITH_CONTROLS, REDIRECT, BLOCK, PASS]

# Handling labels used by DLP and the handling standard (cybersecurity track 17, lesson 03).
DATA_CLASSES = ["public", "internal", "confidential", "restricted"]
# The register uses privacy-flavoured classes; map them onto the handling labels.
REGISTER_TO_LABEL = {"public": "public", "internal": "internal", "confidential": "confidential",
                     "personal": "confidential", "sensitive_personal": "restricted"}
LIVE_STATUSES = {"pilot", "production"}
MAX_EXCEPTION_DAYS = 90
UNKNOWN_AI = "unknown_ai"
NOT_AI = "not_ai"
# Hosts with these flags are attacks or bypasses, not demand: keep them out of "evaluate for approval".
SUSPICIOUS_FLAGS = {"ip_literal", "lookalike", "embeds_approved_host"}

# A tiny confusables table (Cyrillic and Greek letters that look Latin). Real tools use the full
# Unicode confusables data (UTS #39); this is enough to show the idea.
CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u03bf": "o", "\u03b1": "a", "\u03bd": "v",
}
# Used only to GUESS a category for a discovery finding; a human confirms it.
CATEGORY_HINTS = [("chatbot", "chat_assistant"), ("chat", "chat_assistant"), ("meeting", "meeting_notes"),
                  ("notes", "meeting_notes"), ("transcri", "meeting_notes"), ("image", "image_generation"),
                  ("translat", "translation"), ("api", "llm_api")]


def rank(data_class: str) -> int:
    """Position of a handling label; anything unknown counts as restricted (fail closed)."""
    return DATA_CLASSES.index(data_class) if data_class in DATA_CLASSES else len(DATA_CLASSES) - 1


# --------------------------------------------------------------------------- host parsing
class HostError(ValueError):
    pass


@dataclass
class ParsedHost:
    host: str               # ASCII (punycode), lower case, no port, no trailing dot
    is_ip: bool = False
    idn: bool = False
    unicode_form: str = ""  # the decoded IDN, for look-alike checks


def parse_host(value: str) -> ParsedHost:
    """Turn a host, host:port or URL into one canonical host. Raises HostError if it is not one."""
    raw = (value or "").strip()
    if not raw:
        raise HostError("empty host")
    hostname = urlsplit(raw if "//" in raw else "//" + raw).hostname  # handles user@host, [v6]:port
    if not hostname:
        raise HostError(f"no host in {raw!r}")
    hostname = hostname.rstrip(".").lower()
    try:
        return ParsedHost(str(ipaddress.ip_address(hostname)), is_ip=True)
    except ValueError:
        pass
    if hostname.isdigit() and int(hostname) < 2 ** 32:  # decimal IPv4, e.g. 3325256728
        return ParsedHost(str(ipaddress.ip_address(int(hostname))), is_ip=True)
    idn = not hostname.isascii()
    try:
        ascii_host = hostname.encode("idna").decode("ascii") if idn else hostname
    except UnicodeError as exc:
        raise HostError(f"invalid IDN {raw!r}") from exc
    labels = ascii_host.split(".")
    if any(not lab or not all(c.isalnum() or c == "-" for c in lab) for lab in labels):
        raise HostError(f"invalid host {raw!r}")
    idn = idn or any(lab.startswith("xn--") for lab in labels)
    unicode_form = ""
    if idn:
        try:
            unicode_form = ascii_host.encode("ascii").decode("idna")
        except UnicodeError:
            unicode_form = ascii_host
    return ParsedHost(ascii_host, idn=idn, unicode_form=unicode_form)


def host_matches(pattern: str, host: str) -> bool:
    """Exact host or a subdomain of it, on a dot boundary. Both sides must be canonical."""
    return host == pattern or host.endswith("." + pattern)


def naive_matches(pattern: str, host: str) -> bool:
    """The VULNERABLE matcher many first drafts use. Kept only so tests can show why it fails."""
    return pattern in host


def skeleton(text: str) -> str:
    return "".join(CONFUSABLES.get(c, c) for c in text)


# --------------------------------------------------------------------------- policy objects
@dataclass
class Tool:
    id: str
    name: str
    register_id: str
    category: str
    hosts: list
    depts: list
    max_data_class: str
    coach_url: str
    tenant_header: str = ""
    tenant_value: str = ""
    effective: bool = True
    not_effective_reason: str = ""

    def allows_dept(self, dept: str) -> bool:
        return "*" in self.depts or dept in self.depts


@dataclass
class PolicyException:
    id: str
    user: str
    host: str
    reason: str
    requested_by: str
    approved_by: str
    starts: date
    expires: date
    max_data_class: str


@dataclass
class Policy:
    as_of: date
    tools: list
    category_feed: dict
    vendor_domains: dict
    ai_ip_ranges: list           # [(ip_network, vendor)]
    ai_path_signals: list
    exceptions: list             # valid exceptions only
    exception_problems: list = field(default_factory=list)  # [(exception id, problem)]
    host_rules: dict = field(default_factory=dict)          # from human-approved proposals
    warnings: list = field(default_factory=list)

    # -- lookups -------------------------------------------------------------
    def match_tool(self, host: str):
        """The most specific tool whose host list matches (effective or not)."""
        best, best_len = None, -1
        for t in self.tools:
            for pattern in t.hosts:
                if host_matches(pattern, host) and len(pattern) > best_len:
                    best, best_len = t, len(pattern)
        return best

    def alternative(self, category: str, dept: str, exclude: str = ""):
        for t in sorted(self.tools, key=lambda t: t.id):
            if t.effective and t.category == category and t.allows_dept(dept) and t.id != exclude:
                return t
        return None

    def _longest(self, mapping: dict, host: str):
        hits = [k for k in mapping if host_matches(k, host)]
        return max(hits, key=len) if hits else None

    def categorize(self, host: str, ai_path: bool, tool):
        """Return (category or None, reason, extra flags) for a host that is not an approved tool."""
        rule = self._longest(self.host_rules, host)
        if rule:
            return self.host_rules[rule]["category"], f"host rule for {rule} (approved proposal)", []
        if tool is not None:
            return tool.category, f"{tool.id} not usable: {tool.not_effective_reason}", []
        feed = self._longest(self.category_feed, host)
        if feed:
            return self.category_feed[feed], f"category feed: {self.category_feed[feed]}", []
        vendor = self._longest(self.vendor_domains, host)
        if vendor:
            return (UNKNOWN_AI, f"unlisted host of AI vendor {self.vendor_domains[vendor]}",
                    ["same_vendor_unlisted_host", "newly_seen"])
        if ai_path:
            return UNKNOWN_AI, "AI API path on an uncategorised host", ["newly_seen"]
        return None, "not a known AI service", []

    def ip_vendor(self, ip: str) -> str:
        addr = ipaddress.ip_address(ip)
        return next((v for net, v in self.ai_ip_ranges if addr.version == net.version and addr in net), "")

    def known_names(self) -> list:
        names = {h for t in self.tools for h in t.hosts} | set(self.vendor_domains)
        names |= {h for h, c in self.category_feed.items() if c != NOT_AI}
        return sorted(names, key=len, reverse=True)

    def lookalike_target(self, unicode_host: str) -> str:
        sk = skeleton(unicode_host)
        if sk == unicode_host:
            return ""
        return next((n for n in self.known_names() if host_matches(n, sk)), "")

    def embedded_approved_host(self, host: str) -> str:
        """'chat.vendor.example.evil.example' carries an approved name as a prefix of labels."""
        for t in self.tools:
            for h in t.hosts:
                if host.startswith(h + ".") and not host_matches(h, host):
                    return h
        return ""

    def active_exception(self, user: str, host: str):
        for ex in self.exceptions:
            if ex.user == user and host_matches(ex.host, host) and ex.starts <= self.as_of <= ex.expires:
                return ex
        return None


@dataclass
class Request:
    user: str
    dept: str
    host: str
    path: str = "/"
    tenant: str = ""
    data_class: str = "internal"
    bytes_out: int = 0
    time: str = ""


@dataclass
class Decision:
    action: str
    host: str
    reason: str
    tool_id: str = ""
    category: str = ""
    redirect_to: str = ""
    redirect_tool: str = ""
    controls: list = field(default_factory=list)
    flags: list = field(default_factory=list)
    exception_id: str = ""


# --------------------------------------------------------------------------- building the policy
def register_records(raw_systems: list, decisions: dict = None) -> list:
    """Reduce register system cards (and optional gate decisions) to what the policy needs."""
    out = []
    for s in raw_systems:
        rec = {"id": s.get("id"), "status": s.get("status"), "data_classes": list(s.get("data_classes", []))}
        if decisions and s.get("id") in decisions:
            rec["decision"] = decisions[s["id"]]
        out.append(rec)
    return out


def validate_exception(ex: PolicyException, as_of: date) -> list:
    problems = []
    if not ex.approved_by.strip():
        problems.append("no approver")
    elif ex.approved_by.strip().lower() in {ex.requested_by.strip().lower(), ex.user.strip().lower()}:
        problems.append("approver is the requester or the user (self-approval)")
    if ex.expires < as_of:
        problems.append(f"expired on {ex.expires.isoformat()}")
    if (ex.expires - ex.starts).days > MAX_EXCEPTION_DAYS:
        problems.append(f"longer than {MAX_EXCEPTION_DAYS} days")
    if rank(ex.max_data_class) >= rank("restricted"):
        problems.append("restricted data can never be excepted to an unapproved tool")
    return problems


def build_policy(config: dict, register: list, as_of: date = None) -> Policy:
    """Join the approved-tools list to the register and validate exceptions."""
    as_of = as_of or date.fromisoformat(config["as_of"])
    reg = {r["id"]: r for r in register}
    tools, warnings = [], []
    for raw in config["approved_tools"]:
        t = Tool(id=raw["id"], name=raw["name"], register_id=raw.get("register_id", ""),
                 category=raw["category"], hosts=[parse_host(h).host for h in raw["hosts"]],
                 depts=list(raw.get("depts", [])), max_data_class=raw.get("max_data_class", "internal"),
                 coach_url=raw.get("coach_url", ""), tenant_header=raw.get("tenant_header", ""),
                 tenant_value=raw.get("tenant_value", ""))
        rec = reg.get(t.register_id)
        if rec is None:
            t.effective, t.not_effective_reason = False, f"register system {t.register_id or '(none)'} not found"
        elif rec.get("status") not in LIVE_STATUSES:
            t.effective, t.not_effective_reason = False, f"register {t.register_id} status is {rec.get('status')}"
        elif "decision" in rec and not str(rec["decision"]).startswith("APPROVED"):
            t.effective, t.not_effective_reason = False, f"register {t.register_id} gate decision {rec['decision']}"
        if rec is not None:
            labels = [REGISTER_TO_LABEL.get(c, "restricted") for c in rec.get("data_classes", [])] or ["public"]
            cap = max(labels, key=rank)
            if rank(t.max_data_class) > rank(cap):
                warnings.append(f"{t.id}: max_data_class {t.max_data_class} capped to {cap} "
                                f"(register {t.register_id} data classes)")
                t.max_data_class = cap
        tools.append(t)

    valid, problems = [], []
    for raw in config.get("exceptions", []):
        ex = PolicyException(id=raw["id"], user=raw["user"], host=parse_host(raw["host"]).host,
                             reason=raw.get("reason", ""), requested_by=raw.get("requested_by", ""),
                             approved_by=raw.get("approved_by", ""), starts=date.fromisoformat(raw["starts"]),
                             expires=date.fromisoformat(raw["expires"]),
                             max_data_class=raw.get("max_data_class", "public"))
        found = validate_exception(ex, as_of)
        if found:
            problems += [(ex.id, p) for p in found]
        else:
            valid.append(ex)

    return Policy(
        as_of=as_of, tools=tools,
        category_feed={parse_host(h).host: c for h, c in config.get("category_feed", {}).items()},
        vendor_domains={parse_host(h).host: v for h, v in config.get("vendor_domains", {}).items()},
        ai_ip_ranges=[(ipaddress.ip_network(n), v) for n, v in config.get("ai_ip_ranges", {}).items()],
        ai_path_signals=list(config.get("ai_path_signals", [])),
        exceptions=valid, exception_problems=problems, warnings=warnings)


# --------------------------------------------------------------------------- the decision
def evaluate(policy: Policy, req: Request) -> Decision:
    try:
        ph = parse_host(req.host)
    except HostError as exc:
        return Decision(BLOCK, req.host, f"unparseable host ({exc})", flags=["bad_host"])
    host, flags = ph.host, []
    dc = req.data_class
    if dc not in DATA_CLASSES:
        flags.append("unknown_data_class")
        dc = "restricted"
    ai_path = any(req.path.startswith(sig) for sig in policy.ai_path_signals)

    if ph.is_ip:
        flags.append("ip_literal")
        vendor = policy.ip_vendor(host)
        if vendor or ai_path:
            where = f"an AI provider range ({vendor})" if vendor else "an AI API path"
            return Decision(BLOCK, host, f"IP-literal access to {where}: host and tenant rules cannot apply; "
                                         "use the approved host name", category=UNKNOWN_AI, flags=flags)
        return Decision(PASS, host, "IP literal without AI signal: normal web policy (flagged)", flags=flags)

    if ph.idn:
        flags.append("idn")
        target = policy.lookalike_target(ph.unicode_form)
        if target:
            flags.append("lookalike")
            return Decision(BLOCK, host, f"IDN look-alike of {target}", category=UNKNOWN_AI, flags=flags)

    embedded = policy.embedded_approved_host(host)
    if embedded:
        flags.append("embeds_approved_host")
        return Decision(BLOCK, host, f"host starts with approved name {embedded} but belongs to another domain",
                        category=UNKNOWN_AI, flags=flags)

    tool = policy.match_tool(host)
    if tool is not None and tool.effective:
        return _approved(req, tool, host, dc, flags, policy)

    category, why, extra = policy.categorize(host, ai_path, tool)
    flags += extra
    if category is None or category == NOT_AI:
        return Decision(PASS, host, why, category=category or "", flags=flags)
    return _unapproved(policy, req, host, category, why, dc, flags)


def _approved(req: Request, tool: Tool, host: str, dc: str, flags: list, policy: Policy) -> Decision:
    base = {"host": host, "tool_id": tool.id, "category": tool.category, "flags": flags}
    if not tool.allows_dept(req.dept):
        alt = policy.alternative(tool.category, req.dept, exclude=tool.id)
        if alt and dc != "restricted":
            return Decision(REDIRECT, reason=f"{tool.id} is not approved for {req.dept}; use {alt.id}",
                            redirect_to=alt.coach_url, redirect_tool=alt.id, **base)
        return Decision(BLOCK, reason=f"{tool.id} is approved for {', '.join(tool.depts)}, not {req.dept}; "
                                      "request access through AI intake", **base)
    if tool.tenant_value and req.tenant != tool.tenant_value:
        flags.append("non_enterprise_tenant")
        if dc == "restricted":
            return Decision(BLOCK, reason="restricted data to a non-enterprise tenant", **base)
        return Decision(REDIRECT, reason=f"personal or consumer tenant of {tool.name}: sign in with the "
                                         "enterprise tenant", redirect_to=tool.coach_url, redirect_tool=tool.id,
                        **base)
    if rank(dc) > rank(tool.max_data_class):
        flags.append("data_class_too_high")
        return Decision(BLOCK, reason=f"data class {dc} is above the {tool.id} limit ({tool.max_data_class})",
                        **base)
    if tool.tenant_value:
        controls = [f"tenant restriction {tool.tenant_header}={tool.tenant_value}",
                    f"prompt DLP up to {tool.max_data_class}", "log prompts and uploads"]
        return Decision(ALLOW_WITH_CONTROLS, reason=f"{tool.id} via the enterprise tenant", controls=controls,
                        **base)
    return Decision(ALLOW, reason=f"approved tool {tool.id}", **base)


def _unapproved(policy: Policy, req: Request, host: str, category: str, why: str, dc: str,
                flags: list) -> Decision:
    base = {"host": host, "category": category, "flags": flags}
    if dc == "restricted":
        flags.append("data_class_too_high")
        return Decision(BLOCK, reason=f"restricted data never goes to a non-enterprise AI service ({why})", **base)
    ex = policy.active_exception(req.user, host)
    if ex is not None:
        if rank(dc) <= rank(ex.max_data_class):
            controls = [f"exception {ex.id} (approved by {ex.approved_by}) expires {ex.expires.isoformat()}",
                        f"prompt DLP up to {ex.max_data_class}", "log prompts and uploads"]
            return Decision(ALLOW_WITH_CONTROLS, reason=f"time-boxed exception {ex.id}", controls=controls,
                            exception_id=ex.id, **base)
        flags.append("data_class_too_high")
        return Decision(BLOCK, reason=f"data class {dc} above exception {ex.id} limit ({ex.max_data_class})",
                        exception_id=ex.id, **base)
    rule = policy._longest(policy.host_rules, host)
    if rule and policy.host_rules[rule].get("action") == BLOCK:
        return Decision(BLOCK, reason=f"pinned BLOCK by approved proposal ({why})", **base)
    alt = policy.alternative(category, req.dept)
    if alt is not None:
        return Decision(REDIRECT, reason=f"unapproved ({why}); approved alternative {alt.id}",
                        redirect_to=alt.coach_url, redirect_tool=alt.id, **base)
    flags.append("no_alternative")
    return Decision(BLOCK, reason=f"unapproved ({why}); no approved {category} tool for {req.dept}", **base)


# --------------------------------------------------------------------------- logs and the report
def parse_log_line(line: str) -> Request:
    """Synthetic proxy log: ``<time> user= dept= host= path= tenant= class= bytes_out=`` (a superset
    of the format discover_shadow_ai() reads, so the same log feeds both)."""
    parts = line.split()
    kv = dict(p.split("=", 1) for p in parts if "=" in p)
    tenant = kv.get("tenant", "")
    return Request(user=kv.get("user", "?"), dept=kv.get("dept", "?"), host=kv.get("host", ""),
                   path=kv.get("path", "/"), tenant="" if tenant == "-" else tenant,
                   data_class=kv.get("class", "internal"), bytes_out=int(kv.get("bytes_out", 0) or 0),
                   time=parts[0] if parts and "=" not in parts[0] else "")


def run_log(policy: Policy, lines: list) -> list:
    rows = []
    for line in lines:
        if line.strip() and not line.lstrip().startswith("#"):
            req = parse_log_line(line)
            rows.append((req, evaluate(policy, req)))
    return rows


def egress_report(rows: list, min_users: int = 2, top: int = 5) -> dict:
    actions = Counter(d.action for _, d in rows)
    per_dept, per_user = defaultdict(Counter), defaultdict(Counter)
    hosts = defaultdict(lambda: {"requests": 0, "users": set(), "depts": set(), "bytes_out": 0,
                                 "actions": Counter(), "category": "", "flags": set()})
    gaps = defaultdict(lambda: {"users": set(), "depts": set(), "hosts": set()})
    flags = Counter()
    redirects, adopted = [], set()
    for req, d in rows:
        flags.update(d.flags)
        if d.action in (REDIRECT, BLOCK):
            per_dept[req.dept][d.action] += 1
            per_user[req.user][d.action] += 1
        if d.action in (REDIRECT, BLOCK) and not d.tool_id:  # unapproved services only
            h = hosts[d.host]
            h["requests"] += 1
            h["users"].add(req.user)
            h["depts"].add(req.dept)
            h["bytes_out"] += req.bytes_out
            h["actions"][d.action] += 1
            h["category"] = d.category
            h["flags"] |= set(d.flags)
            if "no_alternative" in d.flags:
                g = gaps[d.category]
                g["users"].add(req.user)
                g["depts"].add(req.dept)
                g["hosts"].add(d.host)
        if d.action == REDIRECT and d.redirect_tool:
            if (req.user, d.redirect_tool) not in redirects:
                redirects.append((req.user, d.redirect_tool))
        if d.action in (ALLOW, ALLOW_WITH_CONTROLS) and (req.user, d.tool_id) in redirects:
            adopted.add((req.user, d.tool_id))

    def host_row(name, h):
        return {"host": name, "category": h["category"], "users": len(h["users"]), "depts": sorted(h["depts"]),
                "requests": h["requests"], "bytes_out": h["bytes_out"], "actions": dict(h["actions"])}

    ranked = sorted(hosts.items(), key=lambda kv: (-len(kv[1]["users"]), -kv[1]["requests"], kv[0]))
    evaluate_rows = [host_row(n, h) for n, h in ranked
                     if not h["flags"] & SUSPICIOUS_FLAGS and h["category"] != UNKNOWN_AI
                     and (len(h["users"]) >= min_users or len(h["depts"]) >= 2)]
    coached, blocked = actions[REDIRECT], actions[BLOCK]
    return {
        "requests": len(rows),
        "actions": {a: actions[a] for a in ACTIONS},
        "per_dept": {k: dict(v) for k, v in sorted(per_dept.items())},
        "per_user": {k: dict(v) for k, v in sorted(per_user.items())},
        "top_unapproved": [host_row(n, h) for n, h in ranked[:top]],
        "evaluate_for_approval": evaluate_rows,
        "category_gaps": {c: {"users": len(g["users"]), "depts": sorted(g["depts"]), "hosts": sorted(g["hosts"])}
                          for c, g in sorted(gaps.items(), key=lambda kv: (-len(kv[1]["users"]), kv[0]))},
        "coaching_ratio": round(coached / (coached + blocked), 2) if coached + blocked else None,
        "redirect_adoption": {"redirected": len(redirects), "adopted": len(adopted),
                              "rate": round(len(adopted) / len(redirects), 2) if redirects else None},
        "newly_seen": sorted({d.host for _, d in rows if "newly_seen" in d.flags}),
        "flags": dict(sorted(flags.items())),
        "exceptions_used": sorted({d.exception_id for _, d in rows if d.exception_id}),
    }


# --------------------------------------------------------------------------- closing the loop
def guess_category(policy: Policy, host: str, service_label: str) -> tuple:
    feed = policy._longest(policy.category_feed, host)
    if feed:
        return policy.category_feed[feed], "category feed"
    label = service_label.lower()
    for hint, category in CATEGORY_HINTS:
        if hint in label:
            return category, f"guessed from discovery label '{service_label}' (human confirms)"
    return UNKNOWN_AI, "no category: human classifies"


def propose_policy_entries(shadow_findings: list, policy: Policy, min_users: int = 2) -> list:
    """Turn discover_shadow_ai() output into PROPOSED host rules. Nothing changes until a human
    approves a proposal (apply_proposals)."""
    proposals = []
    for f in shadow_findings:
        host = parse_host(f["host"]).host
        tool = policy.match_tool(host)
        if tool is not None and tool.effective:
            continue  # already an approved tool; the register just has not declared the domain
        category, source = guess_category(policy, host, f.get("service", ""))
        depts = list(f.get("depts", []))
        alts = {d: policy.alternative(category, d) for d in depts}
        missing = sorted(d for d, a in alts.items() if a is None)
        action = REDIRECT if depts and not missing else BLOCK
        proposals.append({
            "id": f"PROP-{len(proposals) + 1:02d}", "host": host, "category": category, "category_source": source,
            "proposed_action": action,
            "redirect_to": sorted({a.id for a in alts.values() if a is not None}),
            "why": (f"approved alternative exists for {', '.join(depts)}" if action == REDIRECT
                    else f"no approved {category} tool for {', '.join(missing) or 'any department'}"),
            "evaluate_for_approval": f.get("users", 0) >= min_users or len(depts) >= 2,
            "evidence": {"users": f.get("users", 0), "depts": depts, "requests": f.get("requests", 0),
                         "bytes_out": f.get("bytes_out", 0)},
            "status": "PROPOSED", "proposed_by": "shadow-ai-discovery", "approved_by": "",
        })
    return proposals


def apply_proposals(policy: Policy, proposals: list) -> tuple:
    """Return (new policy, applied ids, rejected [(id, why)]). Only human-approved proposals apply."""
    new = copy.deepcopy(policy)
    applied, rejected = [], []
    for p in proposals:
        approver = (p.get("approved_by") or "").strip()
        if p.get("status") != "APPROVED":
            rejected.append((p["id"], f"status {p.get('status')}"))
        elif not approver or approver.lower() == (p.get("proposed_by") or "").lower():
            rejected.append((p["id"], "needs a human approver who is not the proposer"))
        else:
            new.host_rules[p["host"]] = {"category": p["category"], "action": p["proposed_action"]}
            applied.append(p["id"])
    return new, applied, rejected


def discovery_feed_update(rows: list, known_domains) -> dict:
    """AI hosts the egress policy saw that discovery does not know yet: add them to its list."""
    out = {}
    for _, d in rows:
        if d.action == PASS or not d.category or d.category == NOT_AI or set(d.flags) & SUSPICIOUS_FLAGS:
            continue
        if d.host not in known_domains:
            out.setdefault(d.host, f"seen by egress policy ({d.category})")
    return dict(sorted(out.items()))


# --------------------------------------------------------------------------- CLI
def load_config(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main() -> None:
    """Decide one request against the fixture policy (register status only, no release gate).

    python 07-ai-governance/lab/ai_egress_policy.py --host chat.free-ai-tool.example --dept finance
    """
    import yaml  # the register fixtures are YAML; the policy itself is stdlib only

    fix = Path(__file__).with_name("fixtures")
    p = argparse.ArgumentParser(description="Decide one AI egress request.")
    p.add_argument("--host", required=True, help="host name or URL")
    p.add_argument("--user", default="user001")
    p.add_argument("--dept", default="engineering")
    p.add_argument("--data-class", default="internal", choices=DATA_CLASSES)
    p.add_argument("--tenant", default="")
    p.add_argument("--path", default="/")
    args = p.parse_args()
    config = load_config(fix / "ai_egress_policy.json")
    systems = yaml.safe_load((fix / "systems_governed.yaml").read_text(encoding="utf-8"))
    policy = build_policy(config, register_records(systems + config.get("new_system_cards", [])))
    d = evaluate(policy, Request(args.user, args.dept, args.host, args.path, args.tenant, args.data_class))
    print(f"{d.action} {d.host} tool={d.tool_id or '-'} category={d.category or '-'}")
    print(f"  reason   {d.reason}")
    if d.redirect_to:
        print(f"  coach    {d.redirect_to}")
    for c in d.controls:
        print(f"  control  {c}")
    if d.flags:
        print(f"  flags    {', '.join(d.flags)}")


if __name__ == "__main__":
    main()
