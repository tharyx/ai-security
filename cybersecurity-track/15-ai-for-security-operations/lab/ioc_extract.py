"""(b) IOC extraction: messy alert text -> refang -> extract -> filter -> dedupe -> STIX 2.1 bundle.

Why code and not "ask the LLM for the IOCs"? Models are good at reading messy text,
but they drop characters, invent hashes and silently "fix" defanged values. The
pattern used in good SOC tools is: let the model *point at* the evidence if you like,
then extract and validate with deterministic code like this.

Everything in the fixtures is fake. Attacker IPs use documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so the production default drops them;
the lab passes ``keep_documentation=True`` on purpose.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
# A tiny TLD allowlist for the lab. Real tools use the Public Suffix List.
KNOWN_TLDS = {"example", "com", "net", "org", "in", "io", "co", "info", "biz", "xyz", "top", "ru", "cn"}
# Things that look like domains but are file names. Note: .zip and .mov are ALSO real TLDs;
# dropping them is a trade-off you must document.
FILE_EXTS = {"exe", "dll", "pdf", "zip", "txt", "doc", "docx", "xls", "xlsx", "js", "ps1", "bat",
             "lnk", "iso", "png", "jpg", "eml", "sys", "tmp", "log", "mov"}

REFANG_RULES = [
    (re.compile(r"\bhxxp(s?)", re.I), r"http\1"),
    (re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*\.\s*\}", re.I), "."),
    (re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", re.I), "@"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[://\]"), "://"),
]

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\])]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b", re.I)
HASH_RE = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)
HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}
# Hashes of empty input: they show up whenever a tool hashes a zero-byte file. Never an IOC.
JUNK_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e",                                  # MD5("")
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",                          # SHA-1("")
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA-256("")
}

IOC_TYPES = ("ipv4", "domain", "url", "email", "md5", "sha1", "sha256")


def refang(text: str) -> str:
    for rx, repl in REFANG_RULES:
        text = rx.sub(repl, text)
    return text


def defang(value: str, kind: str) -> str:
    """Make a value safe to paste into tickets, chat and reports (not clickable)."""
    if kind in ("md5", "sha1", "sha256"):
        return value
    if kind == "url":
        m = re.match(r"(?i)(https?|ftp)://([^/:?#]+)(.*)", value)
        scheme = m.group(1).lower().replace("http", "hxxp")
        return f"{scheme}://{m.group(2).replace('.', '[.]')}{m.group(3)}"
    if kind == "email":
        local, dom = value.split("@", 1)
        return f"{local}[@]{dom.replace('.', '[.]')}"
    return value.replace(".", "[.]")


@dataclass
class IOCReport:
    iocs: dict[str, list[str]] = field(default_factory=lambda: {t: [] for t in IOC_TYPES})
    seen: Counter = field(default_factory=Counter)          # (type, value) -> occurrences
    dropped: list[tuple[str, str]] = field(default_factory=list)  # (value, reason)

    def all(self) -> list[tuple[str, str]]:
        return [(t, v) for t in IOC_TYPES for v in self.iocs[t]]

    def total(self) -> int:
        return sum(len(v) for v in self.iocs.values())


def _ip_drop_reason(ip: str, keep_documentation: bool, allowlisted_ips: tuple[str, ...] = ()) -> str | None:
    if ip in allowlisted_ips:
        return "allowlisted (own scanner)"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid IPv4 (octet > 255)"
    if any(addr in n for n in DOC_NETS):
        return None if keep_documentation else "documentation range (RFC 5737)"
    if addr.is_loopback:
        return "loopback"
    if addr.is_private or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        return "private/internal range"
    return None


def _domain_drop_reason(dom: str, internal_suffixes: tuple[str, ...]) -> str | None:
    tld = dom.rsplit(".", 1)[-1]
    if tld in FILE_EXTS:
        return "file name, not a domain"
    if tld not in KNOWN_TLDS:
        return "unknown TLD (not a domain)"
    if any(dom == s or dom.endswith("." + s) for s in internal_suffixes):
        return "internal domain (allowlisted)"
    return None


def extract_iocs(text: str, *, keep_documentation: bool = False,
                 internal_suffixes: tuple[str, ...] = ("corp.example",),
                 allowlisted_ips: tuple[str, ...] = ()) -> IOCReport:
    rep = IOCReport()
    clean = refang(text)
    found: list[tuple[str, str]] = []

    def drop(value: str, reason: str) -> None:
        if (value, reason) not in rep.dropped:
            rep.dropped.append((value, reason))

    for m in URL_RE.finditer(clean):
        url = m.group(0).rstrip(".,;:")
        p = re.match(r"(?i)(https?|ftp)://([^/:?#]+)(.*)", url)
        host = p.group(2).lower()
        url = f"{p.group(1).lower()}://{host}{p.group(3)}"
        if IPV4_RE.fullmatch(host):
            reason = _ip_drop_reason(host, keep_documentation, allowlisted_ips)
        else:
            reason = _domain_drop_reason(host, internal_suffixes)
        if reason:
            drop(url, reason)
        else:
            found.append(("url", url))
    for m in EMAIL_RE.finditer(clean):
        email = m.group(0).lower()
        reason = _domain_drop_reason(email.split("@", 1)[1], internal_suffixes)
        if reason:
            drop(email, reason)
        else:
            found.append(("email", email))
    for m in IPV4_RE.finditer(clean):
        reason = _ip_drop_reason(m.group(0), keep_documentation, allowlisted_ips)
        if reason:
            drop(m.group(0), reason)
        else:
            found.append(("ipv4", m.group(0)))
    for m in DOMAIN_RE.finditer(clean):
        dom = m.group(0).lower()
        if IPV4_RE.fullmatch(dom):
            continue
        reason = _domain_drop_reason(dom, internal_suffixes)
        if reason:
            drop(dom, reason)
        else:
            found.append(("domain", dom))
    for m in HASH_RE.finditer(clean):
        h = m.group(0).lower()
        if h in JUNK_HASHES:
            drop(h, "hash of empty input")
        else:
            found.append((HASH_KIND[len(h)], h))

    for kind, value in found:
        rep.seen[(kind, value)] += 1
        if value not in rep.iocs[kind]:
            rep.iocs[kind].append(value)
    for kind in IOC_TYPES:
        rep.iocs[kind].sort()
    return rep


# ---- STIX 2.1 ---------------------------------------------------------------------------

PATTERN_PATH = {
    "ipv4": "ipv4-addr:value", "domain": "domain-name:value", "url": "url:value",
    "email": "email-addr:value", "md5": "file:hashes.MD5", "sha1": "file:hashes.'SHA-1'",
    "sha256": "file:hashes.'SHA-256'",
}
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
ID_RE = re.compile(r"^(?P<type>[a-z0-9-]+)--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
PATTERN_RE = re.compile(
    r"^\[(ipv4-addr:value|domain-name:value|url:value|email-addr:value|"
    r"file:hashes\.(?:MD5|'SHA-1'|'SHA-256')) = '((?:[^'\\]|\\.)*)'\]$")


def _det_uuid4(seed: str) -> str:
    """UUIDv4-shaped but derived from a hash, so lab output repeats. Real producers use random v4."""
    return str(uuid.UUID(bytes=hashlib.sha256(seed.encode()).digest()[:16], version=4))


def stix_pattern(kind: str, value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"[{PATTERN_PATH[kind]} = '{escaped}']"


def to_stix_bundle(rep: IOCReport, created: str = "2026-11-12T09:00:00.000Z",
                   source: str = "SOC-2026-11-4471") -> dict:
    objects = []
    for kind, value in rep.all():
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{_det_uuid4(kind + ':' + value)}",
            "created": created,
            "modified": created,
            "name": f"{kind} seen in {source}",
            "indicator_types": ["malicious-activity"],
            "pattern": stix_pattern(kind, value),
            "pattern_type": "stix",
            "valid_from": created,
            "labels": ["training-fake-data"],
        })
    return {"type": "bundle", "id": f"bundle--{_det_uuid4('bundle:' + source)}", "objects": objects}


def validate_bundle(bundle: dict) -> list[str]:
    """Shape checks a consumer (TIP, Sentinel TI upload) would also make. Not a full STIX validator."""
    errors = []
    if bundle.get("type") != "bundle":
        errors.append("bundle.type must be 'bundle'")
    m = ID_RE.match(str(bundle.get("id", "")))
    if not m or m.group("type") != "bundle":
        errors.append("bundle.id must be bundle--<uuid>")
    if "spec_version" in bundle:
        errors.append("bundle must not carry spec_version in STIX 2.1")
    objs = bundle.get("objects")
    if not isinstance(objs, list) or not objs:
        return errors + ["bundle.objects must be a non-empty list"]
    ids = set()
    for o in objs:
        oid = str(o.get("id", ""))
        label = oid or "<no id>"
        for req in ("type", "spec_version", "id", "created", "modified", "pattern", "pattern_type", "valid_from"):
            if req not in o:
                errors.append(f"{label}: missing {req}")
        m = ID_RE.match(oid)
        if not m or m.group("type") != o.get("type"):
            errors.append(f"{label}: id must be '<type>--<uuidv4>' matching type")
        if oid in ids:
            errors.append(f"{label}: duplicate id")
        ids.add(oid)
        if o.get("spec_version") != "2.1":
            errors.append(f"{label}: spec_version must be '2.1'")
        for ts in ("created", "modified", "valid_from"):
            if ts in o and not TS_RE.match(str(o[ts])):
                errors.append(f"{label}: {ts} is not an RFC 3339 UTC timestamp")
        if o.get("created") and o.get("modified") and o["modified"] < o["created"]:
            errors.append(f"{label}: modified is earlier than created")
        if o.get("pattern_type") != "stix":
            errors.append(f"{label}: pattern_type must be 'stix' for this lab")
        pat = str(o.get("pattern", ""))
        if not PATTERN_RE.match(pat):
            errors.append(f"{label}: pattern is not a supported STIX comparison: {pat}")
        if "[.]" in pat or "hxxp" in pat.lower() or "[@]" in pat:
            errors.append(f"{label}: pattern contains a DEFANGED value; it will never match")
    return errors


# ---- mocked enrichment ------------------------------------------------------------------

def load_enrichment(path: Path | None = None) -> dict[str, dict]:
    return json.loads((path or FIXTURES / "enrichment_mock.json").read_text(encoding="utf-8"))["results"]


def enrich(value: str, mock: dict[str, dict]) -> str:
    """Verdict from a mocked multi-engine lookup. No data is NOT the same as clean."""
    r = mock.get(value)
    if r is None:
        return "unknown (no data; not 'clean')"
    if r["malicious"] >= 5:
        return f"malicious ({r['malicious']} engines, first seen {r['first_seen']})"
    if r["malicious"] or r["suspicious"]:
        return f"suspicious ({r['malicious']} malicious / {r['suspicious']} suspicious; needs analyst)"
    return f"no detections ({r['harmless']} harmless; still check context)"


def load_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")
