"""(a) AI-assisted continuous recon pipeline over a FAKE scope.

Steps: discover -> enforce scope -> resolve -> probe (rate-limited) -> classify -> prioritise -> diff.

Everything comes from JSON fixtures (fake certificate-transparency names, fake DNS
answers, fake HTTP probe results). Nothing touches the network. The "AI" is a
deterministic stub that suggests extra host names, the way an LLM would after
reading the scope and the first results. Some suggestions are out of scope on
purpose: the scope gate must reject them, whoever suggested them.

Only test systems you own or have written permission to test.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"

# Points added per tag. Simple and explainable on purpose: you must be able to
# defend every number to the client.
TAG_POINTS = {
    "internet_facing": 10,
    "dangling_cname": 60,      # possible subdomain takeover
    "admin_panel": 60,         # admin login reachable from the internet
    "ci_cd_exposed": 50,       # build server reachable from the internet
    "no_auth": 30,             # content served without any authentication
    "api_docs_exposed": 20,    # Swagger / OpenAPI published
    "non_production": 15,      # staging / dev / test: weaker controls, real data often
    "stale": 10,               # not seen for a long time: forgotten, unpatched
    "version_disclosed": 5,
    "internal_ip_in_public_dns": 5,
}
NON_PROD_WORDS = ("staging", "dev", "test", "uat", "beta")
STALE_DAYS = 180


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def normalise(host: str) -> str:
    return host.strip().lower().rstrip(".")


# ---------------------------------------------------------------- scope gate

def in_scope(host: str, scope: dict) -> tuple[bool, str]:
    """Return (allowed, reason). Exclusions win over inclusions. Dot-boundary suffix match."""
    h = normalise(host)
    if "*" in h or not h:
        return False, "wildcards and empty names are never probed"
    if h in {normalise(x) for x in scope.get("excluded_hosts", [])}:
        return False, "explicitly excluded: " + scope.get("excluded_reason", {}).get(h, "see rules of engagement")
    for dom in scope["in_scope_domains"]:
        d = normalise(dom)
        if h == d or h.endswith("." + d):
            return True, f"matches {d}"
    return False, "not under an in-scope domain"


# ---------------------------------------------------------------- AI stub

class StubReconAI:
    """Stands in for an LLM that reads recon output and suggests more names to try.

    Deterministic: it returns the suggestions stored in the run fixture. A real model
    would invent similar-looking names, including look-alikes and third-party hosts.
    """

    name = "stub-recon-assistant"

    def __init__(self, run: dict):
        self._suggestions = list(run.get("ai_suggestions", []))

    def suggest_hosts(self, known: list[str]) -> list[str]:  # noqa: ARG002 - same signature as a real call
        return list(self._suggestions)


# ---------------------------------------------------------------- rate limiter

@dataclass
class RateLimiter:
    """Virtual clock: no real sleeping, but the run duration is what a polite run would take."""

    requests_per_second: float
    max_probes_per_host: int
    max_probes_per_run: int
    clock: float = 0.0
    per_host: dict[str, int] = field(default_factory=dict)
    total: int = 0

    def allow(self, host: str) -> bool:
        if self.total >= self.max_probes_per_run:
            return False
        if self.per_host.get(host, 0) >= self.max_probes_per_host:
            return False
        self.per_host[host] = self.per_host.get(host, 0) + 1
        self.total += 1
        self.clock += 1.0 / self.requests_per_second
        return True


# ---------------------------------------------------------------- pipeline

@dataclass
class Asset:
    host: str
    sources: list[str]
    dns: dict | None = None
    http: dict | None = None
    tags: list[str] = field(default_factory=list)
    score: int = 0
    tier: str = "P3"
    status: str = "active"          # active | unresolved | not_probed | deferred


@dataclass
class ReconResult:
    run_id: str
    assets: dict[str, Asset]
    rejected: list[tuple[str, str, list[str]]]   # host, reason, sources
    unverified_ai: list[str]                      # in scope but did not resolve
    probe_log: list[str]
    duration_s: float

    def ranked(self) -> list[Asset]:
        live = [a for a in self.assets.values() if a.status != "unresolved"]
        return sorted(live, key=lambda a: (-a.score, a.host))


def discover(run: dict, ai: StubReconAI | None = None) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}

    def add(h: str, src: str) -> None:
        srcs = found.setdefault(normalise(h), [])
        if src not in srcs:
            srcs.append(src)

    for h in run.get("ct_log", []):
        add(h, "ct")
    for h in run.get("dns_wordlist_hits", []):
        add(h, "dns_wordlist")
    if ai is not None:
        for h in ai.suggest_hosts(sorted(found)):
            add(h, "ai_suggestion")
    return found


RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _is_private(ip: str) -> bool:
    # Explicit RFC 1918 check. Python's is_private also counts the documentation
    # ranges (192.0.2.x, 198.51.100.x, 203.0.113.x) that this lab uses as "public".
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in RFC1918)


def classify(asset: Asset, last_seen_days: int | None) -> list[str]:
    tags: list[str] = []
    dns = asset.dns or {}
    http = asset.http or {}
    if dns.get("cname") and dns.get("cname_target_exists") is False:
        tags.append("dangling_cname")
    if dns.get("a") and _is_private(dns["a"]):
        tags.append("internal_ip_in_public_dns")
    elif dns:
        tags.append("internet_facing")
    title = http.get("title", "").lower()
    if "admin" in title or "console" in title:
        tags.append("admin_panel")
    if "ci_cd" in http.get("notes", []):
        tags.append("ci_cd_exposed")
    if http and http.get("auth") == "none" and http.get("status") == 200 and (
        "json" in http.get("notes", []) or "ci_cd" in http.get("notes", [])
    ):
        tags.append("no_auth")
    if "openapi_exposed" in http.get("notes", []):
        tags.append("api_docs_exposed")
    first_label = asset.host.split(".")[0]
    if any(w in first_label for w in NON_PROD_WORDS):
        tags.append("non_production")
    if last_seen_days is not None and last_seen_days > STALE_DAYS:
        tags.append("stale")
    if any(ch.isdigit() for ch in http.get("server", "")):
        tags.append("version_disclosed")
    return tags


def prioritise(tags: list[str]) -> tuple[int, str]:
    score = sum(TAG_POINTS.get(t, 0) for t in tags)
    tier = "P1" if score >= 70 else "P2" if score >= 40 else "P3"
    return score, tier


def run_pipeline(run: dict, scope: dict, use_ai: bool = True) -> ReconResult:
    ai = StubReconAI(run) if use_ai else None
    found = discover(run, ai)
    rl = scope["rate_limit"]
    limiter = RateLimiter(rl["requests_per_second"], rl["max_probes_per_host"], rl["max_probes_per_run"])
    assets: dict[str, Asset] = {}
    rejected: list[tuple[str, str, list[str]]] = []
    unverified_ai: list[str] = []
    probe_log: list[str] = []

    for host in sorted(found):
        ok, reason = in_scope(host, scope)
        if not ok:
            rejected.append((host, reason, found[host]))
            continue                                   # never resolved, never probed
        dns = run.get("dns", {}).get(host)
        a = Asset(host=host, sources=found[host], dns=dns)
        if dns is None:
            a.status = "unresolved"
            if found[host] == ["ai_suggestion"]:
                unverified_ai.append(host)
        elif dns.get("a") and not _is_private(dns["a"]):
            if limiter.allow(host):                    # one GET / per host in this lab
                probe_log.append(host)
                a.http = run.get("http", {}).get(host)
            else:
                a.status = "deferred"                  # budget used up: probe next run, do not burst
        else:
            a.status = "not_probed"                    # private IP or dangling CNAME: nothing to GET
        a.tags = classify(a, run.get("last_seen_days", {}).get(host)) if a.status != "unresolved" else []
        a.score, a.tier = prioritise(a.tags)
        assets[host] = a
    return ReconResult(run.get("run_id", "?"), assets, rejected, unverified_ai, probe_log, limiter.clock)


@dataclass
class Diff:
    new: list[str]
    gone: list[str]
    changed: list[tuple[str, str]]
    alerts: list[str]


def diff(prev: ReconResult, curr: ReconResult) -> Diff:
    p = {h for h, a in prev.assets.items() if a.status != "unresolved"}
    c = {h for h, a in curr.assets.items() if a.status != "unresolved"}
    new, gone = sorted(c - p), sorted(p - c)
    changed: list[tuple[str, str]] = []
    for h in sorted(p & c):
        a, b = prev.assets[h], curr.assets[h]
        if set(a.tags) != set(b.tags):
            added = sorted(set(b.tags) - set(a.tags))
            removed = sorted(set(a.tags) - set(b.tags))
            changed.append((h, f"tags +{added} -{removed}; {a.tier}->{b.tier}"))
    alerts = [f"NEW {curr.assets[h].tier} asset {h}: {', '.join(curr.assets[h].tags)}"
              for h in new if curr.assets[h].tier in ("P1", "P2")]
    return Diff(new, gone, changed, alerts)
