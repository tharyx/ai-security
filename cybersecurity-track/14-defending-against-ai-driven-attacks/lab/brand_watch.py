"""Brand / look-alike domain watch: a small pipeline over FAKE feeds.

    look-alike generation -> certificate transparency (CT) -> RDAP age
        -> URL-scan / reputation -> infostealer exposure counts -> score, rank, triage

It runs under a SCOPED PRIVACY EXCEPTION. A SOC agent normally sends nothing to outside
services. Here it may send only:
    * the configured PUBLIC brand domains and their brand keyword (CT search, exposure feed),
    * look-alike names it generated or read from the public CT log (RDAP, reputation).
Never internal hostnames (even under the brand domain), e-mail addresses, IP addresses,
usernames or ticket text. PrivacyGate enforces this per feed and keeps an outbound log.

API keys come ONLY from environment variables (ApiKey.from_env). They are never printed,
never logged (RedactingFilter) and never stored in results.

Standard library only. Does not import sibling files: pass in the generator output and the
fixtures (brand_lookalikes.py and brand_watch_fixtures.py) as the demo and tests do.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import date

FEEDS = ("ct", "rdap", "reputation", "exposure")
KEY_ENV = {"reputation": "BRANDWATCH_URLSCAN_KEY", "exposure": "BRANDWATCH_EXPOSURE_KEY"}
EXPOSURE_FIELDS = ("records_30d", "unique_accounts", "first_seen")      # counts only

HIGH, MEDIUM = 70, 40


class PrivacyViolation(Exception):
    """Something other than an allowed public value was about to leave the organisation."""


class KeyMissing(Exception):
    pass


# ---------------------------------------------------------------- API keys

class ApiKey:
    """A secret read from one environment variable. Its value never appears in repr, str,
    format, logs or results; only .reveal() returns it, for the request header."""

    __slots__ = ("env_name", "_value")

    def __init__(self, env_name: str, value: str) -> None:
        self.env_name = env_name
        self._value = value

    @classmethod
    def from_env(cls, env_name: str) -> "ApiKey":
        value = os.environ.get(env_name, "").strip()
        if not value:
            raise KeyMissing(f"{env_name} is not set (keys come from environment variables only)")
        return cls(env_name, value)

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"ApiKey({self.env_name}=<redacted, {len(self._value)} chars>)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce__(self):                           # no pickling a secret into a cache
        raise TypeError("ApiKey cannot be pickled")


class RedactingFilter(logging.Filter):
    """Replace any known secret value in a log record with <redacted>."""

    def __init__(self, keys: list[ApiKey]) -> None:
        super().__init__()
        self._secrets = [k.reveal() for k in keys if k.reveal()]

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        for s in self._secrets:
            msg = msg.replace(s, "<redacted>")
        record.msg, record.args = msg, None
        return True


# ---------------------------------------------------------------- privacy gate

_EMAIL = re.compile(r"[^@\s]+@[^@\s]+")


class PrivacyGate:
    """Allow-list of what may be sent to which feed. Everything else is refused."""

    def __init__(self, brand_domains: tuple[str, ...]) -> None:
        self.brand_domains = tuple(d.lower() for d in brand_domains)
        self.brand_keywords = tuple(d.split(".")[0] for d in self.brand_domains)
        self._public_names: dict[str, str] = {}          # name -> origin
        self.outbound: list[tuple[str, str]] = []        # (feed, value) actually sent
        self.refused: list[tuple[str, str, str]] = []    # (feed, value, reason)

    def register_public(self, names, origin: str) -> None:
        """Names that are public by construction: generated look-alikes or CT-log names."""
        for n in names:
            n = n.lower().rstrip(".")
            if self.is_own(n):
                continue                                  # our own (sub)domains never go out
            self._public_names.setdefault(n, origin)

    def is_own(self, value: str) -> bool:
        return any(value == d or value.endswith("." + d) for d in self.brand_domains)

    def check(self, feed: str, value: str) -> None:
        v = value.strip().lower()
        reason = None
        if feed not in FEEDS:
            reason = f"unknown feed {feed!r}"
        elif _EMAIL.fullmatch(v):
            reason = "e-mail addresses never leave the organisation"
        elif _is_ip(v):
            reason = "IP addresses never leave the organisation"
        elif feed == "ct" and v not in self.brand_keywords and v not in self._public_names:
            reason = "CT search accepts only the public brand keyword or a look-alike name"
        elif feed == "exposure" and v not in self.brand_domains:
            reason = "exposure feed accepts only the public brand domains"
        elif feed in ("rdap", "reputation"):
            if self.is_own(v):
                reason = "own hostnames (internal or not) are never sent"
            elif v not in self._public_names:
                reason = "not a generated or CT-log look-alike"
        if reason:
            self.refused.append((feed, value, reason))
            raise PrivacyViolation(f"refused to send {value!r} to {feed}: {reason}")
        self.outbound.append((feed, v))


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- fake feed client

class FakeFeeds:
    """Stands in for crt.sh-style CT search, RDAP, a URL-scan / reputation service and an
    infostealer-exposure feed. Every call goes through the gate first."""

    def __init__(self, fixtures, gate: PrivacyGate, keys: dict[str, ApiKey]) -> None:
        self.fx, self.gate, self.keys = fixtures, gate, keys
        self.headers_sent: list[dict] = []

    def _key_header(self, feed: str) -> dict:
        key = self.keys.get(feed)
        if key is None:
            raise KeyMissing(f"{KEY_ENV[feed]} is not set")
        return {"API-Key": key.reveal()}       # would go in the HTTPS request; never logged

    def ct_search(self, keyword: str) -> list[dict]:
        self.gate.check("ct", keyword)
        return [r for r in self.fx.CT_ROWS if any(keyword in n for n in r["names"])]

    def ct_lookup(self, domain: str) -> list[dict]:
        """Certificates for one exact name (a keyword search misses examp1ebank)."""
        self.gate.check("ct", domain)
        return [r for r in self.fx.CT_ROWS
                if domain in r["names"] or f"www.{domain}" in r["names"]]

    def rdap(self, domain: str) -> dict | None:
        self.gate.check("rdap", domain)
        return self.fx.RDAP.get(domain)

    def reputation(self, domain: str) -> dict | None:
        self.gate.check("reputation", domain)
        self.headers_sent.append({"feed": "reputation", "has_key": bool(self._key_header("reputation"))})
        return self.fx.REPUTATION.get(domain)

    def exposure(self, brand_domain: str) -> dict:
        self.gate.check("exposure", brand_domain)
        self.headers_sent.append({"feed": "exposure", "has_key": bool(self._key_header("exposure"))})
        raw = self.fx.EXPOSURE.get(brand_domain, {})
        return {k: raw[k] for k in EXPOSURE_FIELDS if k in raw}      # data minimisation


# ---------------------------------------------------------------- scoring and triage

@dataclass
class Finding:
    domain: str
    display: str
    origin: str                       # fuzzer name, or "ct-keyword" if only CT found it
    similarity: float
    lure_word: str | None
    registered: date | None = None
    registrar: str | None = None
    abuse: str | None = None
    cert_first: date | None = None
    reputation: str | None = None
    score: int = 0
    tier: str = "low"
    reasons: list[str] = field(default_factory=list)
    action: str = ""


def _days(n: int) -> str:
    return f"{n} day" if n == 1 else f"{n} days"


def score(f: Finding, today: date) -> Finding:
    pts, why = 0, []
    if f.registered:
        age = (today - f.registered).days
        if age <= 30:
            pts += 30; why.append(f"registered {_days(age)} ago")
        elif age <= 90:
            pts += 15; why.append(f"registered {_days(age)} ago")
    if f.cert_first:
        cage = (today - f.cert_first).days
        if cage <= 30:
            pts += 20; why.append(f"certificate issued {_days(cage)} ago")
        else:
            pts += 10; why.append("has a certificate")
    if f.origin == "idn-homoglyph" or f.similarity >= 0.9:
        pts += 20; why.append(f"looks like the brand (similarity {f.similarity:.2f}"
                              f"{', IDN homoglyph' if f.origin == 'idn-homoglyph' else ''})")
    elif f.similarity >= 0.8:
        pts += 10; why.append(f"similar to the brand ({f.similarity:.2f})")
    if f.lure_word:
        pts += 15; why.append(f"brand + lure word '{f.lure_word}'")
    if f.reputation == "malicious":
        pts += 30; why.append("reputation: malicious")
    elif f.reputation == "suspicious":
        pts += 15; why.append("reputation: suspicious")
    f.score, f.reasons = min(pts, 100), why
    pts = f.score
    f.tier = "high" if pts >= HIGH else "medium" if pts >= MEDIUM else "low"
    f.action = {
        "high": "block now (mail, proxy, DNS filter); hunt for clicks and sign-ins; "
                "draft takedown to the registrar abuse contact for human approval",
        "medium": "monitor daily (DNS records, content, new certificates); pre-emptive block "
                  "if it starts serving content",
        "low": "watch list",
    }[f.tier]
    return f


@dataclass
class Report:
    findings: list[Finding]
    unregistered_close: list[str]
    defensive: list[str]
    exposure: dict[str, dict]
    skipped: list[str]
    outbound: list[tuple[str, str]]
    refused: list[tuple[str, str, str]]


def _lure_in(name: str, words) -> str | None:
    return next((w for w in words if w in name.split(".")[0].split("-")), None)


def run(candidates, fixtures, keys: dict[str, ApiKey], today: date,
        brand_domains: tuple[str, ...], defensive: tuple[str, ...] = (),
        lure_words=("login", "support", "secure", "verify", "account")) -> Report:
    gate = PrivacyGate(brand_domains)
    feeds = FakeFeeds(fixtures, gate, keys)
    skipped: list[str] = []
    gate.register_public([c.domain for c in candidates], "generated")
    by_name = {c.domain: c for c in candidates}

    # 1. certificate transparency: search the brand keyword, keep names that are not ours
    certs: dict[str, date] = {}
    for kw in gate.brand_keywords:
        for row in feeds.ct_search(kw):
            for n in row["names"]:
                n = n.lower()
                if gate.is_own(n):
                    continue
                base = n[4:] if n.startswith("www.") else n
                certs[base] = min(certs.get(base, row["not_before"]), row["not_before"])
    gate.register_public(certs, "ct-log")

    names = sorted(set(by_name) | set(certs))
    findings, unregistered = [], []
    brand_label = brand_domains[0].split(".")[0]
    for name in names:
        if name in defensive:
            continue
        c = by_name.get(name)
        f = Finding(name, c.display if c else name, c.fuzzer if c else "ct-keyword",
                    c.similarity if c else _sim(name, brand_label),
                    c.lure_word if c else _lure_in(name, lure_words))
        f.cert_first = certs.get(name)
        # 2. RDAP age
        rd = feeds.rdap(name)
        if not rd:
            if f.similarity >= 0.9 or f.origin == "idn-homoglyph":
                unregistered.append(name)
            continue
        f.registered, f.registrar, f.abuse = rd["registered"], rd["registrar"], rd["abuse"]
        # 2b. CT for this exact name: the keyword search cannot see homoglyphs or IDNs
        for row in feeds.ct_lookup(name):
            if f.cert_first is None or row["not_before"] < f.cert_first:
                f.cert_first = row["not_before"]
        # 3. reputation (needs a key from the environment)
        if "reputation" in keys:
            rep = feeds.reputation(name)
            f.reputation = rep["verdict"] if rep else None
        elif "reputation feed: BRANDWATCH_URLSCAN_KEY not set" not in skipped:
            skipped.append("reputation feed: BRANDWATCH_URLSCAN_KEY not set")
        findings.append(score(f, today))

    # 4. infostealer exposure: counts for the public brand domains only
    exposure = {}
    for d in brand_domains:
        if "exposure" in keys:
            exposure[d] = feeds.exposure(d)
        else:
            skipped.append("exposure feed: BRANDWATCH_EXPOSURE_KEY not set")

    findings.sort(key=lambda f: (-f.score, f.domain))
    return Report(findings, unregistered, [d for d in defensive], exposure, skipped,
                  list(gate.outbound), list(gate.refused))


def _sim(name: str, brand_label: str) -> float:
    import difflib
    label = name.split(".")[0]
    best = max((difflib.SequenceMatcher(None, part, brand_label).ratio()
                for part in label.split("-")), default=0.0)
    return round(best, 3)


def load_keys() -> tuple[dict[str, ApiKey], list[str]]:
    """Read every feed key from its environment variable; report which are missing."""
    keys, missing = {}, []
    for feed, env in KEY_ENV.items():
        try:
            keys[feed] = ApiKey.from_env(env)
        except KeyMissing:
            missing.append(env)
    return keys, missing
