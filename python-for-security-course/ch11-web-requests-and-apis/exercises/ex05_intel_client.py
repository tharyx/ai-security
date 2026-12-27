"""Chapter 11, mini-project: a threat-intel enrichment client.

A SOC analyst pastes a list of indicators (IPs and domains) from an alert. The client:

- validates each indicator BEFORE sending it anywhere (no junk, no injection into the URL path);
- calls the intel API with a bearer token that comes from the environment;
- caches answers, so 50 alerts about the same IP cost one API call;
- handles 429 rate limiting by waiting Retry-After seconds (up to a limit);
- refuses redirects, so the token is never sent to wherever a 302 points;
- stops at the first 401/403 (bad credentials must not be retried in a loop);
- builds a summary report: counts per verdict, the malicious list, the errors.

The tests run it against local_api.LocalAPI on 127.0.0.1. Everything is FAKE.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch11-web-requests-and-apis -k ex05

Given: the error classes, _NoRedirect, classify, __init__, from_env, __repr__,
lookup_ip, lookup_domain, render_text. Yours: _get, lookup, enrich, summary_report.
"""

import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

USER_AGENT = "pysec-course-intel/1.0"
TOKEN_ENV = "INTEL_API_TOKEN"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
VERDICT_ORDER = ("malicious", "suspicious", "benign", "unknown", "error")


class IntelError(Exception):
    pass


class AuthError(IntelError):
    pass


class ConfigError(IntelError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib follows redirects by default AND copies headers you set, Authorization
    included, to the new location. For an authenticated API client, refuse instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise IntelError(f"refusing to follow redirect ({code}) to {newurl}")


def classify(indicator: str) -> tuple[str, str]:
    """Return ("ip", normalised) or ("domain", normalised). ValueError if neither."""
    text = indicator.strip()
    try:
        return "ip", str(ipaddress.ip_address(text))
    except ValueError:
        pass
    domain = text.lower().rstrip(".")
    if DOMAIN_RE.match(domain):
        return "domain", domain
    raise ValueError(f"not an IP address or domain: {indicator!r}")


class IntelClient:
    def __init__(self, base_url: str, token: str, *, timeout: float = 5.0, max_retries: int = 3,
                 max_wait: float = 10.0, sleep=time.sleep, allow_http_localhost: bool = False):
        parts = urlsplit(base_url)
        local = parts.hostname in ("127.0.0.1", "localhost", "::1")
        if parts.scheme == "https" and parts.hostname:
            pass
        elif parts.scheme == "http" and local and allow_http_localhost:
            pass
        else:
            raise ConfigError("base_url must be https:// (plain http only for a local test server)")
        if not isinstance(token, str) or not token.strip():
            raise ConfigError("an API token is required")
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self.max_retries = max_retries
        self.max_wait = max_wait
        self._sleep = sleep
        self._cache: dict[tuple[str, str], dict] = {}
        self.stats = {"requests": 0, "cache_hits": 0, "rate_limited": 0}
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    @classmethod
    def from_env(cls, base_url: str, env: dict | None = None, **kwargs) -> "IntelClient":
        env = os.environ if env is None else env
        token = env.get(TOKEN_ENV)
        if not token:
            raise ConfigError(f"set {TOKEN_ENV} in the environment (never hard-code tokens)")
        return cls(base_url, token, **kwargs)

    def __repr__(self) -> str:
        return f"IntelClient(base_url={self.base_url!r}, token='***')"

    # ---- HTTP --------------------------------------------------------------
    def _get(self, path: str):
        """TODO: return parsed JSON for 200, None for 404; raise for everything else.

        Build ONE Request(self.base_url + path) with headers Authorization: Bearer <token>,
        Accept: application/json, User-Agent: USER_AGENT. Then for attempt in
        range(self.max_retries + 1):
        - self.stats["requests"] += 1; open it with self._opener and self.timeout;
          200 -> return json.loads(...)
        - HTTPError: note exc.code and exc.headers.get("Retry-After"), read() and close() it
        - URLError / TimeoutError / ConnectionError -> raise IntelError
        - 401 or 403 -> raise AuthError (never retry bad credentials)
        - 404 -> return None
        - 429 with attempts left: wait = Retry-After as float if it is digits, else 1.0;
          wait > self.max_wait -> raise IntelError; else stats["rate_limited"] += 1,
          self._sleep(wait), continue
        - anything else -> raise IntelError
        After the loop: raise IntelError("still rate limited after retries").
        """
        raise NotImplementedError

    # ---- lookups ---------------------------------------------------------
    def lookup(self, indicator: str) -> dict:
        """TODO: classify(indicator) (ValueError -> IntelError); key = (kind, value).
        - key in self._cache -> stats["cache_hits"] += 1 and return the cached dict
        - data = self._get(f"/v1/{kind}/{quote(value, safe='')}")
        - None (404) -> {"indicator", "type", "verdict": "unknown", "score": None, "tags": []}
        - else the same keys filled from data
        Cache the result (404s too) and return it.
        """
        raise NotImplementedError

    def lookup_ip(self, ip: str) -> dict:
        if classify(ip)[0] != "ip":
            raise IntelError(f"not an IP address: {ip!r}")
        return self.lookup(ip)

    def lookup_domain(self, domain: str) -> dict:
        try:
            kind = classify(domain)[0]
        except ValueError as exc:
            raise IntelError(str(exc)) from None
        if kind != "domain":
            raise IntelError(f"not a domain: {domain!r}")
        return self.lookup(domain)

    def enrich(self, indicators: list[str]) -> list[dict]:
        """TODO: one result per DISTINCT indicator, first-seen order.
        - distinct means the same classify() key; invalid ones use ("invalid", raw.strip())
        - AuthError: re-raise (stop the whole run)
        - other IntelError: append {"indicator", "type", "verdict": "error", "score": None,
          "tags": [], "error": str(exc)} and carry on
        """
        raise NotImplementedError


def summary_report(results: list[dict]) -> dict:
    """TODO: {"total": n,
     "by_verdict": {v: count for v in VERDICT_ORDER} (zeros included, unknown verdicts count as "unknown"),
     "malicious": malicious indicators, highest score first (ties by indicator),
     "errors": [{"indicator", "error"}] for verdict "error"}
    """
    raise NotImplementedError


def render_text(report: dict) -> str:
    lines = [f"Indicators checked: {report['total']}"]
    lines += [f"  {verdict:<10} {count}" for verdict, count in report["by_verdict"].items() if count]
    if report["malicious"]:
        lines.append("Block / investigate: " + ", ".join(report["malicious"]))
    for err in report["errors"]:
        lines.append(f"Error: {err['indicator']}: {err['error']}")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from local_api import LocalAPI
    token = "FAKE-" + "demo-token"
    with LocalAPI(token=token, rate_limit_on={2}) as api:
        client = IntelClient.from_env(api.base_url, env={TOKEN_ENV: token},
                                      allow_http_localhost=True, sleep=lambda s: None)
        results = client.enrich(["203.0.113.66", "bad.example.com", "203.0.113.66",
                                 "192.0.2.10", "unknown.example.org", "not a domain!"])
        print(render_text(summary_report(results)))
        print(client, client.stats)
