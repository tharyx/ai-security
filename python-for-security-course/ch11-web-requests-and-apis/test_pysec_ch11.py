"""Tests for chapter 11: web requests and APIs.

Every network call goes to local_api.LocalAPI on 127.0.0.1 (port 0 = a free port),
started and stopped inside the test. No test touches the internet.

By default they run against solutions/. Point them at your own work:

    # PowerShell, repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch11-web-requests-and-apis -k ex02
    Remove-Item Env:PYSEC_ANSWERS
"""

import importlib.util
import json
import os
import ssl
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


def _load_local_api():
    spec = importlib.util.spec_from_file_location("pysec_ch11_local_api", HERE / "local_api.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


LOCAL = _load_local_api()
TOKEN = "FAKE-" + "intel-" + "token-0001"
EXERCISES = ["ex01_get_json", "ex02_retry_backoff", "ex03_pagination", "ex04_url_allowlist",
             "ex05_intel_client"]


@pytest.fixture
def api():
    with LOCAL.LocalAPI(token=TOKEN) as server:
        yield server


@pytest.mark.parametrize("name", EXERCISES)
def test_ch11_exercise_starters_import_cleanly(name):
    path = HERE / "exercises" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"pysec_ch11_starter_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)


# ---- ex01: GET JSON ---------------------------------------------------------

def test_ex01_get_json_returns_dicts_and_lists_and_sends_headers(api):
    m = load("ex01_get_json")
    assert m.get_json(api.base_url + "/json") == {"ok": True, "service": "fake-api"}
    assert m.get_json(api.base_url + "/list") == [1, 2, 3]
    echoed = m.get_json(api.base_url + "/headers", headers={"X-Request-Id": "abc"})["headers"]
    assert echoed["Accept"] == "application/json"
    assert echoed["User-Agent"] == m.USER_AGENT and echoed["X-Request-Id"] == "abc"


def test_ex01_http_errors_carry_the_status(api):
    m = load("ex01_get_json")
    for code in (401, 404, 500):
        with pytest.raises(m.ApiError) as info:
            m.get_json(f"{api.base_url}/status/{code}")
        assert info.value.status == code


def test_ex01_rejects_non_json_too_big_and_non_http(api):
    m = load("ex01_get_json")
    with pytest.raises(m.ApiError, match="JSON"):
        m.get_json(api.base_url + "/notjson")
    with pytest.raises(m.ApiError, match="larger"):
        m.get_json(api.base_url + "/big?kb=64", max_bytes=10_000)
    for url in ("file:///etc/passwd", "ftp://ftp.example.com/x", "data:,hello", "intel.example.com/x"):
        with pytest.raises(ValueError):
            m.get_json(url)


def test_ex01_timeout_and_connection_refused(api):
    m = load("ex01_get_json")
    with pytest.raises(m.ApiError) as info:
        m.get_json(api.base_url + "/slow?seconds=0.6", timeout=0.1)
    assert info.value.status is None
    closed = LOCAL.LocalAPI()          # created, never started: its port refuses connections
    url = closed.base_url + "/json"
    closed._server.server_close()
    with pytest.raises(m.ApiError):
        m.get_json(url, timeout=2)


def test_ex01_tls_context_verifies_certificates():
    m = load("ex01_get_json")
    ctx = m.tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


# ---- ex02: retry with backoff -------------------------------------------------

def test_ex02_parse_retry_after():
    m = load("ex02_retry_backoff")
    now = datetime(2026, 10, 21, 7, 28, 0, tzinfo=timezone.utc)
    assert m.parse_retry_after("5") == 5.0
    assert m.parse_retry_after(format_datetime(now + timedelta(seconds=30), usegmt=True), now=now) == 30.0
    assert m.parse_retry_after(format_datetime(now - timedelta(seconds=30), usegmt=True), now=now) == 0.0
    for junk in (None, "soon", "-3", ""):
        assert m.parse_retry_after(junk) is None


def test_ex02_compute_delay_doubles_caps_and_jitters():
    m = load("ex02_retry_backoff")
    assert [m.compute_delay(a, base_delay=0.5, max_delay=3) for a in (1, 2, 3, 4, 5)] == [0.5, 1, 2, 3, 3]
    assert m.compute_delay(1, retry_after=2.0) == 2.0
    assert m.compute_delay(1, retry_after=99, max_delay=8) == 8
    for _ in range(20):
        assert 0 <= m.compute_delay(3, base_delay=1, jitter=True) <= 4


def test_ex02_retries_503_with_backoff_then_succeeds(api):
    m = load("ex02_retry_backoff")
    waits = []
    data = m.fetch_with_retry(api.base_url + "/flaky/a?fail=2", sleep=waits.append, base_delay=0.5)
    assert data == {"ok": True, "call": 3}
    assert waits == [0.5, 1.0]


def test_ex02_honours_retry_after_and_gives_up_on_long_waits(api):
    m = load("ex02_retry_backoff")
    waits = []
    assert m.fetch_with_retry(api.base_url + "/limited/b?times=1&retry_after=3", sleep=waits.append)["ok"]
    assert waits == [3.0]
    waits.clear()
    with pytest.raises(m.RetryError):
        m.fetch_with_retry(api.base_url + "/limited/c?times=1&retry_after=120", sleep=waits.append, max_delay=8)
    assert waits == []                   # never sleeps for a wait it will not honour


def test_ex02_does_not_retry_client_errors_and_stops_after_max_attempts(api):
    m = load("ex02_retry_backoff")
    waits = []
    for code in (400, 401, 403, 404):
        with pytest.raises(m.ApiError) as info:
            m.fetch_with_retry(f"{api.base_url}/status/{code}", sleep=waits.append)
        assert info.value.status == code and not isinstance(info.value, m.RetryError)
    assert waits == []
    assert api.paths().count("/status/401") == 1          # one try: retrying a bad login is brute force
    with pytest.raises(m.RetryError):
        m.fetch_with_retry(api.base_url + "/flaky/d?fail=99", sleep=waits.append, max_attempts=3)
    assert len(waits) == 2 and api.paths().count("/flaky/d?fail=99") == 3


# ---- ex03: pagination ---------------------------------------------------------

def test_ex03_fetch_all_pages(api):
    m = load("ex03_pagination")
    items = m.fetch_all(api.base_url + "/alerts")
    assert [a["id"] for a in items] == [f"ALERT-{n}" for n in range(1, 6)]
    assert [p for p in api.paths() if p.startswith("/alerts")] == [
        "/alerts", "/alerts?cursor=p1", "/alerts?cursor=p2"]
    # the same code works with an injected getter (no network at all)
    pages = {"https://api.example.com/a": {"items": [1, 2], "next": "/a?c=2"},
             "https://api.example.com/a?c=2": {"items": [3], "next": None}}
    assert m.fetch_all("https://api.example.com/a", get_json=pages.__getitem__) == [1, 2, 3]
    with pytest.raises(m.PaginationError):
        m.fetch_all("https://api.example.com/a", get_json=lambda url: {"data": []})


def test_ex03_iter_items_is_lazy(api):
    m = load("ex03_pagination")
    it = m.iter_items(api.base_url + "/alerts")
    assert api.paths() == []                       # a generator does nothing until asked
    assert next(it)["id"] == "ALERT-1"
    assert len(api.paths()) == 1


def test_ex03_guards_loop_max_pages_and_origin(api):
    m = load("ex03_pagination")
    with pytest.raises(m.PaginationError, match="loop"):
        m.fetch_all(api.base_url + "/loop")
    with pytest.raises(m.PaginationError, match="max_pages"):
        m.fetch_all(api.base_url + "/alerts", max_pages=2)
    with pytest.raises(m.PaginationError, match="origin"):
        m.fetch_all(api.base_url + "/evil-next")
    assert not any("collect" in p for p in api.paths())


# ---- ex04: URL allowlist (SSRF) -----------------------------------------------

FAKE_DNS = {"intel.example.com": ["203.0.113.10"], "api.example.com": ["198.51.100.20"],
            "rebind.example.com": ["203.0.113.11", "127.0.0.1"], "meta.example.com": ["169.254.169.254"]}


def _resolve(host, port):
    if host not in FAKE_DNS:
        raise OSError("NXDOMAIN")
    return FAKE_DNS[host]


ALLOWED = {"intel.example.com", "*.example.com", "198.51.100.30"}
KW = {"allowed_hosts": ALLOWED, "resolver": _resolve, "allow_doc_ranges": True}


def test_ex04_parse_ip_literal_handles_obfuscated_forms():
    m = load("ex04_url_allowlist")
    for form in ("169.254.169.254", "2852039166", "0xA9FEA9FE", "0xa9.0xfe.0xa9.0xfe", "0251.0376.0251.0376"):
        assert str(m.parse_ip_literal(form)) == "169.254.169.254", form
    assert str(m.parse_ip_literal("127.1")) == "127.0.0.1"
    assert str(m.parse_ip_literal("[::1]")) == "::1"
    for not_ip in ("example.com", "256.1.1.1", "1.2.3.4.5", "0x100.1", "12.example"):
        assert m.parse_ip_literal(not_ip) is None, not_ip


def test_ex04_is_public_ip():
    m = load("ex04_url_allowlist")
    for internal in ("127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
                     "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "::ffff:169.254.169.254", "224.0.0.1"):
        assert m.is_public_ip(internal) is False, internal
    assert m.is_public_ip("203.0.113.10") is False                     # documentation range ...
    assert m.is_public_ip("203.0.113.10", allow_doc_ranges=True) is True   # ... unless the lab says so


def test_ex04_allows_good_urls_and_normalises():
    m = load("ex04_url_allowlist")
    assert m.check_url("https://intel.example.com/v1/ip/203.0.113.66", **KW) == "intel.example.com"
    assert m.check_url("HTTPS://INTEL.EXAMPLE.COM./x", **KW) == "intel.example.com"
    assert m.check_url("https://api.example.com/", **KW) == "api.example.com"     # *.example.com
    assert m.check_url("https://198.51.100.30/", **KW) == "198.51.100.30"         # allowlisted literal
    assert m.is_safe_url("https://intel.example.com:8443/", **KW) is False
    assert m.is_safe_url("https://intel.example.com:8443/", allowed_ports=(443, 8443), **KW) is True


def test_ex04_blocks_metadata_and_localhost_tricks():
    m = load("ex04_url_allowlist")
    bad = [
        "http://intel.example.com/", "file:///etc/passwd", "gopher://intel.example.com/",
        "https://169.254.169.254/latest/meta-data/", "https://2852039166/", "https://0xA9FEA9FE/",
        "https://0251.0376.0251.0376/", "https://[::ffff:169.254.169.254]/", "https://127.1/",
        "https://0/", "https://[::1]/", "https://localhost/", "https://app.localhost/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://intel.example.com@169.254.169.254/", "https://user:pw@intel.example.com/",
        "https://intel.example.com\\@169.254.169.254/", "https://intel.example.com /",
        "https://intel.example.com:99999/",
    ]
    for url in bad:
        assert m.is_safe_url(url, **KW) is False, url


def test_ex04_allowlist_is_exact_and_dns_is_checked():
    m = load("ex04_url_allowlist")
    for url in ("https://example.com.evil.net/", "https://example.com/",
                "https://intel.example.com.evil.net/"):
        assert m.is_safe_url(url, **KW) is False, url      # *.example.com does not match the apex
    # Suffix without a dot boundary: "evilintel..." ends with "intel...", "evilshop.example" ends
    # with "shop.example". The resolver answers a public address, so only the allowlist can refuse.
    public = {"resolver": lambda host, port: ["203.0.113.10"], "allow_doc_ranges": True}
    assert m.is_safe_url("https://evilintel.example.com/", allowed_hosts={"intel.example.com"}, **public) is False
    assert m.is_safe_url("https://evilshop.example/", allowed_hosts={"*.shop.example"}, **public) is False
    assert m.is_safe_url("https://www.shop.example/", allowed_hosts={"*.shop.example"}, **public) is True
    with pytest.raises(m.UnsafeUrlError, match="internal"):
        m.check_url("https://rebind.example.com/", **KW)   # ONE internal answer is enough
    with pytest.raises(m.UnsafeUrlError, match="internal"):
        m.check_url("https://meta.example.com/", **KW)
    with pytest.raises(m.UnsafeUrlError, match="resolve"):
        m.check_url("https://nope.example.com/", **KW)
    assert m.is_safe_url("https://intel.example.com/", allowed_hosts=ALLOWED, resolver=_resolve) is False


# ---- ex05: threat-intel client (mini-project) ---------------------------------

def _client(m, api, **kw):
    kw.setdefault("sleep", lambda s: None)          # never really sleep in tests
    return m.IntelClient.from_env(api.base_url, env={m.TOKEN_ENV: TOKEN}, allow_http_localhost=True, **kw)


def test_ex05_config_rules():
    m = load("ex05_intel_client")
    with pytest.raises(m.ConfigError, match=m.TOKEN_ENV):
        m.IntelClient.from_env("https://intel.example.com", env={})
    with pytest.raises(m.ConfigError):
        m.IntelClient("http://intel.example.com", TOKEN)                       # plain http
    with pytest.raises(m.ConfigError):
        m.IntelClient("http://203.0.113.5", TOKEN, allow_http_localhost=True)  # not local
    with pytest.raises(m.ConfigError):
        m.IntelClient("https://intel.example.com", "  ")
    client = m.IntelClient("https://intel.example.com", TOKEN)
    assert TOKEN not in repr(client) and TOKEN not in str(client)


def test_ex05_lookup_sends_bearer_token_and_parses(api):
    m = load("ex05_intel_client")
    client = _client(m, api)
    r = client.lookup_ip("203.0.113.66")
    assert r == {"indicator": "203.0.113.66", "type": "ip", "verdict": "malicious", "score": 92,
                 "tags": ["c2", "botnet"]}
    method, path, headers = api.requests[-1]
    assert path == "/v1/ip/203.0.113.66" and headers["Authorization"] == f"Bearer {TOKEN}"
    assert client.lookup_domain("cdn.example.net")["verdict"] == "benign"
    assert client.lookup("unknown.example.org")["verdict"] == "unknown"     # 404 -> unknown


def test_ex05_cache_and_normalisation(api):
    m = load("ex05_intel_client")
    client = _client(m, api)
    client.lookup("BAD.example.com.")
    client.lookup("bad.example.com")
    client.lookup("unknown.example.org")
    client.lookup("unknown.example.org")            # 404s are cached too
    assert client.stats["requests"] == 2 and client.stats["cache_hits"] == 2
    assert len(api.requests) == 2


def test_ex05_rate_limit_waits_retry_after():
    m = load("ex05_intel_client")
    waits = []
    with LOCAL.LocalAPI(token=TOKEN, rate_limit_on={1, 2}, retry_after="2") as server:
        client = _client(m, server, sleep=waits.append)
        assert client.lookup("192.0.2.10")["verdict"] == "benign"
        assert waits == [2.0, 2.0] and client.stats["rate_limited"] == 2
    with LOCAL.LocalAPI(token=TOKEN, rate_limit_on={1}, retry_after="600") as server:
        client = _client(m, server, sleep=waits.append, max_wait=10)
        with pytest.raises(m.IntelError):
            client.lookup("192.0.2.10")
        assert waits == [2.0, 2.0]                  # no 600-second sleep


def test_ex05_bad_token_stops_enrichment():
    m = load("ex05_intel_client")
    with LOCAL.LocalAPI(token="FAKE-the-real-one") as server:
        client = _client(m, server)                 # sends TOKEN, which is wrong here
        with pytest.raises(m.AuthError):
            client.enrich(["203.0.113.66", "198.51.100.7", "bad.example.com"])
        assert len(server.requests) == 1            # stopped at once, no retry storm


def test_ex05_refuses_redirects_so_the_token_stays_put(api):
    m = load("ex05_intel_client")
    client = _client(m, api)
    with pytest.raises(m.IntelError, match="redirect"):
        client.lookup_domain("redirect.example.com")
    assert "/headers" not in api.paths()


def test_ex05_enrich_dedupes_validates_and_reports(api):
    m = load("ex05_intel_client")
    client = _client(m, api)
    results = client.enrich(["203.0.113.66", "bad.example.com", " 203.0.113.66 ", "198.51.100.7",
                             "192.0.2.10", "unknown.example.org", "not a domain!", "-x-.com",
                             "../../admin"])
    assert [r["indicator"] for r in results][:6] == [
        "203.0.113.66", "bad.example.com", "198.51.100.7", "192.0.2.10", "unknown.example.org", "not a domain!"]
    assert {r["verdict"] for r in results[-3:]} == {"error"}
    assert not any("admin" in p for p in api.paths())       # invalid input never reaches the API
    report = m.summary_report(results)
    assert report["total"] == 8
    assert report["by_verdict"] == {"malicious": 2, "suspicious": 1, "benign": 1, "unknown": 1, "error": 3}
    assert report["malicious"] == ["203.0.113.66", "bad.example.com"]          # by score
    text = m.render_text(report)
    assert "Block / investigate: 203.0.113.66, bad.example.com" in text and TOKEN not in text
    json.dumps(report)
