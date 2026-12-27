"""Chapter 11 demo: run the solutions against the local fake API (127.0.0.1 only).

    python python-for-security-course/ch11-web-requests-and-apis/demo.py
"""

import importlib.util
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from local_api import LocalAPI  # noqa: E402


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"ch11_demo_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    token = "FAKE-" + "demo-token"
    with LocalAPI(token=token, rate_limit_on={2}) as api:
        base = api.base_url

        m1 = load("ex01_get_json")
        print("== ex01: get_json ==")
        print("  /json      ->", m1.get_json(base + "/json"))
        for path in ("/status/404", "/notjson", "/slow?seconds=0.5"):
            try:
                m1.get_json(base + path, timeout=0.1)
            except m1.ApiError as exc:
                print(f"  {path:<10} -> ApiError(status={exc.status}): {str(exc).replace(base, '')}")
        try:
            m1.get_json("file:///etc/passwd")
        except ValueError as exc:
            print("  file://    -> ValueError:", exc)

        m2 = load("ex02_retry_backoff")
        waits = []
        print("\n== ex02: retry with backoff ==")
        print("  /flaky (503, 503, 200) ->", m2.fetch_with_retry(base + "/flaky/x?fail=2", sleep=waits.append),
              "waits:", waits)
        waits.clear()
        print("  /limited (429 Retry-After: 3) ->",
              m2.fetch_with_retry(base + "/limited/y?retry_after=3", sleep=waits.append), "waits:", waits)
        try:
            m2.fetch_with_retry(base + "/status/401", sleep=waits.append)
        except m2.ApiError as exc:
            print("  /status/401 ->", exc, "(tried once)")

        m3 = load("ex03_pagination")
        print("\n== ex03: pagination ==")
        print("  ids:", [a["id"] for a in m3.fetch_all(base + "/alerts")])
        for path in ("/loop", "/evil-next"):
            try:
                m3.fetch_all(base + path)
            except m3.PaginationError as exc:
                print(f"  {path:<10} -> PaginationError: {str(exc).replace(base, '')}")

        print("\n== why ex05 refuses redirects: plain urllib forwards your token ==")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(base + "/v1/domain/redirect.example.com",
                                     headers={"Authorization": f"Bearer {token}"})
        with opener.open(req, timeout=5) as resp:
            seen = json.loads(resp.read())["headers"].get("Authorization", "")
        print("  302 -> /headers; the redirect target received Authorization:", seen[:12] + "...")

        m5 = load("ex05_intel_client")
        client = m5.IntelClient.from_env(base, env={m5.TOKEN_ENV: token}, allow_http_localhost=True,
                                         sleep=lambda s: None)
        results = client.enrich(["203.0.113.66", "bad.example.com", "203.0.113.66", "198.51.100.7",
                                 "192.0.2.10", "unknown.example.org", "redirect.example.com", "../../admin"])
        print("\n== ex05: threat-intel enrichment ==")
        for r in results:
            print(f"  {r['indicator']:<22} {r['verdict']:<10} {r['score'] if r['score'] is not None else '-'}")
        print()
        print(m5.render_text(m5.summary_report(results)).replace(base, ""))
        print("  client:", repr(client).replace(base, "http://127.0.0.1:<port>"), client.stats)

    m4 = load("ex04_url_allowlist")
    fake_dns = {"intel.example.com": ["203.0.113.10"], "evil.example.com": ["127.0.0.1"]}
    allowed = {"intel.example.com", "evil.example.com"}
    print("\n== ex04: URL allowlist (fake DNS, documentation IPs as stand-ins for public) ==")
    for url in ["https://intel.example.com/v1/ip/203.0.113.66", "https://169.254.169.254/latest/meta-data/",
                "https://2852039166/latest/meta-data/", "https://0251.0376.0251.0376/",
                "https://intel.example.com@169.254.169.254/", "https://evil.example.com/",
                "https://metadata.google.internal/", "http://intel.example.com/", "file:///etc/passwd"]:
        try:
            m4.check_url(url, allowed_hosts=allowed, resolver=lambda h, p: fake_dns.get(h, []),
                         allow_doc_ranges=True)
            print(f"  OK      {url}")
        except m4.UnsafeUrlError as exc:
            print(f"  BLOCKED {url:<46} {exc}")


if __name__ == "__main__":
    main()
