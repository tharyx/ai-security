# Chapter 11: Web Requests and APIs

> **Chapter 11** · ~6 hours · Prerequisites: [ch10](../ch10-cli-tools-logging-and-config/README.md) (and [ch06](../ch06-exceptions-validation-and-safe-sql/README.md) for exceptions)

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Fake API** | [`local_api.py`](local_api.py): a small HTTP API on `127.0.0.1`, random port, started by the tests |
| **Tests** | [`test_pysec_ch11.py`](test_pysec_ch11.py), 30 tests, no internet needed |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch11-web-requests-and-apis -k ex01` |
| **Demo** | `python python-for-security-course/ch11-web-requests-and-apis/demo.py` |

![Safe outbound fetch: validate the URL, then call with guard rails](../../images/pysec-ch11-safe-outbound-fetch.svg)

---

## In one minute

- Security work is full of API calls: threat-intel lookups, SIEM and EDR APIs, cloud APIs, ticketing, LLM APIs. Python's standard library can do all of it with `urllib.request`; the popular `requests` and `httpx` libraries do the same with less typing.
- Every call needs a **timeout**. Without one, a hung server hangs your tool forever.
- **Tokens come from the environment** (or a secret manager), are sent in a header (`Authorization: Bearer ...`), and never appear in code, URLs or logs.
- **TLS verification stays on.** `verify=False` (requests) or an unverified SSL context (urllib) lets anyone on the network path read and change the traffic, token included.
- Servers push back: **429 Too Many Requests** with `Retry-After`, and 5xx errors. Retry those with **exponential backoff**. Never retry 401/403: retrying a bad credential looks like brute force.
- Big lists come in **pages**. Follow `next` links, but only on the same host, with a loop check and a page limit.
- When your script fetches a URL **someone else chose**, you have an **SSRF** risk. Allowlist hosts and block internal addresses, including tricks like `https://2852039166/` (that is `169.254.169.254`, the cloud metadata service).

---

## Why a security engineer cares

| Where in the repo | What it does with HTTP |
|---|---|
| [HTTP anatomy lab](../../appsec-course/08-api-fundamentals-and-architecture/labs/http-anatomy/README.md) | Requests, responses, status classes, headers: the refresher for this chapter |
| [API authentication lab](../../appsec-course/10-api-authentication/labs/auth-methods/README.md) | API keys, basic auth, bearer tokens: the server side of your `Authorization` header |
| [API gateway rate-limiting lab](../../appsec-course/14-api-defenses-data-security-and-headers/labs/api-gateway-rate-limiting/README.md) | A token bucket that sends `429` + `Retry-After`: the thing your retry code must respect |
| [Enterprise AI gateway lab](../../09-enterprise-architecture/lab/gateway/ai_gateway.py) | Per-caller rate limits and budgets in front of LLM APIs |
| [OWASP API Top 10 demos](../../appsec-course/13-owasp-api-top-10-and-other-threats/labs/api-top10-2023-demos/README.md) | API7:2023 SSRF: a webhook tester tricked into calling `169.254.169.254` |
| [MCP tool-security lab](../../04-mcp-security/tool-security/lab/secure_tools.py) | `check_url` for an AI agent's fetch tool, the same checks as exercise 04 |
| [IOC extraction lab](../../cybersecurity-track/15-ai-for-security-operations/lab/ioc_extract.py) | Pulls IPs and domains out of alerts: the input for this chapter's enrichment client |

The networking side (DNS, HTTP, TLS) is in the cybersecurity track: [lesson 4, HTTP and HTTPS](../../cybersecurity-track/02-networking/04-dns-dhcp-http-tls.md#23-http-and-https).

---

## 1. HTTP in five lines (refresher)

```text
GET /v1/ip/203.0.113.66 HTTP/1.1          <- method, path, version
Host: intel.example.com                   <- headers ...
Authorization: Bearer FAKE-token
Accept: application/json
                                          <- blank line, then an optional body
```

The response has a **status code** (`200` OK, `301/302` redirect, `400` bad request, `401` not authenticated, `403` not allowed, `404` not found, `429` slow down, `5xx` server problem), headers (`Content-Type`, `Retry-After`) and a body, usually JSON for an API.

| Oracle / shell | Python HTTP | Note |
|---|---|---|
| `curl -s https://...` | `urllib.request.urlopen(req, timeout=5)` | Always pass `timeout` |
| `curl -H "Authorization: Bearer $TOKEN"` | `Request(url, headers={"Authorization": f"Bearer {token}"})` | Token from `os.environ` |
| `curl --max-time 5` | `timeout=5` | |
| `curl -k` (insecure) | `ssl._create_unverified_context()` / `verify=False` | Never in real code |
| `curl -L` (follow redirects) | urllib follows by default | And forwards your headers (section 5) |
| `UTL_HTTP.BEGIN_REQUEST` + `UTL_HTTP.SET_HEADER` | `Request(...)`, `opener.open(...)` | Same idea in PL/SQL |
| Oracle network ACLs (`DBMS_NETWORK_ACL_ADMIN`) for `UTL_HTTP` | An allowlist in code (exercise 04), plus egress firewall rules | Oracle made DBAs allowlist outbound hosts for the same SSRF reason |
| `FETCH ... BULK COLLECT LIMIT 100` loop | Pagination loop with `next` | Get a page, process, get the next |

---

## 2. Code to type and run

Start the fake API in one terminal:

```powershell
python python-for-security-course/ch11-web-requests-and-apis/local_api.py
# Fake API on http://127.0.0.1:54321  (token: FAKE-local-token). Ctrl+C to stop.
```

In another (use the port it printed):

```python
import json, os, urllib.request, urllib.error

BASE = "http://127.0.0.1:54321"
req = urllib.request.Request(BASE + "/json", headers={"Accept": "application/json"})
with urllib.request.urlopen(req, timeout=5) as resp:
    print(resp.status, resp.headers["Content-Type"])     # 200 application/json
    print(json.loads(resp.read()))                       # {'ok': True, 'service': 'fake-api'}

try:
    urllib.request.urlopen(BASE + "/status/404", timeout=5)
except urllib.error.HTTPError as exc:                    # 4xx/5xx raise HTTPError
    print(exc.code)                                      # 404

os.environ["INTEL_API_TOKEN"] = "FAKE-local-token"       # in real life: set outside the code
token = os.environ["INTEL_API_TOKEN"]
req = urllib.request.Request(BASE + "/v1/ip/203.0.113.66",
                             headers={"Authorization": f"Bearer {token}"})
print(json.loads(urllib.request.urlopen(req, timeout=5).read()))
```

Note that `HTTPError` is a subclass of `URLError`, so catch `HTTPError` **first**. A timeout surfaces as `TimeoutError` or as a `URLError` whose `.reason` is a timeout, depending on where it happened; catch both (exercise 01 does).

### Run the real library: requests / httpx

Most production scripts use `requests` or `httpx`. The ideas map one to one. Install in your own virtual environment and verify the API with the docs for your version:

```powershell
python -m pip install requests httpx
```

```python
import os, requests
token = os.environ["INTEL_API_TOKEN"]
r = requests.get("https://intel.example.com/v1/ip/203.0.113.66",
                 headers={"Authorization": f"Bearer {token}"},
                 timeout=(3.05, 10))          # (connect, read) seconds; requests has NO default timeout
r.raise_for_status()                          # HTTPError for 4xx/5xx
data = r.json()

# Retries: urllib3's Retry on a requests Session (check parameter names for your urllib3 version)
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
s = requests.Session()
s.mount("https://", HTTPAdapter(max_retries=Retry(total=4, backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504], respect_retry_after_header=True)))

import httpx
with httpx.Client(timeout=10.0) as client:    # httpx has a default timeout (5s); still set it
    client.get("https://intel.example.com/health")
```

Differences worth knowing (verify for your versions): `requests` strips the `Authorization` header when a redirect goes to a **different host**; plain `urllib` does not (section 5). `httpx` does **not** follow redirects unless you ask (`follow_redirects=True`). Both verify TLS by default.

---

## 3. TLS verification: never turn it off

```python
import ssl
ctx = ssl.create_default_context()      # verifies the certificate chain AND the hostname
ctx.verify_mode == ssl.CERT_REQUIRED    # True
ctx.check_hostname                      # True
```

The two ways people break it, and what to do instead:

| What people write | What it does | Do this instead |
|---|---|---|
| `requests.get(url, verify=False)` | Accepts **any** certificate. Anyone between you and the server (hotel Wi-Fi, a compromised router, a malicious proxy) can read and change the traffic, and steal the bearer token | Fix the trust problem |
| `ssl._create_unverified_context()` | The same for urllib | `ssl.create_default_context()` |
| "It fails behind the company proxy" | The proxy re-signs TLS with a company CA your Python does not trust | Point at that CA: `ssl.create_default_context(cafile="corp-ca.pem")`, `requests.get(url, verify="corp-ca.pem")`, or the `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE` env vars |
| "It is only an internal service" | Internal networks get breached too; lateral movement loves plaintext tokens | Internal PKI, or mutual TLS |

A scanner rule for `verify=False` is in chapter 10's mini-project (`TLS_VERIFY_DISABLED`); tools like Bandit flag it as well.

---

## 4. Timeouts, retries, rate limits, pagination

**Timeouts.** `urlopen(req, timeout=5)` limits each blocking socket operation, not the whole download. For a hard overall limit, also cap the response size (exercise 01 reads at most `max_bytes + 1`).

**Retries with backoff.** Wait 0.5 s, 1 s, 2 s, 4 s ... up to a cap. Add **jitter** (a random part) in production so a thousand clients do not retry at the same instant. Retry only what may succeed later:

| Retry | Do not retry |
|---|---|
| 429, 500, 502, 503, 504, timeouts, connection resets | 400 (your request is wrong), 401/403 (credentials), 404, 422 |

**Rate limits.** A 429 usually comes with `Retry-After: <seconds>` or an HTTP date. Wait that long. If it asks for longer than you can wait, stop and report; do not hammer. The [rate-limiting lab](../../appsec-course/14-api-defenses-data-security-and-headers/labs/api-gateway-rate-limiting/README.md) shows the server side.

**Pagination.** Cursor style (`"next": "/alerts?cursor=p1"`), offset style (`?offset=200&limit=100`) and `Link:` headers are all common. Whatever the style: a page limit, a loop check, and stay on the same origin.

**Retries hide problems.** The [production troubleshooting lab](../../cheat-sheets/labs/production-troubleshooting/README.md) flags "add more retries" as a bad fix when the real cause is a short timeout or an overloaded dependency. Log every retry so someone notices.

---

## 5. Redirects can leak your token

urllib follows `301/302/303/307/308` automatically, and it copies the headers you set, including `Authorization`, to the new location. The demo shows it against the fake API:

```text
302 -> /headers; the redirect target received Authorization: Bearer FAKE-...
```

If an API (or an attacker who controls one response) redirects you to another host, your token goes with it. For authenticated clients, refuse redirects (exercise 05's `_NoRedirect` handler) or re-check the new URL and drop credentials when the host changes.

---

## 6. SSRF: when your script fetches a URL someone else chose

**Server-side request forgery** happens when user input becomes a URL your code fetches: "preview this link", "import from URL", a webhook tester, an LLM agent's browse tool. Your server is inside the network, so the attacker borrows its position:

- `http://169.254.169.254/latest/meta-data/iam/security-credentials/` on AWS (IMDSv1) returns temporary cloud credentials. GCP uses `metadata.google.internal`; Azure uses the same IP with a header.
- `http://localhost:8080/admin`, `http://10.0.0.5:9200/` (an internal Elasticsearch), `file:///etc/passwd`.

Filters that only look for the text `169.254.169.254` fail against equivalent forms:

| Trick | Why it works |
|---|---|
| `https://2852039166/` | One decimal number is a valid IPv4 address to many parsers |
| `https://0xA9FEA9FE/`, `https://0251.0376.0251.0376/` | Hex and octal forms (`inet_aton` rules) |
| `https://127.1/`, `https://0/` | Short forms of `127.0.0.1` and `0.0.0.0` |
| `https://[::ffff:169.254.169.254]/` | IPv4-mapped IPv6 |
| `https://good.example.com@169.254.169.254/` | Everything before `@` is a username |
| `https://allowed.example.com.evil.net/`, `https://notallowed.example.com/` | Naive `startswith` / `endswith` / `in` checks |
| A name that resolves to `127.0.0.1` | The allowlist checks the name, the connection uses the IP |
| DNS rebinding | Resolves public when checked, internal when fetched |
| A redirect from an allowed host to an internal one | The check ran on the first URL only |

Exercise 04 builds `check_url()` with the standard library `ipaddress` module and handles all but the last two; section 5 covers redirects. For rebinding, connect to the exact IP you checked, or send outbound traffic through an egress proxy that enforces the rules. On the cloud side, require IMDSv2 on AWS (session tokens) so a simple GET cannot read credentials.

**Ethics line:** only test systems you own or have written permission to test. Every test in this chapter calls `127.0.0.1` only, and the SSRF tests never fetch anything: they only decide whether a URL **would** be allowed.

---

## 7. Exercises

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_get_json.py`](exercises/ex01_get_json.py) | GET with headers, timeout, size cap, JSON check, one `ApiError` type; a verified TLS context; refusing `file://` | Catch `HTTPError` before `URLError` |
| [`ex02_retry_backoff.py`](exercises/ex02_retry_backoff.py) | `Retry-After` parsing (seconds and HTTP dates), exponential backoff with a cap, retry only retryable statuses | `sleep` is a parameter: tests pass `list.append` |
| [`ex03_pagination.py`](exercises/ex03_pagination.py) | A **generator** (`yield`) that walks cursor pages; loop, page-limit and same-origin guards | `urljoin` turns `/alerts?cursor=p1` into a full URL |
| [`ex04_url_allowlist.py`](exercises/ex04_url_allowlist.py) | SSRF defence: scheme, userinfo, port, IP literals in every form, internal names, exact allowlist, every resolved address public | `ipaddress.ip_address(...).is_global`; `ipv4_mapped` |
| **Mini-project** [`ex05_intel_client.py`](exercises/ex05_intel_client.py) | A threat-intel enrichment client: token from env, bearer auth, input validation, caching, 429 handling, no redirects, stop on 401, summary report | Validate before you send; cache by the normalised value |

**About documentation IPs.** Tests use only `192.0.2.x`, `198.51.100.x` and `203.0.113.x`. Python correctly says these are **not** global, so exercise 04 has `allow_doc_ranges=True` for the lab to treat them as stand-ins for public addresses. In production leave it `False`.

### Mini-project: a threat-intel enrichment client

The fake API in [`local_api.py`](local_api.py) knows a few indicators (`203.0.113.66` and `bad.example.com` are "malicious") and needs `Authorization: Bearer <token>`. The tests check that your client:

1. gets its token from `INTEL_API_TOKEN` and never shows it in `repr`;
2. refuses plain `http://` except for a local test server;
3. validates each indicator first, so `../../admin` never reaches the API;
4. caches by normalised value (`BAD.example.com.` = `bad.example.com`), 404s included;
5. waits `Retry-After` on 429, but refuses a 600-second wait;
6. stops the whole run at the first 401 (one request, no retry storm);
7. refuses a redirect, so the token stays with the API;
8. produces a summary with counts per verdict and the malicious list ordered by score.

When it passes, connect it to the [IOC extraction lab](../../cybersecurity-track/15-ai-for-security-operations/lab/ioc_extract.py): extract indicators from `fixtures/alert_messy.txt` there, refang them, and feed them to `enrich()` against `local_api.py`.

---

## 8. Demo output (real)

`python python-for-security-course/ch11-web-requests-and-apis/demo.py` prints (the random port is hidden):

```text
== ex01: get_json ==
  /json      -> {'ok': True, 'service': 'fake-api'}
  /status/404 -> ApiError(status=404): HTTP 404 from /status/404
  /notjson   -> ApiError(status=None): expected JSON, got text/html
  /slow?seconds=0.5 -> ApiError(status=None): network error calling /slow?seconds=0.5: timed out
  file://    -> ValueError: refusing non-HTTP URL scheme: file

== ex02: retry with backoff ==
  /flaky (503, 503, 200) -> {'ok': True, 'call': 3} waits: [0.5, 1.0]
  /limited (429 Retry-After: 3) -> {'ok': True, 'call': 2} waits: [3.0]
  /status/401 -> HTTP 401 (not retryable) (tried once)

== ex03: pagination ==
  ids: ['ALERT-1', 'ALERT-2', 'ALERT-3', 'ALERT-4', 'ALERT-5']
  /loop      -> PaginationError: pagination loop: /loop requested twice
  /evil-next -> PaginationError: refusing to follow 'next' to another origin: http://203.0.113.5/collect

== why ex05 refuses redirects: plain urllib forwards your token ==
  302 -> /headers; the redirect target received Authorization: Bearer FAKE-...

== ex05: threat-intel enrichment ==
  203.0.113.66           malicious  92
  bad.example.com        malicious  88
  198.51.100.7           suspicious 55
  192.0.2.10             benign     3
  unknown.example.org    unknown    -
  redirect.example.com   error      -
  ../../admin            error      -

Indicators checked: 7
  malicious  2
  suspicious 1
  benign     1
  unknown    1
  error      2
Block / investigate: 203.0.113.66, bad.example.com
Error: redirect.example.com: refusing to follow redirect (302) to /headers
Error: ../../admin: not an IP address or domain: '../../admin'
  client: IntelClient(base_url='http://127.0.0.1:<port>', token='***') {'requests': 7, 'cache_hits': 0, 'rate_limited': 1}

== ex04: URL allowlist (fake DNS, documentation IPs as stand-ins for public) ==
  OK      https://intel.example.com/v1/ip/203.0.113.66
  BLOCKED https://169.254.169.254/latest/meta-data/      internal address: 169.254.169.254 is 169.254.169.254
  BLOCKED https://2852039166/latest/meta-data/           internal address: 2852039166 is 169.254.169.254
  BLOCKED https://0251.0376.0251.0376/                   internal address: 0251.0376.0251.0376 is 169.254.169.254
  BLOCKED https://intel.example.com@169.254.169.254/     credentials (user@) in URL are not allowed
  BLOCKED https://evil.example.com/                      evil.example.com resolves to internal address 127.0.0.1
  BLOCKED https://metadata.google.internal/              internal hostname: metadata.google.internal
  BLOCKED http://intel.example.com/                      scheme not allowed: http
  BLOCKED file:///etc/passwd                             scheme not allowed: file
```

`rate_limited: 1` is the fake API's planted 429 on the second intel call; the client waited and carried on. `cache_hits: 0` because `enrich()` removes the duplicate `203.0.113.66` before looking anything up; calling `lookup()` again would hit the cache.

---

## 9. Scenario: the "enrich this URL" button

A SOC tool had a button: paste a URL from a phishing email, and the server fetches it to grab the page title and a screenshot. A red-team tester pasted `http://169.254.169.254/latest/meta-data/iam/security-credentials/`. The server, running on a cloud VM with IMDSv1, returned the role name, then the temporary access keys. The keys could read the incident-evidence bucket.

What fixed it, in layers:

1. The fetcher moved to an isolated network segment with no route to internal ranges or the metadata service (an egress proxy enforcing an allowlist).
2. `check_url()`-style validation in code, applied again **after every redirect**, connecting to the checked IP.
3. IMDSv2 required on all instances, and the VM role trimmed to what the fetcher needs (nothing).
4. Fetching phishing URLs moved to a sandbox service built for it, with no credentials.

The same pattern appears in AI agents with a browse tool; the [MCP tool-security lab](../../04-mcp-security/tool-security/lab/secure_tools.py) applies it to an agent's `fetch_url`.

---

## 10. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| No timeout (`requests` has none by default) | One slow server hangs the job, the queue backs up | `timeout=` on every call |
| `verify=False` "just for now" | Token readable by anyone on the path; it never gets removed | Trust the right CA instead |
| Token in the URL (`?api_key=...`) | Lands in proxy logs, browser history, server access logs | `Authorization` header |
| Hard-coded token in the script | Committed to git, copied everywhere | `os.environ`, a secret manager |
| Retrying 401/403 | Account lockout, looks like brute force | Stop and report |
| Retrying immediately in a tight loop | You become the outage (retry storm) | Exponential backoff + jitter + a cap |
| Ignoring `Retry-After` | The API bans your key | Wait as asked, or give up |
| `"169.254.169.254" in url` as an SSRF filter | Bypassed by `2852039166`, `@` tricks, DNS | Parse, normalise, check IPs with `ipaddress`, allowlist hosts |
| `host.endswith("intel.example.com")` | `evilintel.example.com` passes | Exact match, or `"." + domain` suffix |
| Following `next` / redirects anywhere | Token or data sent to another host | Same-origin check; refuse or re-validate redirects |
| `except Exception: pass` around a call | Silent data loss: the report says "0 malicious" | Specific exceptions, record the error in the result |

---

## 11. Interview questions

<details><summary><b>Q1. What is SSRF, and why is the cloud metadata service the classic target?</b></summary>

Server-side request forgery: an attacker makes your server send a request to a destination they choose. The server sits inside the network, so it can reach things the attacker cannot: internal admin panels, databases with HTTP interfaces, and the cloud metadata endpoint at `169.254.169.254`, which (on AWS with IMDSv1) returns temporary credentials for the instance's role to a plain GET. Defences: allowlist destinations, block internal and link-local ranges after resolving names, re-check redirects, isolate the fetcher's network, and require IMDSv2.
</details>

<details><summary><b>Q2. Why is checking the hostname against a blocklist not enough?</b></summary>

There are too many ways to write the same address (decimal, hex, octal, short forms, IPv6-mapped), the name may resolve to an internal IP, DNS can change between check and use (rebinding), and redirects move the request after the check. An allowlist of known-good hosts, plus checks on the resolved IPs and a network-level egress control, holds up much better.
</details>

<details><summary><b>Q3. What does <code>verify=False</code> really expose?</b></summary>

It disables certificate validation, so the client accepts any certificate, including one from an attacker doing a man-in-the-middle. Everything inside the TLS session (bearer tokens, passwords, response data) can be read and modified. The usual root cause is a missing corporate or private CA; the fix is to trust that CA explicitly, not to turn verification off.
</details>

<details><summary><b>Q4. Which HTTP errors should a client retry, and how?</b></summary>

Retry transient ones: 429, 502, 503, 504, sometimes 500, timeouts and connection resets. Use exponential backoff with jitter and a cap on attempts and delay, and honour `Retry-After`. Do not retry 400, 401, 403, 404 or 422; they will fail the same way, and retrying authentication failures can lock accounts or trigger brute-force detections. Make retried operations idempotent (GET, or POST with an idempotency key).
</details>

<details><summary><b>Q5. Where should an API token live in a Python tool?</b></summary>

Outside the code: an environment variable injected by the platform or CI secret store, or fetched at start-up from a secret manager. Send it in the `Authorization` header, never in the URL. Keep it out of `repr`, logs and error messages. Prefer short-lived, least-privilege tokens, and rotate on any suspicion of exposure.
</details>

<details><summary><b>Q6. Why cache threat-intel lookups, and what is the risk?</b></summary>

Alerts repeat the same indicators, and intel APIs are rate-limited and often paid per call, so caching saves money and keeps you under limits. The risk is staleness: an IP that was benign yesterday may be malicious today. Use a TTL that matches how fast the intel changes, cache negative answers for a shorter time, and record when each answer was fetched.
</details>

<details><summary><b>Q7. An API returns a "next" link to a different host. What do you do?</b></summary>

Stop and treat it as an error. Following it would send your request, and possibly your credentials, to a host you did not choose. Pagination links should stay on the same origin; if a provider really uses another host, add it to an explicit allowlist after checking why.
</details>

---

## 12. Checklist

- [ ] All 30 tests pass against my own `exercises/` files.
- [ ] Every HTTP call I write has a timeout, and none disables TLS verification.
- [ ] I can explain which statuses I retry, how long I wait, and when I give up.
- [ ] I can list five ways to write `169.254.169.254` and explain why an allowlist beats a blocklist.
- [ ] I ran `local_api.py` by hand and called it from the Python prompt with a bearer token.
- [ ] I read `check_url` in the [MCP tool-security lab](../../04-mcp-security/tool-security/lab/secure_tools.py) and compared it with mine.
- [ ] I fed the [IOC extraction lab](../../cybersecurity-track/15-ai-for-security-operations/lab/ioc_extract.py) output into my enrichment client.

## References

- `urllib.request`: https://docs.python.org/3/library/urllib.request.html · `http.server`: https://docs.python.org/3/library/http.server.html
- `ipaddress`: https://docs.python.org/3/library/ipaddress.html · `ssl` security considerations: https://docs.python.org/3/library/ssl.html#security-considerations
- requests docs (timeouts, SSL verification; verify for your version): https://requests.readthedocs.io/
- httpx docs (verify for your version): https://www.python-httpx.org/
- RFC 9110 HTTP Semantics (status codes, `Retry-After`): https://www.rfc-editor.org/rfc/rfc9110
- RFC 6585 (429 Too Many Requests): https://www.rfc-editor.org/rfc/rfc6585
- OWASP SSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP API Security Top 10 2023, API7 SSRF: https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/
- AWS docs, IMDSv2 (verify current guidance): https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
- AWS Architecture Blog, "Exponential backoff and jitter": https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/

---

← [Chapter 10: CLI tools, logging and config](../ch10-cli-tools-logging-and-config/README.md) · [Course home](../README.md) · [Chapter 12: Networking and sockets](../ch12-networking-and-sockets/README.md) →
