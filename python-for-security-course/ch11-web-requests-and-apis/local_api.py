"""A fake HTTP API for chapter 11, served on 127.0.0.1 only, on a random free port.

Tests and demo.py start it in a background thread:

    from local_api import LocalAPI
    with LocalAPI(token="FAKE-test-token") as api:
        print(api.base_url)             # http://127.0.0.1:54321
        ...                             # call it with urllib
        api.requests                    # what the server received (method, path, headers)

You can also run it by hand and point your exercises at it:

    python python-for-security-course/ch11-web-requests-and-apis/local_api.py

Everything here is FAKE: documentation IP ranges and example.com domains. It binds to
127.0.0.1, so nothing outside your own machine can reach it.

Routes
    GET /json                     200 {"ok": true, ...}
    GET /list                     200 [1, 2, 3]
    GET /notjson                  200 text/html
    GET /big?kb=N                 200 JSON about N KiB long
    GET /slow?seconds=S           sleeps S seconds (max 2), then 200
    GET /status/<code>            that status code with a JSON error body
    GET /headers                  echoes the request headers as JSON
    GET /flaky/<name>?fail=N      503 for the first N calls per <name>, then 200
    GET /limited/<name>?times=N&retry_after=V   429 + Retry-After: V for the first N calls, then 200
    GET /alerts?cursor=C          5 fake alerts, 2 per page, cursor pagination
    GET /loop                     a page whose "next" points to itself
    GET /evil-next                a page whose "next" points to another host
    GET /v1/ip/<ip>               threat-intel lookup (needs Authorization: Bearer <token>)
    GET /v1/domain/<domain>       threat-intel lookup (same)
"""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

ALERTS = [
    {"id": f"ALERT-{n}", "rule": rule, "host": host}
    for n, (rule, host) in enumerate([
        ("BRUTE_FORCE", "vpn-01"), ("NEW_ADMIN", "dc-01"), ("BRUTE_FORCE", "vpn-02"),
        ("DNS_TUNNEL", "ws-17"), ("IMPOSSIBLE_TRAVEL", "idp"),
    ], start=1)
]
PAGE_SIZE = 2

INTEL = {
    "ip": {
        "203.0.113.66": {"verdict": "malicious", "score": 92, "tags": ["c2", "botnet"]},
        "198.51.100.7": {"verdict": "suspicious", "score": 55, "tags": ["scanner"]},
        "192.0.2.10": {"verdict": "benign", "score": 3, "tags": ["corporate-egress"]},
    },
    "domain": {
        "bad.example.com": {"verdict": "malicious", "score": 88, "tags": ["phishing"]},
        "cdn.example.net": {"verdict": "benign", "score": 1, "tags": ["cdn"]},
    },
}


class _State:
    def __init__(self, token: str | None, rate_limit_on: set[int], retry_after: str):
        self.token = token
        self.rate_limit_on = set(rate_limit_on)     # intel request numbers (1-based) that get 429
        self.retry_after = retry_after
        self.lock = threading.Lock()
        self.counters: dict[str, int] = {}
        self.intel_calls = 0
        self.requests: list[tuple[str, str, dict]] = []

    def bump(self, key: str) -> int:
        with self.lock:
            self.counters[key] = self.counters.get(key, 0) + 1
            return self.counters[key]


class _Handler(BaseHTTPRequestHandler):
    server_version = "FakeAPI/1.0"
    state: _State          # set on the subclass made by LocalAPI

    def log_message(self, *args):          # keep test output quiet
        pass

    # ---- helpers --------------------------------------------------------
    def _read_body(self) -> bytes:
        # Windows: always read the whole request body before replying, or the
        # client can see a connection reset instead of your response.
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, body, *, content_type="application/json", headers=None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    # ---- routing --------------------------------------------------------
    def do_GET(self):
        self._read_body()
        st = self.state
        with st.lock:
            st.requests.append(("GET", self.path, dict(self.headers.items())))
        parts = urlsplit(self.path)
        path, query = parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}
        segs = [unquote(s) for s in path.strip("/").split("/")]

        if path == "/json":
            return self._send(200, {"ok": True, "service": "fake-api"})
        if path == "/list":
            return self._send(200, [1, 2, 3])
        if path == "/notjson":
            return self._send(200, b"<html>login page</html>", content_type="text/html")
        if path == "/big":
            kb = min(int(query.get("kb", "1")), 4096)
            return self._send(200, {"blob": "x" * (kb * 1024)})
        if path == "/slow":
            time.sleep(min(float(query.get("seconds", "0.5")), 2.0))
            return self._send(200, {"ok": True, "slow": True})
        if segs[0] == "status" and len(segs) == 2:
            code = int(segs[1])
            return self._send(code, {"error": f"status {code}"})
        if path == "/headers":
            return self._send(200, {"headers": dict(self.headers.items())})
        if segs[0] == "flaky" and len(segs) == 2:
            n = st.bump("flaky:" + segs[1])
            if n <= int(query.get("fail", "2")):
                return self._send(503, {"error": "try again", "call": n})
            return self._send(200, {"ok": True, "call": n})
        if segs[0] == "limited" and len(segs) == 2:
            n = st.bump("limited:" + segs[1])
            if n <= int(query.get("times", "1")):
                return self._send(429, {"error": "slow down"},
                                  headers={"Retry-After": query.get("retry_after", "1")})
            return self._send(200, {"ok": True, "call": n})
        if path == "/alerts":
            cursor = query.get("cursor", "p0")
            if not cursor.startswith("p") or not cursor[1:].isdigit():
                return self._send(400, {"error": "bad cursor"})
            start = int(cursor[1:]) * PAGE_SIZE
            items = ALERTS[start:start + PAGE_SIZE]
            more = start + PAGE_SIZE < len(ALERTS)
            nxt = f"/alerts?cursor=p{int(cursor[1:]) + 1}" if more else None
            return self._send(200, {"items": items, "next": nxt})
        if path == "/loop":
            return self._send(200, {"items": ["again"], "next": "/loop"})
        if path == "/evil-next":
            return self._send(200, {"items": ["page1"], "next": "http://203.0.113.5/collect"})
        if segs[0] == "v1" and len(segs) == 3 and segs[1] in ("ip", "domain"):
            return self._intel(segs[1], segs[2])
        return self._send(404, {"error": "no such route"})

    def do_POST(self):
        self._read_body()
        self._send(405, {"error": "read-only fake API"})

    def _intel(self, kind: str, value: str):
        st = self.state
        if st.token is not None and self.headers.get("Authorization") != f"Bearer {st.token}":
            return self._send(401, {"error": "missing or wrong bearer token"})
        with st.lock:
            st.intel_calls += 1
            call = st.intel_calls
        if call in st.rate_limit_on:
            return self._send(429, {"error": "rate limited"}, headers={"Retry-After": st.retry_after})
        if kind == "domain" and value == "redirect.example.com":
            # A compromised or misconfigured API could redirect you anywhere.
            return self._send(302, {"moved": True}, headers={"Location": "/headers"})
        record = INTEL[kind].get(value.lower())
        if record is None:
            return self._send(404, {"error": "indicator not found"})
        return self._send(200, {"indicator": value.lower(), "type": kind, **record})


class LocalAPI:
    """Run the fake API in a background thread. Use as a context manager."""

    def __init__(self, *, token: str | None = None, rate_limit_on=(), retry_after: str = "1"):
        self.state = _State(token, set(rate_limit_on), retry_after)
        handler = type("BoundHandler", (_Handler,), {"state": self.state})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)   # port 0 = any free port
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        kwargs={"poll_interval": 0.05}, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def requests(self) -> list[tuple[str, str, dict]]:
        with self.state.lock:
            return list(self.state.requests)

    def paths(self) -> list[str]:
        return [path for _, path, _ in self.requests]

    def start(self) -> "LocalAPI":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self) -> "LocalAPI":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


if __name__ == "__main__":
    with LocalAPI(token="FAKE-local-token") as api:
        print(f"Fake API on {api.base_url}  (token: FAKE-local-token). Ctrl+C to stop.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
