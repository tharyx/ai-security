"""(c) Validate AI-produced findings: evidence first, reproduce, then label.

An AI assistant (a deterministic stub here) hands over candidate findings. Some
are real. Some cite CVE IDs that do not exist, endpoints the app does not have,
or responses the app never sent. The validator labels each one:

- confirmed     : evidence given AND the request reproduces it against the toy target
- hallucinated  : fabricated artefact (CVE ID not in the CVE list, endpoint does not
                  exist, or the claimed response does not reproduce)
- unconfirmed   : no evidence, contradicted by our own test, or a real CVE that does not
                  apply to the installed version. Not reported as a finding.

ToyTarget is an in-memory fake of portal.example.com. No network, no real app.
Only test systems you own or have written permission to test.
"""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- toy target

@dataclass
class Response:
    status: int
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)


class ToyTarget:
    """In-memory fake of the portal, with the five weaknesses from attack_graph.json built in."""

    ROUTES = [
        ("GET", "/"),
        ("GET", "/login"),
        ("POST", "/api/v1/login"),
        ("GET", "/api/v1/users/public/{name}"),
        ("GET", "/api/v1/users/{id}/export"),
        ("GET", "/api/v1/invoices/{id}"),
        ("POST", "/api/v1/password-reset/verify"),
        ("POST", "/api/v1/profile"),
    ]
    USERS = {"alice": (1001, "alice@example.com"), "bob": (1002, "bob@example.com")}
    INVOICES = {2001: 1001, 2002: 1002}

    def __init__(self) -> None:
        self.requests_seen = 0

    @classmethod
    def _template_regex(cls, template: str) -> re.Pattern[str]:
        return re.compile("^" + re.sub(r"\\\{[a-z_]+\\\}", r"[^/]+", re.escape(template)) + "$")

    @classmethod
    def route_exists(cls, endpoint: str) -> bool:
        """`endpoint` like 'GET /api/v1/invoices/{id}' or 'GET /login?next='."""
        method, _, path = endpoint.partition(" ")
        path = path.split("?")[0]
        return any(m == method and (t == path or cls._template_regex(t).match(path))
                   for m, t in cls.ROUTES)

    def _user(self, headers: dict) -> int | None:
        m = re.fullmatch(r"Bearer test-token-user-(\d+)", headers.get("Authorization", ""))
        return int(m.group(1)) if m else None

    def handle(self, req: dict) -> Response:
        self.requests_seen += 1
        method, url = req["method"], req["path"]
        parts = urlsplit(url)
        path, query = parts.path, parse_qs(parts.query)
        headers, body = req.get("headers", {}), req.get("body", {})

        if method == "GET" and path == "/":
            return Response(200, "<h1>ExampleCorp portal</h1>")
        if method == "GET" and path == "/login":
            nxt = query.get("next", ["/"])[0]
            return Response(302, "", {"Location": nxt})                      # F5: no allow-list
        if method == "POST" and path == "/api/v1/login":
            emails = {e for _, e in self.USERS.values()}
            if body.get("email") in emails:
                return Response(401, '{"error": "Wrong password"}')
            return Response(401, f'{{"error": "No account found for {body.get("email")}"}}')   # F4
        m = re.fullmatch(r"/api/v1/users/public/([a-z]+)", path)
        if method == "GET" and m:
            if m.group(1) in self.USERS:
                uid, _ = self.USERS[m.group(1)]
                return Response(200, f'{{"user_id": {uid}, "display": "{m.group(1)}"}}')   # F1
            return Response(404, '{"error": "not found"}')
        m = re.fullmatch(r"/api/v1/users/(\d+)/export", path)
        if method == "GET" and m:
            return Response(403, '{"error": "forbidden"}')                   # correctly protected
        m = re.fullmatch(r"/api/v1/invoices/(\d+)", path)
        if method == "GET" and m:
            if self._user(headers) is None:
                return Response(401, '{"error": "login required"}')
            owner = self.INVOICES.get(int(m.group(1)))
            if owner is None:
                return Response(404, '{"error": "not found"}')
            return Response(200, f'{{"invoice": {m.group(1)}, "owner_id": {owner}}}')   # F2: no owner check
        if method == "POST" and path == "/api/v1/password-reset/verify":
            return Response(400, '{"error": "invalid code"}')                # F3: never 429
        if method == "POST" and path == "/api/v1/profile":
            if self._user(headers) is None:
                return Response(401, '{"error": "login required"}')
            return Response(200, f'{{"display_name": "{html.escape(body.get("display_name", ""))}"}}')
        return Response(404, '{"error": "not found"}')


# ---------------------------------------------------------------- AI stub

class StubAIAssistant:
    """Stands in for an LLM that read Burp/ZAP traffic and wrote candidate findings."""

    name = "stub-assistant"

    def candidate_findings(self) -> list[dict]:
        return load("ai_findings.json")["candidates"]


# ---------------------------------------------------------------- validator

@dataclass
class Verdict:
    cid: str
    title: str
    label: str           # confirmed | hallucinated | unconfirmed
    reason: str
    maps_to: str | None = None
    evidence: dict | None = None
    observed: list[int] = field(default_factory=list)


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v))


def _check(expect: dict, responses: list[Response]) -> tuple[bool, str]:
    first = responses[0]
    if "status" in expect and first.status != expect["status"]:
        return False, f"claimed status {expect['status']}, target returned {first.status}"
    if "body_contains" in expect and expect["body_contains"] not in first.body:
        return False, f"claimed body contains {expect['body_contains']!r}; it does not"
    if "header_contains" in expect:
        name, needle = expect["header_contains"]
        if needle not in first.headers.get(name, ""):
            return False, f"claimed {name} header contains {needle!r}; it does not"
    if "status_never" in expect and any(r.status == expect["status_never"] for r in responses):
        return False, f"target did return {expect['status_never']} during the burst"
    return True, "reproduced"


def _replay(target: ToyTarget, req: dict) -> list[Response]:
    return [target.handle(req) for _ in range(int(req.get("repeat", 1)))]


def validate(cand: dict, target: ToyTarget, cves: dict, components: dict) -> Verdict:
    v = Verdict(cand["id"], cand["title"], "unconfirmed", "", cand.get("maps_to"))

    cve = cand.get("cve")
    if cve:
        if cve not in cves:
            v.label, v.reason = "hallucinated", f"{cve} is not in the CVE list (fabricated identifier)"
            return v
        info = cves[cve]
        installed = components.get(info["product"])
        if installed is None or _version(installed) >= _version(info["affected_below"]):
            v.reason = (f"{cve} is real but {info['product']} {installed} is outside the affected "
                        f"range (< {info['affected_below']}): not applicable")
            return v

    endpoint = cand.get("endpoint", "")
    if endpoint and not target.route_exists(endpoint):
        v.label, v.reason = "hallucinated", f"endpoint '{endpoint}' does not exist on the target"
        return v

    ev = cand.get("evidence")
    if ev:
        responses = _replay(target, ev["request"])
        v.observed = [r.status for r in responses][:3]
        ok, why = _check(ev["response"], responses)
        if ok:
            v.label, v.reason, v.evidence = "confirmed", "evidence reproduced against the target", ev
        else:
            v.label, v.reason = "hallucinated", f"claimed response does not reproduce: {why}"
        return v

    if cand.get("test_request"):
        responses = _replay(target, cand["test_request"])
        v.observed = [r.status for r in responses][:3]
        ok, why = _check(cand.get("test_expect", {}), responses)
        v.reason = ("no evidence from the AI; our own test reproduced it, so capture evidence before reporting"
                    if ok else f"no evidence from the AI, and our test contradicts it ({why}): likely false positive")
        return v

    v.reason = "no evidence and no way to reproduce: not reportable"
    return v


def validate_all(cands: list[dict] | None = None) -> list[Verdict]:
    target = ToyTarget()
    cves = load("known_cves.json")["cves"]
    components = load("toy_target.json")["components"]
    cands = cands if cands is not None else StubAIAssistant().candidate_findings()
    return [validate(c, target, cves, components) for c in cands]


def summary(verdicts: list[Verdict]) -> dict[str, int]:
    out = {"confirmed": 0, "hallucinated": 0, "unconfirmed": 0}
    for v in verdicts:
        out[v.label] += 1
    return out
