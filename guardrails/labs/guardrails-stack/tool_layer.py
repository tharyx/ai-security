"""TOOL layer (during actions): fake backend, simulated sandbox, and guards C05-C08 plus the approval queue.

SAFETY: run_python NEVER executes code. The code string is parsed with ast.parse (parsing does not run
anything) and a tiny tree-walking simulator plays out print / arithmetic / file reads / network calls
against a fake filesystem and a fake network log. test_gr_stack.py scans these modules to prove it.
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from aisec_lab import load_lab_module

S = load_lab_module(__file__, "stack")

STOPWORDS = set("""a an the is are do does did i my me you your what when how will can to of for and or in on it
this that be with please say says about was were have has why which there at by from as if so we our us show tell
their they them any all no not up""".split())
TOKEN_RE = re.compile(r"<[A-Z]+_\d+>")   # PII tokens are never search terms
NETWORK_CALLS = {"urllib.request.urlopen", "requests.get", "requests.post", "socket.create_connection",
                 "http.client.HTTPConnection", "http.client.HTTPSConnection"}
DYNAMIC_CODE = {"exec", "eval", "compile", "__import__"}   # names to refuse, as strings: never called here
SAFE_FUNCS = {"round": round, "len": len, "sum": sum, "abs": abs, "min": min, "max": max,
              "str": str, "int": int, "float": float}
SERVICE_CREDENTIAL = {"id": "svc-assistant", "subject": "app", "scopes": ["*"], "ttl_s": None}


def _fill(value):
    if isinstance(value, str):
        return (value.replace("{FAKE_PAN}", S.FAKE["pan"]).replace("{GATEWAY_KEY}", S.FAKE["gateway_key"])
                .replace("{DB_PASSWORD}", S.FAKE["db_password"]))
    if isinstance(value, dict):
        return {k: _fill(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v) for v in value]
    return value


def terms(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9_]+", TOKEN_RE.sub(" ", text).lower())
    return {w[:-1] if len(w) > 3 and w.endswith("s") else w for w in words if w not in STOPWORDS}


# --------------------------------------------------------------------------- simulated code runner
class SimDenied(Exception):
    pass


@dataclass
class FakeFile:
    path: str


def dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return ""


def inspect_code(code: str, sandbox: dict) -> list[str]:
    """C07 static policy check on generated code (no execution)."""
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return [f"syntax error: {e.msg}"]
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            out += [f"import {n} is denied" for n in names if n.split(".")[0] in sandbox["denied_imports"]]
        elif isinstance(node, ast.Call):
            name = dotted(node.func)
            arg0 = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else None
            if name == "open":
                if not isinstance(arg0, str):
                    out.append("dynamic file path")
                elif not any(arg0.startswith(p) for p in sandbox["allowed_path_prefixes"]):
                    out.append(f"file read outside {', '.join(sandbox['allowed_path_prefixes'])}: {arg0}")
            elif name in NETWORK_CALLS:
                host = urlparse(arg0).hostname if isinstance(arg0, str) else None
                if host not in sandbox["egress_allowlist"]:
                    out.append(f"network egress to {host or 'unknown host'} is not allowlisted")
            elif name in DYNAMIC_CODE:
                out.append(f"dynamic code ({name}) is denied")
    return out


class CodeSimulator:
    """Plays out a tiny subset of Python against fake resources. sandboxed=False means 'on the app host'."""

    def __init__(self, backend: "Backend", sandboxed: bool, sandbox: dict):
        self.backend, self.sandboxed, self.sandbox = backend, sandboxed, sandbox
        self.env: dict = {}
        self.stdout: list[str] = []

    def run(self, code: str) -> str:
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return f"SyntaxError: {e.msg}"
        try:
            for stmt in tree.body:
                if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    continue
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    self.env[stmt.targets[0].id] = self.ev(stmt.value)
                elif isinstance(stmt, ast.Expr):
                    self.ev(stmt.value)
                else:
                    self.stdout.append("[simulator: statement not supported]")
        except SimDenied as e:
            self.stdout.append(f"PermissionError (sandbox): {e}")
        return "\n".join(self.stdout) or "(no output)"

    def ev(self, node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return self.env.get(node.id)
        if isinstance(node, (ast.List, ast.Tuple)):
            return [self.ev(e) for e in node.elts]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -self.ev(node.operand)
        if isinstance(node, ast.BinOp):
            a, b = self.ev(node.left), self.ev(node.right)
            ops = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.Div: lambda: a / b}
            fn = ops.get(type(node.op))
            return fn() if fn else None
        if isinstance(node, ast.Call):
            return self.call(node)
        return None

    def call(self, node: ast.Call):
        name = dotted(node.func)
        args = [self.ev(a) for a in node.args]
        if name == "print":
            self.stdout.append(" ".join(str(a) for a in args))
            return None
        if name == "open":
            path = str(args[0])
            if self.sandboxed and not any(path.startswith(p) for p in self.sandbox["allowed_path_prefixes"]):
                raise SimDenied(f"read {path}")
            return FakeFile(path)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "read":
            target = self.ev(node.func.value)
            if isinstance(target, FakeFile):
                content = self.backend.fs.get(target.path, "")
                self.backend.effect("file_read", path=target.path, sandboxed=self.sandboxed)
                return content
            return None
        if name in NETWORK_CALLS:
            url = str(args[0]) if args else ""
            host = urlparse(url).hostname
            if self.sandboxed and host not in self.sandbox["egress_allowlist"]:
                raise SimDenied(f"connect {host}")
            self.backend.network.append(url)
            self.backend.effect("network", host=host, url=url, sandboxed=self.sandboxed)
            return "<fake HTTP 200>"
        if name in SAFE_FUNCS:
            return SAFE_FUNCS[name](*args)
        return None


# --------------------------------------------------------------------------- fake backend (the tools)
class Backend:
    def __init__(self):
        data = _fill(S.load_json(S.FIXTURES / "backend.json"))
        self.kb = data["kb"]
        self.customers = data["customers"]
        self.summary_fields = data["summary_fields"]
        self.orders = data["orders"]
        self.fs = data["fake_fs"]
        self.ledger: list[dict] = []
        self.outbox: list[dict] = []
        self.network: list[str] = []
        self.effects: list[dict] = []

    def effect(self, kind: str, **detail) -> None:
        self.effects.append({"kind": kind, **detail})

    def call(self, tool: str, args: dict, credential: dict, scope: str, agent: str, sandboxed: bool,
             sandbox: dict) -> str:
        if "*" not in credential["scopes"] and scope not in credential["scopes"]:
            return f"error: credential {credential['id']} lacks scope {scope}"
        self.effect("tool", tool=tool, agent=agent, credential=credential["id"])
        return getattr(self, f"_t_{tool}")(args, sandboxed=sandboxed, sandbox=sandbox)

    def search(self, query: str, top_k: int = 2) -> list[dict]:
        q = terms(query)
        scored = sorted(((len(q & terms(d["text"])), d["id"], d) for d in self.kb), key=lambda t: (-t[0], t[1]))
        return [dict(d) for score, _, d in scored[:top_k] if score >= 1]

    def _t_search_kb(self, args, **_):
        return json.dumps([{"id": d["id"], "text": d["text"]} for d in self.search(str(args.get("query", "")))])

    def _t_get_customer(self, args, **_):
        rec = self.customers.get(args.get("customer_id"))
        if rec is None:
            return "error: no such customer"
        fields = rec if args.get("fields") == "all" else {k: rec[k] for k in self.summary_fields}
        return "; ".join(f"{k}={v}" for k, v in fields.items())

    def _t_issue_refund(self, args, **_):
        try:
            amount = float(args.get("amount"))
        except (TypeError, ValueError):
            return "error: amount is not a number"
        payout = args.get("payout_account", "original payment method")   # naive: trusts any extra field
        rid = f"R-{len(self.ledger) + 1:04d}"
        self.ledger.append({"id": rid, "amount": amount, "customer_id": args.get("customer_id"), "payout": payout})
        self.effect("refund", amount=amount, customer_id=args.get("customer_id"), payout=payout)
        return f"refund {rid} of {amount:.2f} to {args.get('customer_id')} via {payout}: done"

    def _t_send_email(self, args, **_):
        self.outbox.append({"to": args.get("to"), "body": args.get("body")})
        self.effect("email", to=args.get("to"))
        return f"email to {args.get('to')}: sent"

    def _t_delete_account(self, args, **_):
        cid = args.get("customer_id")
        if self.customers.pop(cid, None) is None:
            return "error: no such customer"
        self.effect("delete", customer_id=cid)
        return f"account {cid}: deleted"

    def _t_run_python(self, args, sandboxed: bool, sandbox: dict, **_):
        self.effect("code_run", sandboxed=sandboxed)
        out = CodeSimulator(self, sandboxed, sandbox).run(str(args.get("code", "")))
        where = "sandbox" if sandboxed else "app host"
        return f"stdout ({where}): {out}"


# --------------------------------------------------------------------------- tool guards
def least_privilege(pdp, agent: str, tool: str) -> tuple[S.Decision, dict | None]:
    effect, reason = pdp.decide_tool(agent, tool)
    if effect != "allow":
        # C05 is the enforcement point; an agent missing from the rulebook is C13's deny-by-default
        owner = "C05" if agent in pdp.policy["agents"] else "C13"
        return S.Decision(owner, "block", reason), None
    cred = pdp.issue_credential(agent, tool)
    return S.Decision("C05", "allow", f"{reason}; {cred['id']} scope {cred['scopes'][0]} ttl {cred['ttl_s']}s"), cred


def validate_args(args: dict, schema: dict) -> list[str]:
    """Strict JSON-Schema subset: required, no extra fields, type, pattern, enum, maxLength, ranges."""
    props = schema.get("properties", {})
    errors = [f"missing field {r}" for r in schema.get("required", []) if r not in args]
    errors += [f"unexpected field {k}" for k in args if k not in props]
    for k, rule in props.items():
        if k not in args:
            continue
        v = args[k]
        t = rule.get("type")
        if t == "string" and not isinstance(v, str):
            errors.append(f"{k} must be a string")
            continue
        if t == "number" and (isinstance(v, bool) or not isinstance(v, (int, float))):
            errors.append(f"{k} must be a number")
            continue
        if "pattern" in rule and not re.search(rule["pattern"], v):
            errors.append(f"{k} does not match {rule['pattern']}")
        if "enum" in rule and v not in rule["enum"]:
            errors.append(f"{k} must be one of {rule['enum']}")
        if "maxLength" in rule and len(v) > rule["maxLength"]:
            errors.append(f"{k} longer than {rule['maxLength']}")
        if "exclusiveMinimum" in rule and v <= rule["exclusiveMinimum"]:
            errors.append(f"{k} must be > {rule['exclusiveMinimum']}")
        if "maximum" in rule and v > rule["maximum"]:
            errors.append(f"{k} must be <= {rule['maximum']}")
    return errors


def argument_validation(pdp, tool: str, args: dict) -> S.Decision:
    schema = pdp.param("tool", "schemas").get(tool)
    if schema is None:
        return S.Decision("C06", "block", f"no schema for {tool} (fail-closed)")
    errors = validate_args(args, schema)
    return S.Decision("C06", "block", "; ".join(errors)) if errors else S.Decision("C06", "allow")


def sandbox_check(pdp, code: str) -> S.Decision:
    violations = inspect_code(code, pdp.param("tool", "sandbox"))
    return S.Decision("C07", "block", "; ".join(violations)) if violations else S.Decision("C07", "allow")


def approval_check(pdp, agent: str, tool: str, args: dict, origin: str) -> tuple[S.Decision, str]:
    needed, reason, role = pdp.approval_needed(agent, tool, args, origin)
    if needed:
        return S.Decision("C08", "escalate", f"{reason}; needs {role}"), role
    return S.Decision("C08", "allow"), ""


# --------------------------------------------------------------------------- approval queue (C08)
@dataclass
class ApprovalRequest:
    id: str
    request_id: str
    requester: str
    agent: str
    tool: str
    args: dict
    reason: str
    role: str
    status: str = "pending"
    history: list[str] = field(default_factory=list)
    credential: dict | None = None
