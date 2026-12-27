"""Mini-project (starter): bandit-lite, an AST security linter.

    python exercises/ex05_bandit_lite.py data/samples
    python exercises/ex05_bandit_lite.py data/samples --format json --fail-on high --out findings.json

Rule IDs, severities, line numbers, `# nosec` / `# nosec PYS004` suppression,
text or JSON output, and an exit code for CI: 0 = nothing at/above --fail-on,
1 = findings at/above --fail-on, 2 = usage error. Files are parsed, NEVER imported or run.
"""

# No "from __future__ import annotations": a dataclass in a module loaded by file path.

import argparse
import ast
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

RULES = {
    "PYS000": ("LOW", "file could not be parsed"),
    "PYS001": ("HIGH", "eval/exec runs arbitrary code"),
    "PYS002": ("HIGH", "unsafe deserialisation (pickle/marshal/shelve/yaml.load)"),
    "PYS003": ("HIGH", "shell command built from a string (shell=True, os.system, os.popen)"),
    "PYS004": ("MEDIUM", "hard-coded secret"),
    "PYS005": ("MEDIUM", "debug mode enabled"),
    "PYS006": ("MEDIUM", "tempfile.mktemp is race-prone; use mkstemp/NamedTemporaryFile"),
    "PYS007": ("MEDIUM", "TLS certificate verification disabled (verify=False)"),
    "PYS008": ("LOW", "random module is not for secrets; use secrets"),
    "PYS009": ("LOW", "weak hash (md5/sha1) for security use"),
    "PYS010": ("LOW", "assert is removed by python -O; do not use it for checks"),
}

SECRET_NAME_RE = re.compile(r"(?i)(pass(word|wd)?|secret|api_?key|token|private_?key|credential)")
PLACEHOLDERS = {"changeme", "example", "dummy", "placeholder", "xxxxxxxx", "<redacted>"}
ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]*")
NOSEC_RE = re.compile(r"#\s*nosec\b(?P<ids>[\sA-Z0-9,]*)")
DESERIALISERS = {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "shelve.open",
                 "dill.loads", "yaml.unsafe_load", "_pickle.loads"}
RANDOM_FUNCS = {"random.random", "random.choice", "random.choices", "random.randint",
                "random.randrange", "random.getrandbits", "random.sample"}


@dataclass(frozen=True, order=True)
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str
    message: str


class Checker(ast.NodeVisitor):
    """Walks one module. Tracks import aliases so `from pickle import loads as pl` is still caught."""

    def __init__(self, filename: str):
        self.filename = filename
        self.aliases: dict[str, str] = {}
        self.found: list[tuple[int, str]] = []

    def add(self, node: ast.AST, rule: str) -> None:
        self.found.append((node.lineno, rule))

    # ---- names
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for a in node.names:
            self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        self.generic_visit(node)

    def name(self, node: ast.AST) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        parts.append(self.aliases.get(node.id, node.id))
        return ".".join(reversed(parts))

    # ---- checks
    def visit_Call(self, node: ast.Call) -> None:
        name = self.name(node.func)
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        def kw_true(key):
            return isinstance(kw.get(key), ast.Constant) and kw[key].value is True

        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self.add(node, "PYS001")
        if name in DESERIALISERS:
            self.add(node, "PYS002")
        if name == "yaml.load":
            loader = kw.get("Loader", node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in self.name(loader):
                self.add(node, "PYS002")
        if kw_true("shell") or name in {"os.system", "os.popen"}:
            self.add(node, "PYS003")
        if kw_true("debug"):
            self.add(node, "PYS005")
        if name == "tempfile.mktemp":
            self.add(node, "PYS006")
        if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            self.add(node, "PYS007")
        if name in RANDOM_FUNCS:
            self.add(node, "PYS008")
        if name in {"hashlib.md5", "hashlib.sha1"} or (
                name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant)
                and str(node.args[0].value).lower() in {"md5", "sha1"}):
            self.add(node, "PYS009")
        for key, value in kw.items():
            if self.looks_secret(key, value):
                self.add(node, "PYS004")
        self.generic_visit(node)

    @staticmethod
    def looks_secret(name: str, value: ast.AST) -> bool:
        return (bool(SECRET_NAME_RE.search(name)) and isinstance(value, ast.Constant)
                and isinstance(value.value, str) and len(value.value) >= 8
                and value.value.lower() not in PLACEHOLDERS
                and not ENV_NAME_RE.fullmatch(value.value))   # "APP_DB_PASSWORD" names a variable

    def _assign(self, node, targets) -> None:
        for t in targets:
            name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
            if node.value is not None and self.looks_secret(name, node.value):
                self.add(node, "PYS004")
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id.upper() == "DEBUG"
                                                for t in targets):
            if isinstance(node.value, ast.Constant) and node.value.value is True:
                self.add(node, "PYS005")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._assign(node, node.targets)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._assign(node, [node.target])

    def visit_Assert(self, node: ast.Assert) -> None:
        # TODO: every assert statement is a PYS010 finding: self.add(node, "PYS010")
        # TODO: then self.generic_visit(node) so code INSIDE the assert is checked too
        raise NotImplementedError("TODO ex05: Checker.visit_Assert")


def suppressed(line_text: str, rule: str) -> bool:
    # TODO: m = NOSEC_RE.search(line_text); no match -> False
    # TODO: ids = PYS### codes after nosec; no ids -> suppress everything; else only those rules
    raise NotImplementedError("TODO ex05: suppressed")


def scan_source(src: str, filename: str = "<string>") -> list[Finding]:
    # TODO: ast.parse (SyntaxError -> one PYS000 Finding, do not crash)
    # TODO: checker = Checker(filename); checker.visit(tree)
    # TODO: for each (lineno, rule) found: skip if suppressed(that source line, rule)
    # TODO: build Finding(filename, lineno, rule, *RULES[rule]); de-duplicate (set) and return sorted
    raise NotImplementedError("TODO ex05: scan_source")


def scan_path(path, root=None) -> tuple[list[Finding], int]:
    """Scan one .py file or every .py file under a folder. Returns (findings, files_scanned)."""
    # TODO: files = [path] if it is a file, else sorted(path.rglob("*.py"))
    # TODO: file names relative to root, with forward slashes (as_posix)
    # TODO: read_text (utf-8, errors="replace") and scan_source each; NEVER import them
    # TODO: return sorted(findings), len(files)
    raise NotImplementedError("TODO ex05: scan_path")


def summarise(findings: list[Finding]) -> dict:
    # TODO: {"HIGH": n, "MEDIUM": n, "LOW": n}
    raise NotImplementedError("TODO ex05: summarise")


def to_json(findings: list[Finding], files_scanned: int) -> str:
    # TODO: json.dumps({tool, files_scanned, summary, findings: [asdict(f) ...]}, indent=2)
    raise NotImplementedError("TODO ex05: to_json")


def to_text(findings: list[Finding], files_scanned: int) -> str:
    # TODO: one line per finding: file:line: RULE [SEV] message
    # TODO: then a summary line: N files, M findings (HIGH x, MEDIUM y, LOW z)
    raise NotImplementedError("TODO ex05: to_text")


def exit_code(findings: list[Finding], fail_on: str) -> int:
    # TODO: 1 if any finding has SEVERITY_ORDER[severity] >= SEVERITY_ORDER[fail_on.upper()], else 0
    raise NotImplementedError("TODO ex05: exit_code")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="bandit-lite", description="Tiny AST security linter (teaching tool)")
    p.add_argument("path")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", choices=["low", "medium", "high"], default="medium")
    p.add_argument("--out")
    args = p.parse_args(argv)
    if not Path(args.path).exists():
        print(f"bandit-lite: no such path: {args.path}", file=sys.stderr)
        return 2
    findings, n = scan_path(args.path)
    report = to_json(findings, n) if args.format == "json" else to_text(findings, n)
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    return exit_code(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
