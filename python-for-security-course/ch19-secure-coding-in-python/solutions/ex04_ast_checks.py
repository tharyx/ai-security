"""Exercise 04 (solution): find dangerous code by reading its syntax tree (AST).

ast.parse() only READS the code. Nothing is imported or executed, so it is safe to
scan untrusted or vulnerable files this way (unlike importing them).

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch19-secure-coding-in-python -k ex04
"""

from __future__ import annotations

import ast
import re

SECRET_NAME_RE = re.compile(r"(?i)(pass(word|wd)?|secret|api_?key|token|private_?key|credential)")
PLACEHOLDERS = {"changeme", "example", "dummy", "placeholder", "xxxxxxxx", "<redacted>"}
ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]*")   # values like APP_DB_PASSWORD are env var NAMES
DESERIALISERS = {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "shelve.open",
                 "dill.loads", "yaml.unsafe_load"}


def call_name(node: ast.AST) -> str:
    """Dotted name of a call target: eval -> 'eval', pickle.loads -> 'pickle.loads', x().y -> ''."""
    if isinstance(node, ast.Call):
        node = node.func
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(node.id)
    return ".".join(reversed(parts))


def _calls(src: str):
    return [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call)]


def find_eval_exec(src: str) -> list[int]:
    """Line numbers of eval(...) and exec(...) calls (also builtins.eval / builtins.exec)."""
    names = {"eval", "exec", "builtins.eval", "builtins.exec"}
    return sorted(c.lineno for c in _calls(src) if call_name(c) in names)


def _kw_is(call: ast.Call, name: str, value) -> bool:
    return any(k.arg == name and isinstance(k.value, ast.Constant) and k.value.value is value
               for k in call.keywords)


def find_unsafe_deserialise(src: str) -> list[int]:
    """pickle/marshal/shelve/dill loads, yaml.unsafe_load, and yaml.load WITHOUT a safe Loader."""
    lines = []
    for c in _calls(src):
        name = call_name(c)
        if name in DESERIALISERS:
            lines.append(c.lineno)
        elif name == "yaml.load":
            loader = next((k.value for k in c.keywords if k.arg == "Loader"), None)
            if loader is None and len(c.args) > 1:
                loader = c.args[1]
            if loader is None or "Safe" not in call_name(loader):
                lines.append(c.lineno)
    return sorted(lines)


def find_shell_true(src: str) -> list[int]:
    """Any call with shell=True, plus os.system(...) and os.popen(...)."""
    return sorted(c.lineno for c in _calls(src)
                  if _kw_is(c, "shell", True) or call_name(c) in {"os.system", "os.popen"})


def _looks_secret(name: str, value: ast.AST) -> bool:
    return (bool(SECRET_NAME_RE.search(name)) and isinstance(value, ast.Constant)
            and isinstance(value.value, str) and len(value.value) >= 8
            and value.value.lower() not in PLACEHOLDERS
            and not ENV_NAME_RE.fullmatch(value.value))   # "APP_DB_PASSWORD" names a variable


def find_hardcoded_secrets(src: str) -> list[int]:
    """`password = "..."`, `self.api_key = "..."`, `connect(password="...")` with a literal str >= 8 chars."""
    lines = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
                if node.value is not None and _looks_secret(name, node.value):
                    lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            lines += [node.lineno for k in node.keywords if k.arg and _looks_secret(k.arg, k.value)]
    return sorted(set(lines))


if __name__ == "__main__":
    sample = (
        "import pickle, subprocess, yaml\n"
        "DB_PASSWORD = 'FAKE-db-pass-123'\n"
        "def run(cmd, blob, text):\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    eval(text)\n"
        "    yaml.load(text)\n"
        "    yaml.load(text, Loader=yaml.SafeLoader)\n"
        "    return pickle.loads(blob)\n"
    )
    print("eval/exec   :", find_eval_exec(sample))
    print("deserialise :", find_unsafe_deserialise(sample))
    print("shell=True  :", find_shell_true(sample))
    print("secrets     :", find_hardcoded_secrets(sample))
