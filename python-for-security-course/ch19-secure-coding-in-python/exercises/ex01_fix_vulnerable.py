"""Exercise 01 (starter): fix seven Python-specific vulnerabilities.

Each pair is `vulnerable_x` (given, do NOT use in real code) and `secure_x` (you write it).
The tests prove the IMPACT on the vulnerable version first, then that your fix removes it.
Everything is harmless: the "attacks" read a fake module secret, echo a word, or write a temp file.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch19-secure-coding-in-python -k ex01
"""

# No "from __future__ import annotations": tests recompile some functions from their source.

import ast
import logging
import operator
import os
import random
import secrets
import string
import subprocess
import sys
import tempfile
from pathlib import Path

SECRET_KEY = "FAKE-SIGNING-KEY-" + secrets.token_hex(4)   # built at run time, a module global
DELETED: list[str] = []                                   # the "database" of deleted users


class User:
    def __init__(self, name: str, role: str = "user"):
        self.name = name
        self.role = role


# ---------------------------------------------------------------- 1. eval -> AST arithmetic
def vulnerable_calc(expr: str):
    return eval(expr)  # noqa: S307  - runs ANY Python expression


_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.Div: operator.truediv, ast.USub: operator.neg, ast.UAdd: operator.pos}


def secure_calc(expr: str) -> float:
    """Arithmetic only: numbers, + - * /, unary minus, parentheses. Anything else -> ValueError."""
    # TODO: reject len(expr) > 200; tree = ast.parse(expr, mode="eval") (SyntaxError -> ValueError)
    # TODO: write a small recursive ev(node): ast.Expression -> ev(body); ast.Constant int/float -> value
    # TODO: ast.BinOp / ast.UnaryOp whose op type is in _OPS -> apply _OPS[type(node.op)]
    # TODO: anything else (Name, Call, Attribute, Pow, str...) -> raise ValueError
    raise NotImplementedError("TODO ex01: secure_calc")


# ---------------------------------------------------------------- 2. shell=True -> argument list
def vulnerable_greet(name: str) -> str:
    out = subprocess.run("echo Hello " + name, shell=True, capture_output=True, text=True, timeout=10)
    return out.stdout


GREET_SCRIPT = "import sys; print('Hello ' + sys.argv[1])"


def secure_greet(name: str) -> str:
    """No shell: pass an argument list, so `name` is one argv item, never a command."""
    # TODO: subprocess.run([sys.executable, "-c", GREET_SCRIPT, name], capture_output=True, text=True, timeout=10, check=True)
    # TODO: no shell=True anywhere; return out.stdout
    raise NotImplementedError("TODO ex01: secure_greet")


# ---------------------------------------------------------------- 3. str.format on a user template
def vulnerable_render(template: str, user: User) -> str:
    return template.format(user=user)   # the template can walk attributes: user.__init__.__globals__


def secure_render(template: str, user: User) -> str:
    """string.Template with an explicit dict of allowed fields: $name and $role only."""
    # TODO: string.Template(template).safe_substitute({"name": user.name, "role": user.role})
    # TODO: never pass the object itself to the template
    raise NotImplementedError("TODO ex01: secure_render")


# ---------------------------------------------------------------- 4. random -> secrets
def vulnerable_reset_token(now: int) -> str:
    rng = random.Random(now)            # seeded with the time: anyone who knows the time can rebuild it
    return "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(32))


def secure_reset_token() -> str:
    # TODO: return secrets.token_urlsafe(32)
    raise NotImplementedError("TODO ex01: secure_reset_token")


# ---------------------------------------------------------------- 5. predictable temp file -> mkstemp
def vulnerable_temp_report(directory: str, text: str) -> str:
    path = os.path.join(directory, "report.tmp")          # predictable name in a shared directory
    with open(path, "a", encoding="utf-8") as f:          # opens whatever is already there
        f.write(text)
    return path


def secure_temp_report(directory: str, text: str) -> str:
    """tempfile.mkstemp: random name, created exclusively (O_EXCL), owner-only permissions."""
    # TODO: fd, path = tempfile.mkstemp(dir=directory, prefix="report-", suffix=".tmp")
    # TODO: with os.fdopen(fd, "w", encoding="utf-8") as f: f.write(text)
    # TODO: return path
    raise NotImplementedError("TODO ex01: secure_temp_report")


# ---------------------------------------------------------------- 6. logging secrets
def vulnerable_log_login(logger: logging.Logger, user: str, password: str, ok: bool) -> None:
    logger.info("login user=%s password=%s ok=%s", user, password, ok)


def secure_log_login(logger: logging.Logger, user: str, password: str, ok: bool) -> None:
    """Log who and the outcome. Never the password, not even masked or hashed."""
    # TODO: logger.info("login user=%s ok=%s", user, ok)  -- and nothing about the password
    raise NotImplementedError("TODO ex01: secure_log_login")


# ---------------------------------------------------------------- 7. assert as an access check
def vulnerable_delete_user(actor: User, target: str) -> None:
    assert actor.role == "admin", "admins only"   # removed by `python -O`
    DELETED.append(target)


def secure_delete_user(actor: User, target: str) -> None:
    # TODO: if actor.role != "admin": raise PermissionError("admins only")
    # TODO: then DELETED.append(target)
    raise NotImplementedError("TODO ex01: secure_delete_user")


if __name__ == "__main__":
    print("calc  vuln :", vulnerable_calc("__import__('math').pi"))
    print("calc  safe :", secure_calc("(2 + 3) * -4"))
    print("render vuln:", vulnerable_render("{user.__init__.__globals__[SECRET_KEY]}", User("ann"))[:17], "...")
    print("render safe:", secure_render("Hi $name ($role) {user.__init__.__globals__}", User("ann")))
    print("token vuln :", vulnerable_reset_token(1767225600) == vulnerable_reset_token(1767225600))
    print("greet safe :", secure_greet("ann & echo PWNED").strip())
    with tempfile.TemporaryDirectory() as d:
        print("temp  safe :", Path(secure_temp_report(d, "x")).name.startswith("report-"))
