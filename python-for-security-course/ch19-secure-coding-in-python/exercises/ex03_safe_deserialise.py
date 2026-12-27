"""Exercise 03 (starter): replace pickle with JSON + a schema.

The "attack" in this file only ever calls `canary_hit()`, which appends a string to a list.
No shell, no os, no files. Never unpickle data you did not create yourself.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch19-secure-coding-in-python -k ex03
"""

from __future__ import annotations

import json
import pickle
import re
import sys
import types

CANARY_HITS: list[str] = []
ALLOWED_ROLES = {"viewer", "analyst", "admin"}
MAX_BLOB = 4096
USER_RE = re.compile(r"[a-z][a-z0-9_.-]{0,31}")


def canary_hit(msg: str) -> str:
    """Given: the harmless function the 'malicious' pickle calls."""
    CANARY_HITS.append(msg)
    return msg


class _Evil:
    """Given: what an attacker's object looks like. __reduce__ = 'call this function on load'."""
    def __reduce__(self):
        return (canary_hit, ("CANARY: attacker-chosen function ran during unpickling",))


def canary_pickle() -> bytes:
    """Given: build the attacker's blob. (Registers this module by name so pickle can find canary_hit.)"""
    if getattr(sys.modules.get(__name__), "canary_hit", None) is not canary_hit:
        mod = types.ModuleType(__name__)
        mod.canary_hit = canary_hit
        sys.modules[__name__] = mod
    return pickle.dumps(_Evil())


def vulnerable_load_session(blob: bytes) -> object:
    """Given (vulnerable): pickle.loads runs code chosen by whoever made the bytes."""
    return pickle.loads(blob)  # noqa: S301


def dump_session(session: dict) -> bytes:
    # TODO: json.dumps(session, sort_keys=True, separators=(",", ":")).encode("utf-8")
    raise NotImplementedError("TODO ex03: dump_session")


def load_session(blob: bytes) -> dict:
    """Parse JSON and validate. Raise ValueError on anything unexpected.

    Schema: {"user": str matching USER_RE, "roles": list of ALLOWED_ROLES (no duplicates),
             "theme": "light" | "dark", "exp": int > 0}. No other keys. At most MAX_BLOB bytes.
    """
    # TODO: size check first (bytes, at most MAX_BLOB)
    # TODO: json.loads(blob.decode("utf-8")) -- turn UnicodeDecodeError / JSONDecodeError into ValueError
    # TODO: exact keys; user matches USER_RE (fullmatch); roles a list of str, subset of ALLOWED_ROLES, no duplicates
    # TODO: theme light/dark; exp: type(x) is int (True is not allowed) and > 0; return data
    raise NotImplementedError("TODO ex03: load_session")


if __name__ == "__main__":
    blob = canary_pickle()
    vulnerable_load_session(blob)
    print("after pickle.loads :", CANARY_HITS)
    try:
        load_session(blob)
    except ValueError as e:
        print("load_session(pickle blob) ->", e)
    good = dump_session({"user": "ann", "roles": ["analyst"], "theme": "dark", "exp": 1767225600})
    print("round trip         :", load_session(good))
