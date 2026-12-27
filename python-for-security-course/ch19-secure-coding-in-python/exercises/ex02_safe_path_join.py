"""Exercise 02 (starter): join a user-supplied file name to a base folder safely.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch19-secure-coding-in-python -k ex02
"""

from __future__ import annotations

import os
from pathlib import Path, PureWindowsPath


def naive_join(base: str, user_path: str) -> str:
    """Given (vulnerable): os.path.join does NOT stop '..', and an absolute second part wins."""
    return os.path.join(base, user_path)


def safe_join(base: str | Path, user_path: str) -> Path:
    """Return the resolved path inside base, or raise ValueError.

    Rejects: empty names, NUL bytes, absolute paths, drive letters / UNC (C:, \\\\server),
    and anything that resolves outside base (including through '..' and symlinks).
    """
    # TODO: ValueError if user_path is empty or contains "\x00"
    # TODO: ValueError if absolute: os.path.isabs, PureWindowsPath(user_path).drive or .root, or starts with / or \
    # TODO: root = Path(base).resolve(); candidate = (root / user_path).resolve()
    # TODO: ValueError unless candidate.is_relative_to(root); return candidate
    raise NotImplementedError("TODO ex02: safe_join")


def read_user_file(base: str | Path, user_path: str, max_bytes: int = 1_000_000) -> str:
    """Read a text file chosen by the user, only from inside base, with a size limit."""
    # TODO: path = safe_join(base, user_path)
    # TODO: FileNotFoundError if not path.is_file(); ValueError if path.stat().st_size > max_bytes
    # TODO: return path.read_text(encoding="utf-8")
    raise NotImplementedError("TODO ex02: read_user_file")


if __name__ == "__main__":
    print(naive_join("/srv/reports", "../../etc/passwd"))
    print(naive_join("/srv/reports", "/etc/passwd"))
    for name in ["q1.txt", "sub/q2.txt", "../secret.txt", "/etc/passwd", "C:/Windows/win.ini", "a\x00.txt"]:
        try:
            print(f"{name!r:22} -> ok   {safe_join('.', name).name}")
        except ValueError as e:
            print(f"{name!r:22} -> DENY {e}")
