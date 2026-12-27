"""Exercise 02 (solution): join a user-supplied file name to a base folder safely.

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
    if not user_path or "\x00" in user_path:
        raise ValueError("empty name or NUL byte")
    win = PureWindowsPath(user_path)
    if os.path.isabs(user_path) or win.drive or win.root or user_path.startswith(("/", "\\")):
        raise ValueError("absolute paths are not allowed")
    root = Path(base).resolve()
    candidate = (root / user_path).resolve()          # resolve() follows '..' and symlinks
    if not candidate.is_relative_to(root):            # Python 3.9+
        raise ValueError("path escapes the base folder")
    return candidate


def read_user_file(base: str | Path, user_path: str, max_bytes: int = 1_000_000) -> str:
    """Read a text file chosen by the user, only from inside base, with a size limit."""
    path = safe_join(base, user_path)
    if not path.is_file():
        raise FileNotFoundError(user_path)
    if path.stat().st_size > max_bytes:
        raise ValueError("file too large")
    return path.read_text(encoding="utf-8")


if __name__ == "__main__":
    print(naive_join("/srv/reports", "../../etc/passwd"))
    print(naive_join("/srv/reports", "/etc/passwd"))
    for name in ["q1.txt", "sub/q2.txt", "../secret.txt", "/etc/passwd", "C:/Windows/win.ini", "a\x00.txt"]:
        try:
            print(f"{name!r:22} -> ok   {safe_join('.', name).name}")
        except ValueError as e:
            print(f"{name!r:22} -> DENY {e}")
