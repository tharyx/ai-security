"""Chapter 13, exercise 1 (SOLUTION): find world-writable and overly permissive files.

On Linux and macOS, os.stat() gives real permission bits. On Windows the bits are
made up by Python from the read-only flag (almost every file looks like 0o666),
and real access control lives in ACLs (see `icacls`). So audit_tree() accepts a
`modes` dict of SIMULATED modes for teaching and testing on any OS.

Check:  python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex01
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

SECRET_HINTS = (".env", "id_rsa", "id_ed25519", ".pem", ".key", ".p12", ".pfx", "credentials",
                "cwallet.sso", "ewallet.p12", ".netrc", ".pgpass", "orapw")


def describe_mode(mode: int) -> str:
    """'-rw-r--r--' style text for a mode, like `ls -l`."""
    return stat.filemode(mode)


def looks_secret(name: str) -> bool:
    """True if the file name suggests it holds secrets (keys, wallets, .env, password files)."""
    low = name.lower()
    return any(h in low for h in SECRET_HINTS)


def mode_findings(name: str, mode: int) -> list[str]:
    """Problems with one file or directory mode. Empty list = fine.

    Files:        world-writable, group-writable, secret-readable-by-others, setuid, setgid
    Directories:  world-writable-dir-without-sticky-bit
                  (a world-writable dir WITH the sticky bit, like /tmp at 1777, is normal)
    """
    found: list[str] = []
    if stat.S_ISREG(mode) and mode & stat.S_IWOTH:
        found.append("world-writable")
    if stat.S_ISREG(mode) and mode & stat.S_IWGRP:
        found.append("group-writable")
    if stat.S_ISREG(mode) and looks_secret(name) and mode & (stat.S_IRGRP | stat.S_IROTH):
        found.append("secret-readable-by-others")
    if stat.S_ISREG(mode) and mode & stat.S_ISUID:
        found.append("setuid")
    if stat.S_ISREG(mode) and mode & stat.S_ISGID:
        found.append("setgid")
    if stat.S_ISDIR(mode) and mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
        found.append("world-writable-dir-without-sticky-bit")
    return found


def audit_tree(root: str | Path, modes: dict[str, int] | None = None) -> list[dict]:
    """Walk root (without following symlinks) and report every finding.

    modes: optional {relative/posix/path: mode} used INSTEAD of os.lstat for those paths.
    On Windows, paths that are not in `modes` are skipped, because their bits mean nothing.
    Returns dicts {"path", "mode", "finding"} sorted by path then finding.
    """
    root = Path(root)
    results: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if modes is not None and rel in modes:
                mode = modes[rel]
            elif os.name == "nt":
                continue
            else:
                mode = full.lstat().st_mode
                if stat.S_ISLNK(mode):
                    continue
            for finding in mode_findings(name, mode):
                results.append({"path": rel, "mode": describe_mode(mode), "finding": finding})
    return sorted(results, key=lambda r: (r["path"], r["finding"]))


if __name__ == "__main__":
    print(describe_mode(stat.S_IFREG | 0o666), mode_findings("app.conf", stat.S_IFREG | 0o666))
    print(describe_mode(stat.S_IFREG | 0o644), mode_findings(".env", stat.S_IFREG | 0o644))
    print(describe_mode(stat.S_IFDIR | 0o1777), mode_findings("tmp", stat.S_IFDIR | 0o1777))
    print(describe_mode(stat.S_IFDIR | 0o777), mode_findings("upload", stat.S_IFDIR | 0o777))
