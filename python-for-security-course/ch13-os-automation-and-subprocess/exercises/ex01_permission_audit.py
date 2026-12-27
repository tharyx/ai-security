"""Chapter 13, exercise 1: find world-writable and overly permissive files.

On Linux and macOS, os.stat() gives real permission bits. On Windows the bits are
made up by Python from the read-only flag (almost every file looks like 0o666),
and real access control lives in ACLs (see `icacls`). So audit_tree() accepts a
`modes` dict of SIMULATED modes for teaching and testing on any OS.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex01
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

SECRET_HINTS = (".env", "id_rsa", "id_ed25519", ".pem", ".key", ".p12", ".pfx", "credentials",
                "cwallet.sso", "ewallet.p12", ".netrc", ".pgpass", "orapw")


def describe_mode(mode: int) -> str:
    """'-rw-r--r--' style text for a mode, like `ls -l`."""
    # TODO: one line: stat.filemode(mode)
    raise NotImplementedError("TODO ch13 ex01: describe_mode")


def looks_secret(name: str) -> bool:
    """True if the file name suggests it holds secrets (keys, wallets, .env, password files)."""
    # TODO: lower-case the name; True if any hint in SECRET_HINTS is in it
    raise NotImplementedError("TODO ch13 ex01: looks_secret")


def mode_findings(name: str, mode: int) -> list[str]:
    """Problems with one file or directory mode. Empty list = fine.

    Files:        world-writable, group-writable, secret-readable-by-others, setuid, setgid
    Directories:  world-writable-dir-without-sticky-bit
                  (a world-writable dir WITH the sticky bit, like /tmp at 1777, is normal)
    """
    # TODO: regular files (stat.S_ISREG): S_IWOTH -> 'world-writable', S_IWGRP -> 'group-writable',
    #       looks_secret(name) and (S_IRGRP | S_IROTH) -> 'secret-readable-by-others',
    #       S_ISUID -> 'setuid', S_ISGID -> 'setgid'
    #       directories (stat.S_ISDIR): S_IWOTH without S_ISVTX -> 'world-writable-dir-without-sticky-bit'
    #       use bitwise AND: mode & stat.S_IWOTH
    raise NotImplementedError("TODO ch13 ex01: mode_findings")


def audit_tree(root: str | Path, modes: dict[str, int] | None = None) -> list[dict]:
    """Walk root (without following symlinks) and report every finding.

    modes: optional {relative/posix/path: mode} used INSTEAD of os.lstat for those paths.
    On Windows, paths that are not in `modes` are skipped, because their bits mean nothing.
    Returns dicts {"path", "mode", "finding"} sorted by path then finding.
    """
    # TODO: os.walk(root, followlinks=False); for each name in dirnames + filenames:
    #       rel = (Path(dirpath) / name).relative_to(root).as_posix()
    #       mode = modes[rel] if modes has it; elif os.name == 'nt': skip; else lstat().st_mode (skip symlinks)
    #       append {'path': rel, 'mode': describe_mode(mode), 'finding': f} for each finding
    #       return sorted by (path, finding)
    raise NotImplementedError("TODO ch13 ex01: audit_tree")


if __name__ == "__main__":
    print(describe_mode(stat.S_IFREG | 0o666), mode_findings("app.conf", stat.S_IFREG | 0o666))
    print(describe_mode(stat.S_IFREG | 0o644), mode_findings(".env", stat.S_IFREG | 0o644))
    print(describe_mode(stat.S_IFDIR | 0o1777), mode_findings("tmp", stat.S_IFDIR | 0o1777))
    print(describe_mode(stat.S_IFDIR | 0o777), mode_findings("upload", stat.S_IFDIR | 0o777))
