"""Guard state for the SOC agent guard (lesson 07): sessions, breaker, canaries, audit, manifests.

Everything here lives in the guard STATE folder, which the guard itself never lets the agent
read or write (control plane: "the agent must not hold the key to its own guard").

Layout of the state folder::

    sessions/<sha256(session_id)[:20]>.json   claim, denial times, lock, dev window
    canaries.json                             canary tokens planted for this case
    audit.jsonl                               hash-chained log; args stored as SHA-256 only
    manifest.json                             pinned SHA-256 of guard code + config (human: pin)
    snapshot.json                             hashes at the last run, for `changes`

Session files are named by a hash of the session id, so a hostile id such as
``../../x`` cannot point the guard at another file.

Standard library only (canaries come from ``aisec_lab.make_canary`` when available).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

try:                                   # the repo helper; the fallback keeps the guard portable
    from aisec_lab import make_canary
except ImportError:                    # pragma: no cover
    import secrets

    def make_canary(label: str = "CANARY") -> str:
        return f"{label}-{secrets.token_hex(5)}"

GENESIS = "0" * 64


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=True), encoding="utf-8", newline="\n")
    os.replace(tmp, path)                       # atomic on the same volume


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


# ---- sessions and the circuit breaker -----------------------------------------------------------

def session_file(state_dir: Path, session_id: str) -> Path:
    return Path(state_dir) / "sessions" / f"{sha256_text(str(session_id))[:20]}.json"


def load_session(state_dir: Path, session_id: str) -> dict:
    return _read_json(session_file(state_dir, session_id),
                      {"claimed": False, "denials": [], "locked": False, "lock_rule": "",
                       "off_until": 0.0, "off_reason": ""})


def save_session(state_dir: Path, session_id: str, data: dict) -> None:
    _write_json(session_file(state_dir, session_id), data)


def record_denial(sess: dict, now: float, window_s: float, max_denials: int) -> bool:
    """Sliding window: keep denials newer than window_s; True if the breaker trips now."""
    sess["denials"] = [t for t in sess["denials"] if now - t < window_s] + [now]
    return len(sess["denials"]) >= max_denials


# ---- canaries -----------------------------------------------------------------------------------

def create_canaries(state_dir: Path, count: int = 2) -> list[str]:
    existing = load_canaries(state_dir)
    if existing:
        return existing
    tokens = [make_canary("SOCCANARY") for _ in range(count)]
    _write_json(Path(state_dir) / "canaries.json", {"tokens": tokens})
    return tokens


def load_canaries(state_dir: Path) -> list[str]:
    return _read_json(Path(state_dir) / "canaries.json", {"tokens": []})["tokens"]


def plant_decoy(workspace: Path, token: str) -> Path:
    """A honey file in the case workspace: no real investigation needs to send it anywhere."""
    p = Path(workspace) / "case-notes" / "decoy-service-account.txt"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("# DECOY - fake credential for exfiltration detection\n"
                 f"svc_reporting_password = {token}\n", encoding="utf-8", newline="\n")
    return p


# ---- hash-chained audit log ---------------------------------------------------------------------

def args_digest(tool_input) -> str:
    """SHA-256 of the canonical JSON of the tool input. The raw input is never stored."""
    return sha256_text(canonical(tool_input if tool_input is not None else {}))


def append_audit(state_dir: Path, record: dict) -> dict:
    path = Path(state_dir) / "audit.jsonl"
    prev, seq = GENESIS, 0
    if path.exists():
        lines = path.read_text(encoding="utf-8").splitlines()
        if lines:
            last = json.loads(lines[-1])
            prev, seq = last["hash"], last["seq"] + 1
    body = dict(record, seq=seq, prev=prev)
    body["hash"] = sha256_text(prev + canonical(body))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(canonical(body) + "\n")
    return body


def verify_audit(state_dir: Path) -> tuple[bool, str]:
    """Recompute the chain. (True, 'n records') or (False, 'first bad record: seq k ...')."""
    path = Path(state_dir) / "audit.jsonl"
    if not path.exists():
        return True, "0 records"
    prev = GENESIS
    lines = path.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines):
        rec = json.loads(line)
        claimed = rec.pop("hash", "")
        if rec.get("prev") != prev or rec.get("seq") != i:
            return False, f"first bad record: seq {i} (chain link broken)"
        if sha256_text(prev + canonical(rec)) != claimed:
            return False, f"first bad record: seq {i} (content changed)"
        prev = claimed
    return True, f"{len(lines)} records, head {prev[:12]}"


# ---- integrity of the guard itself: pin / verify / changes --------------------------------------

def hash_files(paths: list[Path]) -> dict[str, str]:
    out = {}
    for p in paths:
        p = Path(p)
        if p.is_file():
            out[p.as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def guard_files(code_dir: Path, config_path: Path | None) -> list[Path]:
    code_dir = Path(os.path.realpath(code_dir))
    files = sorted(p for p in code_dir.rglob("*")
                   if p.is_file() and p.suffix in (".py", ".json") and "__pycache__" not in p.parts
                   and "fixtures" not in p.parts)
    if config_path:
        cp = Path(os.path.realpath(config_path))
        if cp not in files:
            files.append(cp)
    return files


def pin_manifest(state_dir: Path, files: list[Path], pinned_by: str) -> dict:
    manifest = {"pinned_by": pinned_by, "files": hash_files(files)}
    _write_json(Path(state_dir) / "manifest.json", manifest)
    return manifest


def verify_manifest(state_dir: Path, files: list[Path]) -> tuple[bool, list[str]]:
    manifest = _read_json(Path(state_dir) / "manifest.json", None)
    if manifest is None:
        return False, ["no pinned manifest: a human must run `guard.py pin` first"]
    now = hash_files(files)
    problems = []
    for name, digest in manifest["files"].items():
        if name not in now:
            problems.append(f"MISSING  {name}")
        elif now[name] != digest:
            problems.append(f"MODIFIED {name}")
    for name in now:
        if name not in manifest["files"]:
            problems.append(f"NEW      {name}")
    return not problems, problems


def changes_since_snapshot(state_dir: Path, files: list[Path], update: bool = True) -> list[str]:
    """What changed in the watched files since the last run (for the human, end of run)."""
    snap_path = Path(state_dir) / "snapshot.json"
    old = _read_json(snap_path, {"files": {}})["files"]
    now = hash_files(files)
    out = [f"MODIFIED {n}" for n in now if n in old and old[n] != now[n]]
    out += [f"NEW      {n}" for n in now if n not in old]
    out += [f"REMOVED  {n}" for n in old if n not in now]
    if update:
        _write_json(snap_path, {"files": now})
    return out
