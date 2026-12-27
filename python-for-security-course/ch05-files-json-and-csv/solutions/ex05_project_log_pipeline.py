"""Chapter 05 mini-project solution: a log-to-findings pipeline.

Read a FAKE sign-in log, detect a brute force that worked and a password spray, and
write the findings as JSON Lines to a path that cannot escape the output folder.
Run it:  python python-for-security-course/ch05-files-json-and-csv/solutions/ex05_project_log_pipeline.py
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"


def parse_auth_log(path: Path) -> tuple[list[dict], int]:
    """GIVEN (your ex05 answer): '<ts> <RESULT> user=<u> ip=<ip>' lines -> (events, bad_lines)."""
    events, bad = [], 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            fields = dict(p.split("=", 1) for p in parts[2:] if "=" in p)
            if len(parts) < 4 or "user" not in fields or "ip" not in fields:
                bad += 1
                continue
            events.append({"ts": parts[0], "result": parts[1], "user": fields["user"], "ip": fields["ip"]})
    return events, bad


def detect(events: list[dict], *, brute_threshold: int = 5, spray_users: int = 3) -> list[dict]:
    """Findings sorted by (rule, ip).

    BRUTE_FORCE_SUCCESS  ``brute_threshold`` or more FAILs in a row for the same (user, ip),
                         then a SUCCESS: {"rule", "user", "ip", "failures"}
    PASSWORD_SPRAY       one ip FAILED against ``spray_users`` or more distinct users: {"rule", "ip", "users"}
    """
    findings = []
    streaks: dict[tuple[str, str], int] = {}
    users_by_ip: dict[str, set[str]] = {}
    for e in events:
        key = (e["user"], e["ip"])
        if e["result"] == "FAIL":
            streaks[key] = streaks.get(key, 0) + 1
            users_by_ip.setdefault(e["ip"], set()).add(e["user"])
        elif e["result"] == "SUCCESS":
            if streaks.get(key, 0) >= brute_threshold:
                findings.append({"rule": "BRUTE_FORCE_SUCCESS", "user": e["user"], "ip": e["ip"], "failures": streaks[key]})
            streaks[key] = 0
        else:
            streaks[key] = 0
    for ip, users in users_by_ip.items():
        if len(users) >= spray_users:
            findings.append({"rule": "PASSWORD_SPRAY", "ip": ip, "users": len(users)})
    return sorted(findings, key=lambda f: (f["rule"], f["ip"]))


def safe_output_path(base_dir: Path, name: str) -> Path:
    """``base_dir / name``, but only if it stays inside base_dir and ends in .jsonl; else ValueError."""
    base = Path(base_dir).resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base) or target == base or target.suffix != ".jsonl":
        raise ValueError(f"refusing output path: {name!r}")
    return target


def run_pipeline(log_path: Path, out_dir: Path, name: str = "findings.jsonl") -> dict:
    """Parse, detect, write JSON Lines; return a summary dict for the run."""
    events, bad = parse_auth_log(log_path)
    findings = detect(events)
    out = safe_output_path(out_dir, name)
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        for f in findings:
            fh.write(json.dumps(f, sort_keys=True) + "\n")
    return {"events": len(events), "bad_lines": bad, "findings": len(findings), "output": str(out)}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        summary = run_pipeline(DATA / "auth_events.txt", Path(tmp))
        print({k: v for k, v in summary.items() if k != "output"})
        print(Path(summary["output"]).read_text(encoding="utf-8"), end="")
