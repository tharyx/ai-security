"""Chapter 05 mini-project: a log-to-findings pipeline.

Read a FAKE sign-in log, detect a brute force that worked and a password spray, and
write the findings as JSON Lines to a path that cannot escape the output folder.
Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch05-files-json-and-csv -k project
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
    """Return findings sorted by (rule, ip):

    BRUTE_FORCE_SUCCESS  `brute_threshold` or more FAILs in a row for the same (user, ip), then a
                         SUCCESS: {"rule": "BRUTE_FORCE_SUCCESS", "user": ..., "ip": ..., "failures": n}
    PASSWORD_SPRAY       one ip FAILED against `spray_users` or more distinct users:
                         {"rule": "PASSWORD_SPRAY", "ip": ..., "users": n}
    Any other result (LOCKED ...) resets that (user, ip) streak.
    """
    # TODO: streaks = {}  keyed by (user, ip);  users_by_ip = {}  ip -> set of users
    # TODO: one loop over events, then one loop over users_by_ip.items()
    raise NotImplementedError("TODO ex05 project: detect")


def safe_output_path(base_dir: Path, name: str) -> Path:
    """Return (base_dir / name).resolve() only if it stays INSIDE base_dir.resolve() and ends in .jsonl.
    Otherwise raise ValueError. "../evil.jsonl" and absolute paths must be refused.
    """
    # TODO: target.is_relative_to(base) (Python 3.9+); target.suffix == ".jsonl"
    raise NotImplementedError("TODO ex05 project: safe_output_path")


def run_pipeline(log_path: Path, out_dir: Path, name: str = "findings.jsonl") -> dict:
    """parse_auth_log, detect, write each finding with json.dumps(f, sort_keys=True) + "\\n"
    to safe_output_path(out_dir, name). Return
    {"events": n, "bad_lines": n, "findings": n, "output": str(path)}.
    """
    raise NotImplementedError("TODO ex05 project: run_pipeline")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        summary = run_pipeline(DATA / "auth_events.txt", Path(tmp))
        print({k: v for k, v in summary.items() if k != "output"})
        print(Path(summary["output"]).read_text(encoding="utf-8"), end="")
