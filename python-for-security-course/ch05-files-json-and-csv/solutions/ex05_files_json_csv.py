"""Chapter 05 solution: files, JSON and CSV (log and config parsing).

Run it:  python python-for-security-course/ch05-files-json-and-csv/solutions/ex05_files_json_csv.py
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"


def load_config(path: Path) -> dict:
    """Read a JSON config file into a dict."""
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def read_users(path: Path) -> list[dict]:
    """Read a CSV with a header row into a list of dicts (one per row)."""
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def risky_users(users: list[dict]) -> list[str]:
    """Usernames with role admin or service and MFA not 'yes', sorted."""
    return sorted(
        u["username"] for u in users
        if u.get("role") in ("admin", "service") and u.get("mfa", "").strip().lower() != "yes"
    )


def parse_auth_log(path: Path) -> tuple[list[dict], int]:
    """Parse '<ts> <RESULT> user=<u> ip=<ip>' lines.

    Returns (events, bad_lines). Blank lines and '#' comments are skipped. A line
    with missing fields is counted as bad, not guessed at and not allowed to crash
    the whole run.
    """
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


def write_jsonl(records: list[dict], path: Path) -> int:
    """Write one JSON object per line (the format SIEMs like) and return how many were written."""
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for record in records:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    return len(records)


if __name__ == "__main__":
    print(load_config(DATA / "app_config.json")["app"])
    print(risky_users(read_users(DATA / "users.csv")))
    events, bad = parse_auth_log(DATA / "auth_events.txt")
    print(len(events), "events,", bad, "bad lines")
