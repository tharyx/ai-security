"""Lesson 05 exercise: files, JSON and CSV (log and config parsing).

Check:  $env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex05
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"


def load_config(path: Path) -> dict:
    """Read a JSON file into a dict."""
    # TODO: with open(path, encoding="utf-8") as fh: return json.load(fh)
    raise NotImplementedError("TODO ex05: load_config")


def read_users(path: Path) -> list[dict]:
    """Read a CSV with a header row into a list of dicts."""
    # TODO: open with newline="" and use csv.DictReader
    raise NotImplementedError("TODO ex05: read_users")


def risky_users(users: list[dict]) -> list[str]:
    """Sorted usernames whose role is "admin" or "service" and whose mfa is not "yes"."""
    # TODO: a loop or a list comprehension, then sorted()
    raise NotImplementedError("TODO ex05: risky_users")


def parse_auth_log(path: Path) -> tuple[list[dict], int]:
    """Parse lines '<ts> <RESULT> user=<u> ip=<ip>' into dicts with keys ts, result, user, ip.

    Skip blank lines and lines starting with '#'. A line without user= or ip= is BAD:
    count it and carry on. Return (events, bad_line_count).
    """
    # TODO: line.strip(), line.split(), then split each "key=value" part with p.split("=", 1)
    raise NotImplementedError("TODO ex05: parse_auth_log")


def write_jsonl(records: list[dict], path: Path) -> int:
    """Write one JSON object per line (json.dumps(record, sort_keys=True)). Return the count."""
    # TODO: open(path, "w", encoding="utf-8", newline="\n") and fh.write(... + "\n")
    raise NotImplementedError("TODO ex05: write_jsonl")


if __name__ == "__main__":
    print(load_config(DATA / "app_config.json")["app"])
    print(risky_users(read_users(DATA / "users.csv")))
    events, bad = parse_auth_log(DATA / "auth_events.txt")
    print(len(events), "events,", bad, "bad lines")
