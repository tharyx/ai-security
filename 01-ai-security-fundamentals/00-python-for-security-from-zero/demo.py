"""Run every Python-from-zero exercise on the FAKE data and print one line per check.

    python 01-ai-security-fundamentals/00-python-for-security-from-zero/demo.py

It uses solutions/ by default; set PYZERO_DIR=exercises to run your own files.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from aisec_lab import MockLLM, load_lab_module

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
TARGET = Path(os.environ.get("PYZERO_DIR", "solutions"))
TARGET = TARGET if TARGET.is_absolute() else HERE / TARGET


def load(name: str):
    return load_lab_module(str(TARGET / "_anchor.py"), name)


def main() -> None:
    print(f"Python-from-zero demo, files from: {TARGET.name}/\n")

    ex01 = load("ex01_values_strings")
    print("[01] masked key in a log line:  ", ex01.mask_secret("sk-test-FAKE-1234abcd"))

    ex05 = load("ex05_files_json_csv")
    events, bad = ex05.parse_auth_log(DATA / "auth_events.txt")
    print(f"[05] parsed auth log:             {len(events)} events, {bad} bad lines skipped")

    ex02 = load("ex02_conditions_loops")
    results_for_alice = [e["result"] for e in events if e["user"] == "alice@example.com"]
    print("[02] alice brute force, then in: ", ex02.brute_force_then_success(results_for_alice))
    print("[02] analyst asks to delete:     ", ex02.decide("analyst", "delete", True))

    ex03 = load("ex03_collections")
    counts = ex03.failures_by_ip(events)
    spray = {ip: len(users) for ip, users in ex03.users_per_ip(events).items() if len(users) >= 3}
    print("[03] IPs with >= 4 failures:     ", ex03.noisy_ips(counts, 4))
    print("[03] spray (>= 3 users from IP): ", spray)

    ex04 = load("ex04_functions_modules")
    config = ex05.load_config(DATA / "app_config.json")
    print("[04] config findings:            ", ", ".join(ex04.report(config)))
    print("[05] risky users (no MFA):       ", ex05.risky_users(ex05.read_users(DATA / "users.csv")))

    ex06 = load("ex06_exceptions_sql")
    db = ex06.make_demo_db()
    attack = "x' OR '1'='1"
    print(f"[06] {attack!r} unsafe query rows:  {len(ex06.find_user_unsafe(db, attack))}")
    print(f"[06] {attack!r} bind variable rows: {len(ex06.find_user_safe(db, attack))}")

    ex07 = load("ex07_regex_hashing")
    leaked = "password=FAKE-pass-123 and " + "AKIA" + "IOSFODNN7EXAMPLE"
    print("[07] secrets found in a commit:  ", ex07.find_secrets(leaked))
    key = b"FAKE-lab-key"
    tag = ex07.sign(json.dumps(config, sort_keys=True).encode(), key)
    config["debug"] = False
    print("[07] HMAC still valid after edit:", ex07.verify(json.dumps(config, sort_keys=True).encode(), key, tag))

    ex08 = load("ex08_testing_pairs")
    for name, request in ex08.ATTACKS.items():
        print(f"[08] {name:18} vulnerable={ex08.vulnerable_can_delete(request)!s:5} secure={ex08.secure_can_delete(request)}")

    ex09 = load("ex09_mock_llm")
    llm = MockLLM()
    for name, email in ex09.EMAILS.items():
        out = ex09.summarise_email(llm, email)
        print(f"[09] email {name:7} signals={ex09.injection_signals(out)}")


if __name__ == "__main__":
    main()
