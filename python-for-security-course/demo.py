"""Run the chapter 01-08 exercises and mini-projects on the FAKE data, one line per check.

    python python-for-security-course/demo.py

It uses each chapter's solutions/ by default. Set PYSEC_ANSWERS=exercises to run your
own files instead (the old name PYZERO_DIR still works). Chapters 09-20 have their own
demos and tests inside their folders.
"""

from __future__ import annotations

import importlib.util
import json
import os
import tempfile
from pathlib import Path

from aisec_lab import MockLLM

HERE = Path(__file__).resolve().parent
RAW = os.environ.get("PYSEC_ANSWERS") or os.environ.get("PYZERO_DIR") or "solutions"


def chapter(n: int) -> Path:
    return next(HERE.glob(f"ch{n:02d}-*"))


def load(n: int, name: str):
    folder = Path(RAW) if Path(RAW).is_absolute() else chapter(n) / RAW
    spec = importlib.util.spec_from_file_location(f"pysec_demo_{name}", folder / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    print(f"Python for Security demo (chapters 01-08), files from: {RAW}/\n")
    data = chapter(5) / "data"

    ex01 = load(1, "ex01_values_strings")
    print("[01] masked key in a log line:  ", ex01.mask_secret("sk-test-FAKE-1234abcd"))
    p01 = load(1, "ex01_project_audit_line")
    print("[01] forged line neutralised:   ", p01.audit_line("bob@example.com", "login\nSUCCESS user=admin", "sk-test-FAKE-9999zzzz"))

    ex05 = load(5, "ex05_files_json_csv")
    events, bad = ex05.parse_auth_log(data / "auth_events.txt")
    print(f"[05] parsed auth log:             {len(events)} events, {bad} bad lines skipped")

    ex02 = load(2, "ex02_conditions_loops")
    results_for_alice = [e["result"] for e in events if e["user"] == "alice@example.com"]
    print("[02] alice brute force, then in: ", ex02.brute_force_then_success(results_for_alice))
    print("[02] analyst asks to delete:     ", ex02.decide("analyst", "delete", True))
    p02 = load(2, "ex02_project_lockout_and_rate_limit")
    print("[02] same login, with lockout:   ", p02.lockout_states(results_for_alice)[-1])

    ex03 = load(3, "ex03_collections")
    counts = ex03.failures_by_ip(events)
    spray = {ip: len(users) for ip, users in ex03.users_per_ip(events).items() if len(users) >= 3}
    print("[03] IPs with >= 4 failures:     ", ex03.noisy_ips(counts, 4))
    print("[03] spray (>= 3 users from IP): ", spray)
    p03 = load(3, "ex03_project_grant_diff")
    print("[03] separation-of-duties hits:  ", [v[0] for v in p03.sod_violations(p03.AFTER)])

    ex04 = load(4, "ex04_functions_modules")
    config = ex05.load_config(data / "app_config.json")
    print("[04] config findings:            ", ", ".join(ex04.report(config)))
    p04 = load(4, "ex04_project_rule_engine")
    extra = p04.run_rules(config)
    print("[04] rule engine, CI exit code:  ", [f["code"] for f in extra], "->", p04.exit_code(extra))
    print("[05] risky users (no MFA):       ", ex05.risky_users(ex05.read_users(data / "users.csv")))
    p05 = load(5, "ex05_project_log_pipeline")
    with tempfile.TemporaryDirectory() as tmp:
        summary = p05.run_pipeline(data / "auth_events.txt", Path(tmp))
    print("[05] pipeline findings written:  ", summary["findings"], "to findings.jsonl")

    ex06 = load(6, "ex06_exceptions_sql")
    db = ex06.make_demo_db()
    attack = "x' OR '1'='1"
    print(f"[06] {attack!r} unsafe query rows:  {len(ex06.find_user_unsafe(db, attack))}")
    print(f"[06] {attack!r} bind variable rows: {len(ex06.find_user_safe(db, attack))}")
    p06 = load(6, "ex06_project_safe_user_api")
    print("[06] ORDER BY injection attempt: ", p06.handle(p06.make_db(), {"op": "search", "role": "admin", "sort": "1; DROP TABLE users"}))

    ex07 = load(7, "ex07_regex_hashing")
    leaked = "password=FAKE-pass-123 and " + "AKIA" + "IOSFODNN7EXAMPLE"
    print("[07] secrets found in a commit:  ", ex07.find_secrets(leaked))
    key = b"FAKE-lab-key"
    tag = ex07.sign(json.dumps(config, sort_keys=True).encode(), key)
    config["debug"] = False
    print("[07] HMAC still valid after edit:", ex07.verify(json.dumps(config, sort_keys=True).encode(), key, tag))
    p07 = load(7, "ex07_project_repo_secret_scanner")
    print("[07] scanner, masked match:      ", [f["match"] for f in p07.scan_text(leaked)])

    ex08 = load(8, "ex08_testing_pairs")
    for name, request in ex08.ATTACKS.items():
        print(f"[08] {name:18} vulnerable={ex08.vulnerable_can_delete(request)!s:5} secure={ex08.secure_can_delete(request)}")
    p08 = load(8, "ex08_project_mini_lab")
    with tempfile.TemporaryDirectory() as tmp:
        docs = p08.make_lab(Path(tmp))
        leaked_file = p08.CANARY in p08.vulnerable_read(docs, p08.ATTACKS["sibling_prefix"])
        try:
            p08.secure_read(docs, p08.ATTACKS["sibling_prefix"])
            blocked = False
        except PermissionError:
            blocked = True
    print(f"[08] path traversal   vulnerable={leaked_file!s:5} secure_blocked={blocked}")

    ex09 = load(8, "ex09_mock_llm")
    llm = MockLLM()
    for name, email in ex09.EMAILS.items():
        out = ex09.summarise_email(llm, email)
        print(f"[09] email {name:7} signals={ex09.injection_signals(out)}")


if __name__ == "__main__":
    main()
