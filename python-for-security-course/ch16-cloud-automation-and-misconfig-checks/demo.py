"""Chapter 16 demo: runs the solutions against the FAKE inventory (offline) and prints the results.

    python python-for-security-course/ch16-cloud-automation-and-misconfig-checks/demo.py
"""

import importlib.util
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


fc = load(HERE / "fake_cloud.py", "ch16_demo_fake_cloud")
ex01 = load(HERE / "solutions" / "ex01_pagination_and_retries.py", "ch16_demo_ex01")
cspm = load(HERE / "solutions" / "ex05_mini_cspm.py", "ch16_demo_ex05")

sessions = fc.sessions_from_inventory(fc.load_inventory())
ec2 = sessions["111122223333"].client("ec2")

print("== 1. Pagination")
print("  first page:", len(ec2.describe_security_groups()["SecurityGroups"]), "groups")
print("  all pages: ", len(ex01.all_items(ec2.describe_security_groups, "SecurityGroups", "NextToken", "NextToken")), "groups")

print("\n== 2. Retries with backoff (sleep recorded, not slept)")
waits = []
call = fc.flaky(lambda: "ok", failures=3)
print("  result:", ex01.call_with_retries(call, sleep=waits.append), "| attempts:", call.attempts, "| waits:", waits)

print("\n== 3. Mini CSPM over 3 FAKE accounts")
found = cspm.scan_estate(sessions, datetime(2026, 12, 1, tzinfo=timezone.utc))
print("  findings:", len(found), dict(Counter(f.severity for f in found)))
for f in found[:6]:
    print(f"  {f.priority:>3}  {f.severity:<8} {f.account_name:<12} {f.check:<28} {f.resource}")
plan = cspm.remediation_plan(found, today="2026-12-01")
print("  plan modes:", dict(Counter(p["mode"] for p in plan)), "| anything executed:", any(p["execute"] for p in plan))
print("  API calls made:", sorted({op for s in sessions.values() for _, op, _ in s.all_calls()}))
