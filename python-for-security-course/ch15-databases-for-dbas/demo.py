"""Chapter 15 demo: runs the solutions against FAKE data and prints the results.

    python python-for-security-course/ch15-databases-for-dbas/demo.py
"""

import importlib.util
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


fd = load(HERE / "fake_dictionary.py", "ch15_demo_fake_dictionary")
crud = load(HERE / "solutions" / "ex01_parameterised_crud.py", "ch15_demo_ex01")
scan = load(HERE / "solutions" / "ex02_find_injectable_sql.py", "ch15_demo_ex02")
audit = load(HERE / "solutions" / "ex05_audit_report.py", "ch15_demo_ex05")

print("== 1. Bind variables: the attack is only a string")
db = crud.connect()
crud.add_customer(db, "Asha Rao", "asha@example.com", 100)
print("find_by_email(\"x' OR '1'='1\") ->", crud.find_by_email(db, "x' OR '1'='1"))

print("\n== 2. String-built SQL in the sample code")
for f in scan.scan_folder(HERE / "data" / "sample_code"):
    print(f"  {f.file + ':' + str(f.line):<18} {f.kind}")

print("\n== 3. Audit of the FAKE data dictionary")
conn = fd.build()
found = audit.run_audit(conn, date.fromisoformat(fd.AUDIT_DATE), {"SYS", "SYSTEM", "JDOE"}, fd.known_default_verifiers())
print("  summary:", audit.summary(found))
for f in found[:5]:
    print(f"  {f.check_id} {f.severity:<8} {f.subject:<14} {f.detail}")
print(f"  ... {len(found) - 5} more")
