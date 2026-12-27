"""Chapter 13 demo: runs the solutions in a throw-away temp directory.

Run:  python python-for-security-course/ch13-os-automation-and-subprocess/demo.py
"""

import importlib.util
import os
import stat
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
NOW = 1_800_000_000.0
DAY = 86400


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_demo13_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    perm = load("ex01_permission_audit")
    print("== 1. Permission audit (simulated modes)")
    for name, mode in (("app.conf", stat.S_IFREG | 0o644), ("db.conf", stat.S_IFREG | 0o666),
                       (".env", stat.S_IFREG | 0o640), ("backup.sh", stat.S_IFREG | 0o4755),
                       ("tmp", stat.S_IFDIR | 0o1777), ("upload", stat.S_IFDIR | 0o777)):
        print(f"  {perm.describe_mode(mode)}  {name:<10} {perm.mode_findings(name, mode) or 'ok'}")
    print(f"  this OS: os.name={os.name!r}; demo.py reports "
          f"{perm.describe_mode(os.stat(__file__).st_mode)} (on Windows the bits are synthesised)")

    sp = load("ex02_safe_subprocess")
    print("== 2. subprocess: shell=True vs list argv")
    evil = "bob && echo INJECTED"
    print("  shell=True :", sp.unsafe_greet(evil).split())
    print("  list argv  :", sp.safe_greet(evil).split())
    r = sp.run_safe([sys.executable, "-c", "import sys; sys.exit(3)"])
    print("  exit code  :", r.returncode, "ok =", r.ok)
    r = sp.run_safe([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.5)
    print("  timeout    : timed_out =", r.timed_out, "returncode =", r.returncode)
    for arg in ("report.txt; echo INJECTED", "--output=/etc/passwd"):
        try:
            sp.check_arg(arg)
        except sp.UnsafeArgument as err:
            print("  refused    :", err)

    fim = load("ex03_file_integrity")
    clean = load("ex04_cleanup_old_files")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        print("== 3. File integrity monitoring")
        (root / "app").mkdir()
        (root / "app/app.conf").write_bytes(b"debug=false\n")
        (root / "app/run.sh").write_bytes(b"echo start\n")
        before = fim.build_baseline(root / "app")
        key = b"FAKE-fim-key"
        tag = fim.seal(before, key)
        (root / "app/app.conf").write_bytes(b"debug=true\n")
        (root / "app/run.sh").unlink()
        (root / "app/helper.sh").write_bytes(b"echo added\n")
        print("  diff:", fim.diff_baseline(before, fim.build_baseline(root / "app")))
        tampered = dict(before, **{"app.conf": "0" * 64})
        print("  seal still valid after editing the baseline?", fim.verify_seal(tampered, key, tag))

        print("== 4. Cleanup old files (dry run first)")
        logs = root / "logs"
        logs.mkdir()
        for name, age in (("alert_old.log", 40), ("alert_new.log", 1), ("listener.trc", 90)):
            (logs / name).write_bytes(b"FAKE log line\n")
            os.utime(logs / name, (NOW - age * DAY, NOW - age * DAY))
        print("  dry run:", clean.cleanup(logs, 30, root, now=NOW, pattern="*.log"))
        print("  real   :", clean.cleanup(logs, 30, root, now=NOW, pattern="*.log", dry_run=False))
        print("  left   :", sorted(p.name for p in logs.iterdir()))
        try:
            clean.cleanup(Path(root.anchor), 30, Path(root.anchor))
        except clean.UnsafeCleanup as err:
            print("  refused:", str(err).replace(root.anchor, "<root>"))

    hyg = load("ex05_host_hygiene")
    print("== 5. Mini-project: host hygiene")
    with tempfile.TemporaryDirectory() as tmp:
        modes = hyg.build_fake_host(tmp, NOW)
        baseline = hyg.sha256_tree(tmp)
        hyg.simulate_drift(tmp)
        modes["bin/helper.sh"] = stat.S_IFREG | 0o755
        report = hyg.run_checks(tmp, baseline, modes, NOW)
        for line in hyg.render(report).splitlines():
            print("  " + line)


if __name__ == "__main__":
    main()
