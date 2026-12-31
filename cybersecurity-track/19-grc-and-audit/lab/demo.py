"""Run all five parts of the module 19 lab.

From the repository root:
    .venv/Scripts/python cybersecurity-track/19-grc-and-audit/lab/demo.py
"""

from __future__ import annotations

import tempfile
from datetime import date
from pathlib import Path

import evidence_grader as eg
import evidence_redflag as rf
import itgc_tests as itgc
import registers as reg
import uar


def part_a() -> None:
    print("=== (a) USER ACCESS REVIEW ===")
    uar.main([])
    data = uar.load()
    result = uar.review(data)
    with tempfile.TemporaryDirectory() as tmp:
        manifest = uar.write_evidence_pack(data, result, Path(tmp) / "uar-pack")
        pack = manifest.parent
        files = [p for p in pack.rglob("*") if p.is_file()]
        print(f"evidence pack: {len(files)} files, manifest verify -> {uar.verify_manifest(pack) or 'OK'}")
        f = pack / "findings.json"
        f.write_text(f.read_text(encoding="utf-8").replace("UAR-01", "UAR-00", 1), encoding="utf-8")
        print(f"after someone 'tidies' findings.json -> {uar.verify_manifest(pack)}")


def part_b() -> None:
    print("\n=== (b) ITGC TESTS ===")
    itgc.main()


def part_c() -> None:
    print("\n=== (c) REGISTERS AND FINDING LIFE CYCLE ===")
    reg.main()
    rec = reg.FindingRecord("DEMO-01", "demo", "low", "anita.desai")
    try:
        rec.close(date(2026, 12, 20), "ia.lead")
    except reg.LifecycleError as e:
        print(f"  closing a NEW finding directly -> refused: {e}")


def part_d() -> None:
    print("\n=== (d) EVIDENCE GRADER ===")
    eg.main([])


def part_e() -> None:
    print("\n=== (e) QUESTIONNAIRE RED FLAGS ===")
    rf.main([])


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
    part_d()
    part_e()
