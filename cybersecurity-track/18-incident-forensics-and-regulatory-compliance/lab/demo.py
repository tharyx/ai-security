"""Run all parts of the module 18 lab (incident response, forensics, regulatory compliance).

From the repository root:
    .venv/Scripts/python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/demo.py

EDUCATIONAL, NOT LEGAL ADVICE. Every organisation, person, card number and CVE is fake.
"""

from __future__ import annotations

import tempfile
from datetime import date
from pathlib import Path

import breach_clock as bc
import custody as cu
import pan_tools as pt
import privacy_compare as pc
import psirt_intake as ps


def part_a() -> None:
    print("=== (a) BREACH CLOCKS: one incident, many deadlines ===")
    incs = bc.load_incidents()
    for inc_id in ("INC-2026-1204", "INC-2026-1215", "INC-2026-1222", "INC-2027-0601"):
        inc = incs[inc_id]
        print(f"\n--- {inc_id}: {inc['title']}")
        print(f"    detected {inc['detected_at']} UTC | status as of {inc['now']}")
        for line in bc.checklist(inc):
            print("  " + line)
        first = bc.first_deadline(inc)
        if first:
            print(f"  first hard deadline: {first.key} at {first.deadline:%Y-%m-%d %H:%M}")
        if bc.missed(inc):
            print(f"  MISSED or LATE: {bc.missed(inc)}")


def part_b() -> None:
    print("\n=== (b) EVIDENCE: hashing, chain of custody, order of volatility ===")
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        mem = d / "WS-101.mem"
        mem.write_bytes(b"FAKE MEMORY IMAGE " * 1000)
        trail = d / "orcl_unified_audit_export.csv"
        trail.write_text("event_time,dbusername,action_name,object_name\n"
                         "2026-12-04 21:40:11,APP_RO,SELECT,CUSTOMERS\n", encoding="utf-8")
        log = cu.CustodyLog("CASE-2026-1204")
        log.intake(mem, "EV-001", "analyst.priya", "2026-12-04T22:20:00", "memory of WS-101 before isolation",
                   "WS-101 via EDR live response")
        log.intake(trail, "EV-002", "dba.ravi", "2026-12-04T22:35:00", "DB audit trail covering the exfil window",
                   "ORCL-PROD-02 unified audit trail export")
        log.transfer("EV-001", "analyst.priya", "forensics.lab", "2026-12-05T09:00:00", "deep analysis")
        log.verify_item("EV-001", mem, "forensics.lab", "2026-12-05T09:05:00")
        for e in log.entries:
            print(f"  seq {e['seq']} {e['ts']} {e['action']:<11} {e['evidence_id']} by {e['actor']:<14} "
                  f"sha256 {e['sha256'][:12]}...  link {e['prev_hash'][:8]}")
        print(f"  verify_chain (intact): {cu.verify_chain(log.entries) or 'OK, no problems'}")

        trail.write_text(trail.read_text() + "2026-12-04 21:41:02,APP_RO,DELETE,AUDIT_NOTE\n")
        log.transfer("EV-002", "dba.ravi", "forensics.lab", "2026-12-05T09:10:00", "analysis")
        ok = log.verify_item("EV-002", trail, "forensics.lab", "2026-12-05T09:12:00")
        print(f"  EV-002 re-hash after someone 'tidied' the export: {'match' if ok else 'MISMATCH'}")

        tampered = [dict(e) for e in log.entries]
        tampered[1]["actor"] = "someone.else"
        print("  after editing entry 2:", cu.verify_chain(tampered)[:2])
        missing = [e for e in log.entries if e["seq"] != 3]
        print("  after deleting entry 3:", cu.verify_chain(missing)[:2])

    steps = [
        cu.Step("Image the laptop disk", "disk_image"),
        cu.Step("Power off WS-101", "power_off"),
        cu.Step("Capture RAM of WS-101", "memory"),
        cu.Step("Export CloudTrail event history", "cloud_control_plane_logs", retention_hours=20),
        cu.Step("List network connections", "network_connections"),
        cu.Step("Snapshot EBS volume of app-01", "cloud_volume_snapshot"),
        cu.Step("Copy Oracle archived redo logs before RMAN deletes them", "database_redo_archive_logs",
                retention_hours=6),
        cu.Step("Pull container /tmp before the pod is rescheduled", "ephemeral_container_fs"),
    ]
    ordered, warnings = cu.plan(steps)
    print("\n  order of volatility plan:")
    for i, s in enumerate(ordered, 1):
        rank = "last" if s.kind in cu.DESTRUCTIVE else f"{cu.effective_rank(s):g}"
        print(f"    {i}. [rank {rank}] {s.name}")
    for w in warnings:
        print(f"    warning: {w}")


def part_c() -> None:
    print("\n=== (c) PSIRT: intake -> triage -> advisory ===")
    cat = ps.load_catalog()
    for r in cat["reports"]:
        t = ps.triage(r, cat)
        score = f" CVSS {t.score} {t.severity}, fix by {t.fix_by}, disclose by {t.disclose_by}" if t.score else ""
        print(f"  {r['id']} {t.decision:<12} {t.reason}.{score}")
    accepted = [r for r in cat["reports"] if ps.triage(r, cat).decision == "ACCEPTED"]
    print()
    for n, r in enumerate(accepted, 1):
        print(ps.render(ps.advisory(r, cat, date(2026, 12, 17), n, cat["reports"])))
        print()


def part_d() -> None:
    print("=== (d) PRIVACY LAWS COMPARED (from the fixture) ===")
    pc.main([])
    law, age = pc.strictest_child_age(pc.load_laws())
    print(f"\n  highest age for children's consent: {law} ({age})")


def part_e() -> None:
    print("\n=== (e) PCI: Luhn-filtered PAN discovery and SAQ choice ===")
    text = ("order 1234567890123456 shipped; test card 4111 1111 1111 1111; "
            "amex test 378282246310005; phone 9876543210; ref 4111111111111112")
    for h in pt.find_pans(text):
        print(f"  found {h['brand']:<10} {h['masked']}")
    print("  (16-digit order id and the 4111...1112 typo fail Luhn or brand checks: not flagged)")
    for name, prof in [
        ("shop with hosted payment page (iframe)", {"channel": "ecommerce", "fully_outsourced_payment_page": True}),
        ("shop with JavaScript direct post", {"channel": "ecommerce", "site_can_affect_payment_page": True}),
        ("kirana store with P2PE terminal", {"channel": "card_present", "terminal": "p2pe"}),
        ("call centre typing into virtual terminal", {"channel": "moto", "terminal": "virtual_terminal"}),
        ("app that stores PANs for refunds", {"channel": "ecommerce", "stores_cardholder_data": True}),
    ]:
        saq, why = pt.pick_saq(prof)
        print(f"  {name:<42} -> SAQ {saq:<5} ({why})")


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
    part_d()
    part_e()
