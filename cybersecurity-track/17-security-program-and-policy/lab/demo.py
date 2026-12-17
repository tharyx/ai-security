"""Run all four parts of the module 17 lab.

From the repository root:
    .venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/demo.py
"""

from __future__ import annotations

import handling_matrix as hm
import joiner_mover_leaver as jml
import policy_lint as pl
import pqc_inventory as pq


def part_a() -> None:
    print(f"=== (a) POLICY LIBRARY LINT (as of {pl.AS_OF}) ===")
    docs = pl.load_library()
    results = pl.lint_library(docs)
    for d in docs:
        r = pl.readability(pl.prose(d))
        score = f"{r.flesch:>5}" if r.words >= pl.MIN_WORDS_TO_SCORE else "  n/a"
        found = results[d.doc_id]
        print(f"{d.doc_id:<11} {d.doc_type:<9} parent={d.parent or '-':<11} Flesch {score}  "
              f"{'PASS' if not found else str(len(found)) + ' finding(s)'}")
        for f in found:
            print(f"    {f.code}  {f.message}")


def part_b() -> None:
    print("\n=== (b) CLASSIFICATION AND HANDLING STANDARD ===")
    head = ["Class", "Personal mail", "Outside", "Public AI", "Ent. AI", "At rest", "Print", "Dispose"]
    print(" | ".join(head))
    for row in hm.matrix_rows():
        print(" | ".join(row))
    flows = hm.load_flows()
    vs = hm.check_all(flows)
    print(f"\n{len(flows)} data flows checked, {len(vs)} violations")
    for v in vs:
        print(f"  {v.flow_id}  {v.rule}  {v.severity:<8} {v.message}")


def part_c() -> None:
    print("\n=== (c) JOINER / MOVER / LEAVER RECONCILIATION ===")
    data = jml.load()
    found = jml.reconcile(data)
    print(f"as of {data['as_of']}: {len(data['people'])} people, {len(data['grants'])} grants, "
          f"{len(found)} findings")
    for f in found:
        print(f"  {f.severity:<8} {f.code}  {f.user}  {f.message}")


def part_d() -> None:
    print("\n=== (d) POST-QUANTUM MIGRATION ROADMAP ===")
    data = pq.load()
    print(f"assumption: CRQC in {data['years_to_crqc_assumption']} years (planning input, not a forecast)")
    print(f"{'ID':<4} {'wave':<33} {'score':>5}  Q S E {'Mosca':<5} {'algorithm':<15} system")
    for a in pq.roadmap(data):
        print(f"{a.id:<4} {a.wave:<33} {a.score:>5}  {a.quantum_risk} {a.shelf_weight} {a.exposure_weight} "
              f"{'LATE' if a.mosca_late else '-':<5} {a.algorithm:<15} {a.system}")
        for n in a.notes:
            print(f"{'':<6}- {n}")
    cbom = pq.to_cbom(data)
    print(f"\nCBOM-style export: {len(cbom['components'])} cryptographic assets "
          f"({cbom['bomFormat']} {cbom['specVersion']} shape)")


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
    part_d()
