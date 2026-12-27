"""AI infrastructure and MLOps security lab: config scorecard per lane, rollout gate, GPU cost guard.

From the repository root (offline, deterministic, FAKE data):
    python 06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/demo.py
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from aisec_lab import load_lab_module

C = load_lab_module(__file__, "serving_config_check")
R = load_lab_module(__file__, "rollout_gate")
G = load_lab_module(__file__, "gpu_cost_guard")

LAB = Path(__file__).parent


def scorecard() -> None:
    vuln = Counter(f.rule_id for f in C.check(C.load_resources(LAB / "fixtures" / "vulnerable")))
    hard = Counter(f.rule_id for f in C.check(C.load_resources(LAB / "fixtures" / "hardened")))
    print("PART 1  CONFIG CHECK  (serving_config_check.py, FAKE fixtures)")
    print(f"{'rule':10} {'sev':8} {'title':60} {'vulnerable':11} hardened")
    lane = None
    for rule_id, r in sorted(C.RULES.items()):
        if r.lane != lane:
            lane = r.lane
            print(f"-- lane {lane}: {C.LANES[lane]}")
        v = f"FAIL x{vuln[rule_id]}" if vuln[rule_id] else "ok"
        h = f"FAIL x{hard[rule_id]}" if hard[rule_id] else "ok"
        print(f"{rule_id:10} {r.severity:8} {r.title[:60]:60} {v:11} {h}")
    print(f"\nvulnerable: {sum(vuln.values())} findings from {len(vuln)} rules    hardened: {sum(hard.values())} findings")


def main() -> None:
    scorecard()
    print("\n\nPART 2  ROLLOUT GATE  (rollout_gate.py)")
    R.main()
    print("\n\nPART 3  GPU COST GUARD  (gpu_cost_guard.py)")
    G.main()


if __name__ == "__main__":
    main()
