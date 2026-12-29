"""Demo: walk four FAKE systems through the AI security decision tree, then score two designs.

Run from the repo root:
    .venv/Scripts/python cheat-sheets/labs/ai-security-decision-tree/demo.py

`today` is fixed so the output is the same on every run and every machine.
All systems, teams and evidence references are FAKE.
"""

from aisec_lab import load_lab_module

tree = load_lab_module(__file__, "tree")
sc = load_lab_module(__file__, "scorecard")

TODAY = "2026-12-29"

print("PART 1: which branches does each system hit?\n")
for name in ("orbit-hr-rag-bot", "quill-coding-agent", "harbor-vendor-chatbot", "ledger-fraud-model"):
    print(tree.render(tree.pick(tree.load_system(name))))
    print()

print("PART 2: how mature is our design, with proof?\n")
for name in ("orbit-hr-self-assessed", "quill-agent-design"):
    print(sc.render(sc.score(sc.load_design(name), TODAY)))
    print()

report = sc.score(sc.load_design("orbit-hr-self-assessed"), TODAY)
ov = report["overall"]
print(f"FAKE-Orbit: the team said {ov['claimed_pct']}%, the evidence proves {ov['proven_pct']}%; "
      f"{len(report['claimed_not_proven'])} of {ov['controls']} controls are claimed, not proven.")
