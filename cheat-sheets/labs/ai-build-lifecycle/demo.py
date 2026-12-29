"""Demo: check two FAKE projects against the 18 gates of the enterprise AI build lifecycle.

Run from the repo root:
    .venv/Scripts/python cheat-sheets/labs/ai-build-lifecycle/demo.py

`today` is fixed so the output is the same on every run and every machine.
All projects, teams and evidence references are FAKE.
"""

from aisec_lab import load_lab_module

lc = load_lab_module(__file__, "lifecycle")

TODAY = "2026-12-29"

critical = [s for s in lc.STEP_ORDER if lc.STEPS[s]["security_critical"]]
model = [s for s in lc.STEP_ORDER if lc.STEPS[s]["model_box"]]
poc = [s for s in lc.STEP_ORDER if lc.STEPS[s]["poc_often_skips"]]
print(f"PART 1: the model is one box: {len(lc.STEP_ORDER)} steps, {len(model)} of them the model ({', '.join(model)})")
print(f"  security-critical gates ({len(critical)}): {', '.join(critical)}")
print(f"  a typical PoC skips ({len(poc)}): {', '.join(poc)}")
print()

print("PART 2: which gates has each project really passed?\n")
for name in ("kite-hr-poc", "atlas-claims-assistant"):
    print(lc.render(lc.assess(lc.load_project(name), TODAY)))
    print()

kite = lc.assess(lc.load_project("kite-hr-poc"), TODAY)
fb = kite["first_blocking"]
print(f"FAKE-Kite: claims {kite['claimed_phase']}, has earned {kite['earned_phase']}; "
      f"first blocking gate {fb['id']} ({fb['owner']}); "
      f"{len(kite['loops']['live-failures-to-tests']['overdue'])} live failures never became tests.")
