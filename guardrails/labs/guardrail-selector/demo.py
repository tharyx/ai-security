"""Demo: pick guardrails for seven applications from the rule catalog.

Run from the repo root:
    .venv/Scripts/python guardrails/labs/guardrail-selector/demo.py
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import tempfile
from collections import Counter
from pathlib import Path

from aisec_lab import load_lab_module

S = load_lab_module(__file__, "selector")
APPS = S.FIXTURES / "apps"


def main() -> None:
    cat = S.load_catalog()
    errors = S.validate_catalog(cat)
    counts = Counter(r["id"].rsplit("-", 1)[0] for r in cat["rules"])
    print("== 1. Catalog check ==")
    print(f"catalog v{cat['version']}: {len(cat['rules'])} rules, errors: {len(errors)}")
    print("  " + "  ".join(f"{p}={n}" for p, n in counts.items()))

    print("\n== 2. Seven applications -> risk tier and guardrail count ==")
    print(f"  {'app':<26} {'score':>5} {'tier':>4} {'decided by':<10} {'app rules (req/rec)':<19} {'baseline':>8}  use cases")
    profiles = {p.stem: S.load_profile(p) for p in sorted(APPS.glob("*.json"))}
    for app_id, prof in profiles.items():
        tr, uc, sel = S.select_rules(prof, cat)
        app = [s for s in sel if s.scope == "app"]
        req = sum(s.requirement == "required" for s in app)
        score_tier = next((t for cut, t in S.TIER_CUTS if tr.score <= cut), 3)
        by = "score" if score_tier == tr.tier else "criterion"
        print(f"  {app_id:<26} {tr.score:>5} {tr.tier:>4} {by:<10} {f'{len(app)} ({req}/{len(app) - req})':<19} "
              f"{len(sel) - len(app):>8}  {', '.join(sorted(uc))}")

    print("\n== 3. Why Tier 3? customer-support-refunds ==")
    prof = profiles["customer-support-refunds"]
    tr, uc, sel = S.select_rules(prof, cat)
    print("  points: " + ", ".join(f"{k}={v}" for k, v in tr.breakdown.items()) + f"  -> total {tr.score}")
    for f in tr.floors:
        print(f"  {f}")
    by_id = {s.rule["id"]: s for s in sel}
    for rid in ("GR-AGT-002", "GR-AGT-007", "GR-RAG-001", "GR-OUT-001", "GR-IN-001"):
        s = by_id[rid]
        print(f"  {rid} {s.rule['title'][:52]:<52} mode={s.mode:<8} stage={s.rollout_stage:<7} "
              f"owner={s.rule['owner_role']} ({s.owner_name})")
        print(f"      because {s.because[0]}")

    print("\n== 4. Same rule, different tier: GR-IN-001 prompt-injection detection ==")
    for app_id in ("it-helpdesk-faq", "hr-policy-chatbot", "customer-support-refunds"):
        tr, _, sel = S.select_rules(profiles[app_id], cat)
        s = next(x for x in sel if x.rule["id"] == "GR-IN-001")
        print(f"  {app_id:<26} Tier {tr.tier}: mode={s.mode:<5} ({s.requirement}, starts in {s.rollout_stage})")

    print("\n== 5. What-if: the bank code assistant gets open internet egress ==")
    base = profiles["bank-code-assistant"]
    what_if = copy.deepcopy(base)
    what_if["internet_egress"] = True
    for label, p in (("egress limited to mirror", base), ("open internet egress", what_if)):
        tr, _, _ = S.select_rules(p, cat)
        print(f"  {label:<26} score {tr.score}, Tier {tr.tier}")
        for f in tr.floors:
            print(f"      {f}")

    print("\n== 6. Coding assistant: which GR-CODE and GR-PIPE rules, and who owns them ==")
    _, _, sel = S.select_rules(base, cat)
    for s in sel:
        if s.rule["id"].startswith(("GR-CODE", "GR-PIPE")):
            print(f"  {s.rule['id']:<12} {s.mode:<6} {s.scope:<8} {s.rule['title'][:58]:<58} {s.rule['owner_role']}")

    print("\n== 7. Owner gap: the HR bot has no Data Owner / DPO named ==")
    gap = copy.deepcopy(profiles["hr-policy-chatbot"])
    gap["team"].pop("Data Owner / DPO")
    policy = S.build_policy(gap, cat)
    print(f"  {len(policy['owner_gaps'])} gaps, for example:")
    for g in policy["owner_gaps"][:3]:
        print(f"    {g}")

    print("\n== 8. Emit policy + rationale for every app ==")
    with tempfile.TemporaryDirectory() as out:
        for p in sorted(APPS.glob("*.json")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                S.main([str(p), "--out", out])
            print("  " + buf.getvalue().strip().replace(out, "<tmp>"))
        hr = json.loads((Path(out) / "hr-policy-chatbot.policy.json").read_text(encoding="utf-8"))
        print(f"  hr-policy-chatbot.policy.json keys: {', '.join(hr)}")
        first = hr["rules"][0]
        print(f"  first rule entry: {json.dumps(first)}")
        md = (Path(out) / "customer-support-refunds.rationale.md").read_text(encoding="utf-8").splitlines()
        row = next(line for line in md if line.startswith("| GR-AGT-002"))
        print(f"  rationale row: {row}")


if __name__ == "__main__":
    main()
