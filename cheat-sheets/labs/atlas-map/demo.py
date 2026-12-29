"""Demo: the ATLAS 2026.12 map in five steps (offline, standard library, FAKE report text)."""

from pathlib import Path

from aisec_lab import load_lab_module

A = load_lab_module(__file__, "atlas_map")
REPO = Path(__file__).resolve().parents[3]

# A FAKE finding written from older material. Three of its IDs no longer mean what it says.
OLD_REPORT = """\
F-07 system prompt extracted with an override phrase. ATLAS: AML.T0056 (LLM Meta Prompt Extraction)
F-08 customer notes leaked from the RAG index. ATLAS: AML.T0057 (LLM Data Leakage)
F-09 scoring API cloned with 40,000 queries. ATLAS: AML.T0024.002 (Extract AI Model)
F-10 role-play jailbreak. ATLAS: AML.T0054 (LLM Jailbreak), tactic Defense Evasion
F-11 tool call to an attacker URL. ATLAS: AML.T0086, AML.T9999
"""


def main() -> None:
    atlas = A.load()
    c = atlas.data["counts"]
    print(f"== 1. ATLAS {atlas.version} ({atlas.data['source']['modified']}) ==")
    print(f"  {c['tactics']} tactics, {c['techniques']} techniques, {c['sub_techniques']} sub-techniques, "
          f"{c['mitigations']} mitigations, {c['case_studies']} case studies")

    print("\n== 2. Tactics and how many techniques each has (sub-techniques not counted) ==")
    for tid, t in atlas.tactics.items():
        print(f"  {tid}  {t['name']:<22} {len(atlas.techniques_in(tid)):>3}")

    print("\n== 3. An old report, checked against today's IDs ==")
    for problem in atlas.check_text(OLD_REPORT, "old-report.txt"):
        print("  " + problem)
    for old in ("AML.T0056", "AML.T0057", "AML.T0024.002"):
        new = "; ".join(atlas.label(r) for r in atlas.replacement(old))
        print(f"  {old} -> {new}")
    print(f"  tactic 'Defense Evasion' -> '{atlas.current_tactic('Defense Evasion')}'; "
          f"AML.T0054 now sits in {atlas.tactics_of('AML.T0054')}")

    print("\n== 4. Indirect prompt injection: which mitigations, which case studies ==")
    tech = "AML.T0051.001"
    print(f"  {atlas.label(tech)}  tactics={atlas.tactics_of(tech)}")
    for m in atlas.mitigations_for(tech):
        print(f"    {m}  {atlas.name(m)}")
    used = atlas.case_studies_using(tech)
    print(f"  used in {len(used)} case studies, for example {used[0]} {atlas.name(used[0])}")

    print("\n== 5. This repository, every AML. ID checked ==")
    skip = (A.EXTRACT, A.HERE / "build_extract.py", A.HERE / "demo.py", A.HERE / "test_cs_atlas_map.py")
    cited = atlas.cited_ids(REPO, skip)
    problems = atlas.check_repo(REPO, skip)
    print(f"  distinct IDs cited: {len(cited)}; problems: {len(problems)}")
    for p in problems[:10]:
        print("  " + p)


if __name__ == "__main__":
    main()
