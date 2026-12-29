"""Tests: the pinned ATLAS 2026.12 extract, the lookups, the repo-wide ID check and cheat sheet 09."""

import io
import re
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

am = load_lab_module(__file__, "atlas_map")
demo = load_lab_module(__file__, "demo")

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
SHEET = REPO / "cheat-sheets" / "09-mitre-atlas-map.md"
# Files that list retired IDs on purpose: the data itself, its builder, the demo's FAKE old report
# and this test file (its cases quote retired IDs to prove they are caught).
SKIP = (am.EXTRACT, HERE / "build_extract.py", HERE / "demo.py", Path(__file__).resolve())

A = am.load()


def fake_id(digits: str) -> str:
    """Build an ID at runtime so this file does not itself contain an unknown ID."""
    return "AML." + "T" + digits


# ---------------------------------------------------------------- the extract


def test_extract_is_release_2026_12_with_the_published_counts():
    assert A.version == "2026.12" and A.data["source"]["modified"] == "2026-12-23"
    assert A.data["counts"] == {"tactics": 17, "techniques": 141, "sub_techniques": 99,
                                "mitigations": 44, "case_studies": 85}
    assert len(A.tactics) == 17 and len(A.mitigations) == 44 and len(A.case_studies) == 85
    assert len(A.techniques) == 141 + 99


def test_tactic_names_after_the_2026_renames():
    names = {tid: t["name"] for tid, t in A.tactics.items()}
    assert names["AML.TA0000"] == "AI Model Access"
    assert names["AML.TA0001"] == "AI Attack Adaptation"
    assert names["AML.TA0007"] == "Stealth"
    assert names["AML.TA0016"] == "Defense Impairment"
    assert "Defense Evasion" not in names.values()
    # 15 tactics carry an ATT&CK reference, the 2 AI-specific ones do not.
    assert sum(1 for t in A.tactics.values() if t["attack_id"]) == 15
    assert A.tactics["AML.TA0016"]["attack_id"] == "TA0112"


def test_every_link_inside_the_extract_points_to_a_real_object():
    for tid, t in A.techniques.items():
        assert t["tactics"] and all(x in A.tactics for x in t["tactics"]), tid
        if t["parent"]:
            assert t["parent"] in A.techniques and not A.techniques[t["parent"]]["parent"], tid
            assert t["full_name"] == f"{A.techniques[t['parent']]['name']}: {t['name']}"
    for mid, m in A.mitigations.items():
        assert m["mitigates"] and all(x in A.techniques for x in m["mitigates"]), mid
    for cid, c in A.case_studies.items():
        assert all(x in A.techniques for x in c["techniques"]), cid


def test_retired_ids_are_gone_and_their_replacements_exist():
    assert set(A.retired) >= {"AML.T0056", "AML.T0057", "AML.T0024.000", "AML.T0024.001", "AML.T0024.002"}
    for old, info in A.retired.items():
        assert old not in A.techniques
        assert info["replaced_by"] and all(r in A.techniques for r in info["replaced_by"])
        assert re.fullmatch(r"20\d\d\.\d\d", info["release"])


def test_extract_holds_names_and_links_only():
    text = am.EXTRACT.read_text(encoding="utf-8")
    assert '"description"' not in text
    assert max(len(line) for line in text.splitlines()) < 2000


# ---------------------------------------------------------------- lookups


def test_lookup_and_full_names():
    assert A.full_name("AML.T0051.001") == "LLM Prompt Injection: Indirect"
    assert A.label("AML.T0085.003") == "AML.T0085.003 Data from AI Services: System Instructions"
    assert A.name("AML.M0020") == "Generative AI Guardrails"
    assert A.kind("AML.CS0059") == "case_study" and A.kind("AML.TA0016") == "tactic"
    assert A.kind("AML.T0056") == "retired" and not A.exists("AML.T0056")
    with pytest.raises(KeyError):
        A.lookup(fake_id("0999"))


def test_replacements_for_the_ids_older_material_quotes():
    assert A.replacement("AML.T0056") == ["AML.T0085.003"]
    assert A.replacement("AML.T0057") == ["AML.T0085.002"]
    assert A.replacement("AML.T0024.002") == ["AML.T0005.001", "AML.T0144"]
    assert A.replacement("AML.T0024.000") == ["AML.T0137.000"]
    assert A.replacement("AML.T0051") == ["AML.T0051"]  # still current
    with pytest.raises(KeyError):
        A.replacement(fake_id("0998"))


def test_old_tactic_names_map_to_current_ones():
    assert A.current_tactic("Defense Evasion") == "Stealth"
    assert A.current_tactic("ml attack staging") == "AI Attack Adaptation"
    assert A.current_tactic("AI Attack Staging") == "AI Attack Adaptation"
    assert A.tactic_id("ML Model Access") == "AML.TA0000"
    with pytest.raises(KeyError):
        A.tactic_id("Lateral Teleportation")


def test_defense_impairment_holds_the_moved_techniques():
    assert A.tactics_of("AML.T0054") == ["Defense Impairment"]
    moved = set(A.techniques_in("Defense Impairment"))
    assert {"AML.T0054", "AML.T0076", "AML.T0081", "AML.T0094", "AML.T0154", "AML.T0155"} <= moved
    assert "AML.T0068" in A.techniques_in("Stealth")


def test_mitigations_and_case_studies_for_a_technique():
    direct = A.mitigations_for("AML.T0051.001", include_parent=False)
    with_parent = A.mitigations_for("AML.T0051.001")
    assert set(direct) <= set(with_parent) and "AML.M0020" in with_parent
    assert "AML.T0051" in A.covers("AML.M0020")
    assert "AML.CS0053" in A.case_studies_using("AML.T0109")


# ---------------------------------------------------------------- checking text


def test_check_text_flags_unknown_and_bare_retired_ids():
    text = f"x {fake_id('0999')} y\nATLAS: AML.T0056\nok AML.T0051.001\n"
    problems = A.check_text(text, "f.md")
    assert len(problems) == 2
    assert problems[0].startswith("f.md:1:") and "not in ATLAS 2026.12" in problems[0]
    assert problems[1].startswith("f.md:2:") and "retired in 2026.10" in problems[1] and "AML.T0085.003" in problems[1]


def test_retired_id_is_fine_next_to_its_replacement_or_its_parent():
    assert A.check_text("AML.T0056 is now AML.T0085.003") == []
    assert A.check_text("AML.T0057 moved under AML.T0085 Data from AI Services") == []
    assert A.check_text("AML.T0057 moved under AML.T0024") != []  # wrong partner


def test_id_pattern_boundaries():
    assert am.ID_RE.findall("AML.T0051.001, AML.TA0016; AML.M0020 AML.CS0059.") == [
        "AML.T0051.001", "AML.TA0016", "AML.M0020", "AML.CS0059"]
    assert am.ID_RE.findall("XAML.T0051 AML.T00510 aml.t0051") == []


def test_every_atlas_id_cited_in_this_repo_exists_in_2026_12():
    """(a) Repo-wide: no unknown ID, no retired ID without its replacement on the same line."""
    problems = A.check_repo(REPO, SKIP)
    assert problems == [], "\n".join(problems[:30])
    assert len(A.cited_ids(REPO, SKIP)) >= 60


def test_check_repo_skips_the_venv_and_reads_only_text_files():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / ".venv").mkdir()
        (root / ".venv" / "x.md").write_text(fake_id("0999"), encoding="utf-8")
        (root / "a.bin").write_bytes(b"\xff\xfe" + fake_id("0999").encode())
        (root / "ok.md").write_text("AML.T0010.005\n", encoding="utf-8")
        (root / "bad.md").write_text("see " + fake_id("0999") + "\n", encoding="utf-8")
        problems = A.check_repo(root)
        assert problems == ["bad.md:1: " + fake_id("0999") + " is not in ATLAS 2026.12"]


# ---------------------------------------------------------------- cheat sheet 09


def sheet_text():
    return SHEET.read_text(encoding="utf-8")


def sections(text):
    """Map '### AML.TA00xx Name' headings to the table rows under them."""
    out, current = {}, None
    for line in text.splitlines():
        m = re.match(r"^### (AML\.TA\d{4}) (.+)$", line)
        if m:
            current = m.group(1)
            out[current] = {"name": m.group(2), "rows": []}
            continue
        if line.startswith("## "):
            current = None
        if current and line.startswith("| AML.T"):
            out[current]["rows"].append([c.strip() for c in line.strip("|").split("|")])
    return out


def test_every_link_in_the_sheet_resolves():
    """(b) Relative links and anchors resolve; ATLAS URLs name current objects of the right kind."""
    assert A.check_markdown_links(SHEET) == []


def test_sheet_has_all_17_tactics_with_current_names():
    secs = sections(sheet_text())
    assert list(secs) == sorted(A.tactics)
    for tid, s in secs.items():
        assert s["name"] == A.tactics[tid]["name"], tid
        assert 4 <= len(s["rows"]) <= 9, tid


def test_every_technique_row_uses_the_current_name_and_the_right_tactic():
    for tid, s in sections(sheet_text()).items():
        for row in s["rows"]:
            tech, name, _why, lab = row
            assert name == A.full_name(tech), f"{tech}: {name!r} != {A.full_name(tech)!r}"
            assert tid in A.techniques[tech]["tactics"], f"{tech} is not in {tid}"
            assert lab == "lesson only" or "](" in lab, tech


def test_sheet_lists_all_44_mitigations_with_names_types_and_a_place_or_a_gap():
    rows = [[c.strip() for c in line.strip("|").split("|")]
            for line in sheet_text().splitlines() if line.startswith("| AML.M")]
    assert [r[0] for r in rows] == sorted(A.mitigations)
    for mid, name, meaning, kind, where in rows:
        assert name == A.mitigations[mid]["name"], mid
        assert kind == ", ".join(A.mitigations[mid]["categories"]), mid
        assert meaning and ("](" in where or "GAP" in where), mid


def test_case_study_walkthroughs():
    heads = re.findall(r"^### (AML\.CS\d{4}) (.+)$", sheet_text(), re.M)
    assert 6 <= len(heads) <= 8
    for cid, name in heads:
        assert name == A.case_studies[cid]["name"], cid
    # each walkthrough's chain only uses techniques that the case study really records
    blocks = re.split(r"^### (?=AML\.CS)", sheet_text(), flags=re.M)[1:]
    for block in blocks:
        cid = block.split()[0]
        chain = next(line for line in block.splitlines() if line.startswith("- **Chain:**"))
        used = {x for x in am.ID_RE.findall(chain) if x.startswith("AML.T")}
        assert used and used <= set(A.case_studies[cid]["techniques"]), (cid, used - set(A.case_studies[cid]["techniques"]))
        fixes = next(line for line in block.splitlines() if line.startswith("- **Would have broken it:**"))
        assert all(m in A.mitigations for m in am.ID_RE.findall(fixes)), cid


def test_retired_table_matches_the_extract():
    text = sheet_text()
    for old, info in A.retired.items():
        row = next(line for line in text.splitlines() if line.startswith(f"| {old} "))
        assert all(r in row for r in info["replaced_by"]) and info["release"] in row, old


def test_readme_row_and_navigation():
    readme = (REPO / "cheat-sheets" / "README.md").read_text(encoding="utf-8")
    assert "[09 MITRE ATLAS map](09-mitre-atlas-map.md)" in readme and "labs/atlas-map/" in readme
    sheet08 = (REPO / "cheat-sheets" / "08-enterprise-ai-build-lifecycle.md").read_text(encoding="utf-8")
    assert sheet08.rstrip().splitlines()[-1].endswith("Next: [09 MITRE ATLAS map →](09-mitre-atlas-map.md)")
    assert A.check_markdown_links(HERE / "README.md") == []


def test_markdown_link_checker_catches_bad_links():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "b.md").write_text("# Title here\n## Two\n## Two\n", encoding="utf-8")
        page = root / "a.md"
        page.write_text("[ok](b.md#title-here) [dup](b.md#two-1) [gone](c.md) [anchor](b.md#nope)\n"
                        "```\n[ignored](zzz.md)\n```\n"
                        "https://atlas.mitre.org/techniques/AML.T0051 https://atlas.mitre.org/studies/AML.TA0016\n",
                        encoding="utf-8")
        problems = A.check_markdown_links(page)
        assert problems == ["missing file: c.md", "missing anchor: b.md#nope", "bad ATLAS URL: studies/AML.TA0016"]


# ---------------------------------------------------------------- demo


def test_demo_runs_and_reports_a_clean_repo():
    buf = io.StringIO()
    with redirect_stdout(buf):
        demo.main()
    out = buf.getvalue()
    assert "17 tactics, 141 techniques, 99 sub-techniques, 44 mitigations, 85 case studies" in out
    assert "AML.T0056 -> AML.T0085.003 Data from AI Services: System Instructions" in out
    assert "problems: 0" in out
