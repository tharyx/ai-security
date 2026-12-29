"""Tests: the certification and standards maps stay honest.

- every relative link and #anchor in the maps resolves;
- every objective row links to the repo or carries an explicit GAP marker;
- each map lists exactly the official objective IDs (pinned below from the
  official documents checked on 2026-12-30), so a missing or invented ID fails.
"""

import re
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

MAPS = ["SECAI-PLUS-MAP.md", "ISC2-AI-MAP.md", "GIAC-SANS-AI-MAP.md", "AISVS-MAP.md"]

# Official objective IDs, pinned from the sources named in each map.
SECAI_IDS = {"1.1", "1.2", "1.3", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "3.1", "3.2", "3.3", "4.1", "4.2", "4.3"}
ISC2_PER_DOMAIN = {1: 7, 2: 7, 3: 7, 4: 7, 5: 7, 6: 6}
ISC2_IDS = {f"{d}.{n}" for d, count in ISC2_PER_DOMAIN.items() for n in range(1, count + 1)}
AISVS_SECTIONS = {1: 3, 2: 2, 3: 5, 4: 3, 5: 3, 6: 2, 7: 4, 8: 3, 9: 6, 10: 4, 11: 4, 12: 5}
AISVS_IDS = {f"C{c}.{s}" for c, count in AISVS_SECTIONS.items() for s in range(1, count + 1)}
GIAC_AREAS = {"GAIPS": 8, "GAIPT": 7, "GOAA": 10, "GASAE": 10}
GIAC_IDS = {f"{cert}-{n}" for cert, count in GIAC_AREAS.items() for n in range(1, count + 1)}

ROW_ID = {
    "SECAI-PLUS-MAP.md": re.compile(r"^\d\.\d$"),
    "ISC2-AI-MAP.md": re.compile(r"^\d\.\d$"),
    "AISVS-MAP.md": re.compile(r"^C\d{1,2}\.\d$"),
    "GIAC-SANS-AI-MAP.md": re.compile(r"^(GAIPS|GAIPT|GOAA|GASAE)-\d{1,2}$"),
}
EXPECTED_IDS = {
    "SECAI-PLUS-MAP.md": SECAI_IDS,
    "ISC2-AI-MAP.md": ISC2_IDS,
    "AISVS-MAP.md": AISVS_IDS,
    "GIAC-SANS-AI-MAP.md": GIAC_IDS,
}
ONE_ROW_PER_ID = {"ISC2-AI-MAP.md", "AISVS-MAP.md", "GIAC-SANS-AI-MAP.md"}
STATUS = re.compile(r"^(Covered|Partial|\*\*GAP\*\*)(?=$|[\s:(])")
LINK = re.compile(r"\]\(([^)\s]+)\)")


def read(name):
    return (HERE / name).read_text(encoding="utf-8")


def slugs(md_text):
    """GitHub-style heading anchors, the same rule the repo link checker uses."""
    out, seen = set(), {}
    body = re.sub(r"```.*?```", "", md_text, flags=re.S)
    for line in body.splitlines():
        m = re.match(r"^#{1,6}\s+(.*)", line)
        if not m:
            continue
        t = re.sub(r"<[^>]+>", "", m.group(1)).strip().lower()
        t = re.sub(r"[^\w\- ]", "", t).replace(" ", "-")
        n = seen.get(t, 0)
        seen[t] = n + 1
        out.add(t if n == 0 else f"{t}-{n}")
    return out


def local_links(md_path):
    body = re.sub(r"```.*?```", "", md_path.read_text(encoding="utf-8"), flags=re.S)
    return [h for h in LINK.findall(body) if not h.startswith(("http://", "https://", "mailto:"))]


def rows(name):
    """(id, cells) for every objective row of a map's tables."""
    out = []
    for line in read(name).splitlines():
        if not line.startswith("| "):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if cells and ROW_ID[name].match(cells[0]):
            out.append((cells[0], cells))
    return out


# ------------------------------------------------------------------ links


def all_md_files():
    return sorted(HERE.glob("*.md"))


def test_the_index_and_four_maps_exist():
    assert (HERE / "README.md").exists()
    for name in MAPS:
        assert (HERE / name).exists(), name


@pytest.mark.parametrize("md", all_md_files(), ids=lambda p: p.name)
def test_every_relative_link_and_anchor_resolves(md):
    problems = []
    cache = {}
    for href in local_links(md):
        path, _, anchor = href.partition("#")
        target = (md.parent / path).resolve() if path else md
        if not target.exists():
            problems.append(f"missing: {href}")
            continue
        if anchor and target.suffix == ".md":
            if target not in cache:
                cache[target] = slugs(target.read_text(encoding="utf-8"))
            if anchor not in cache[target]:
                problems.append(f"bad anchor: {href}")
    assert not problems, "\n".join(problems)


def test_links_stay_inside_the_repository():
    for md in all_md_files():
        for href in local_links(md):
            path = href.partition("#")[0]
            if path:
                resolved = (md.parent / path).resolve()
                assert REPO in resolved.parents or resolved == REPO, (md.name, href)


def test_the_index_links_every_map():
    index = read("README.md")
    for name in MAPS:
        assert f"]({name})" in index, name


# ------------------------------------------------------------------ rows


@pytest.mark.parametrize("name", MAPS)
def test_each_map_lists_exactly_the_official_ids(name):
    found = {rid for rid, _ in rows(name)}
    assert found == EXPECTED_IDS[name], (
        f"missing: {sorted(EXPECTED_IDS[name] - found)}; unexpected: {sorted(found - EXPECTED_IDS[name])}")


@pytest.mark.parametrize("name", sorted(ONE_ROW_PER_ID))
def test_one_row_per_objective_where_the_outline_is_one_level(name):
    ids = [rid for rid, _ in rows(name)]
    assert len(ids) == len(set(ids)), [i for i in ids if ids.count(i) > 1]


@pytest.mark.parametrize("name", MAPS)
def test_every_row_has_six_columns_and_a_done_box(name):
    for rid, cells in rows(name):
        assert len(cells) == 6, (rid, len(cells))
        assert cells[5] == "[ ]", rid


@pytest.mark.parametrize("name", MAPS)
def test_every_row_has_a_valid_status(name):
    for rid, cells in rows(name):
        assert STATUS.match(cells[4]), (rid, cells[4])


@pytest.mark.parametrize("name", MAPS)
def test_every_row_links_to_the_repo_or_says_gap(name):
    for rid, cells in rows(name):
        where = cells[2]
        repo_links = [h for h in LINK.findall(where) if not h.startswith("http")]
        assert repo_links or "**GAP**" in cells[4], rid


@pytest.mark.parametrize("name", MAPS)
def test_a_gap_or_partial_row_says_what_is_missing(name):
    for rid, cells in rows(name):
        status = cells[4]
        if status.startswith(("Partial", "**GAP**")):
            assert ":" in status and len(status.split(":", 1)[1].strip()) >= 8 or "defensive view" in status, (
                rid, status)


@pytest.mark.parametrize("name", MAPS)
def test_a_lab_cell_names_a_lab_or_says_none(name):
    for rid, cells in rows(name):
        lab = cells[3]
        assert LINK.search(lab) or lab.startswith("none"), (rid, lab)


def test_index_row_counts_match_the_maps():
    index = read("README.md")
    for name in MAPS:
        m = re.search(rf"\]\({re.escape(name)}\) \|[^\n]*\| (\d+) \|", index)
        assert m, name
        assert int(m.group(1)) == len(rows(name)), (name, m.group(1), len(rows(name)))


# ------------------------------------------------------------------ facts that must not drift silently


def test_secai_map_states_the_checked_objectives_version_and_weights():
    text = read("SECAI-PLUS-MAP.md")
    assert "CY0-001" in text and "version 4.0" in text
    for weight in ("(17%)", "(40%)", "(24%)", "(19%)"):
        assert weight in text, weight


def test_isc2_weights_add_up_to_100():
    text = read("ISC2-AI-MAP.md")
    weights = [int(w) for w in re.findall(r"^## Domain \d: .*\((\d+)%\)$", text, flags=re.M)]
    assert len(weights) == 6 and sum(weights) == 100, weights


def test_aisvs_map_names_twelve_chapters_in_order():
    text = read("AISVS-MAP.md")
    chapters = [int(c) for c in re.findall(r"^### C(\d+) ", text, flags=re.M)]
    assert chapters == list(range(1, 13)), chapters


def test_giac_course_codes_match_their_certifications():
    text = read("GIAC-SANS-AI-MAP.md")
    for cert, course in (("GAIPS", "SEC545"), ("GAIPT", "SEC536"), ("GOAA", "SEC535"), ("GASAE", "SEC598")):
        assert re.search(rf"^## {cert}: .*\({course}\)$", text, flags=re.M), (cert, course)
