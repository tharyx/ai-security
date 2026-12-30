"""Tests: the cybersecurity-track syllabus map stays honest.

- every exam section is present and lists exactly the official objective IDs
  (pinned below from the official documents checked on 2026-12-30);
- every row has a valid status, a lesson link or a GAP/BUILDING marker, and a lab cell;
- every relative link and #anchor resolves, and links stay inside the repository;
- the summary table matches the rows, and the domain weights agree with the
  older domain-level cert map in 03-security-foundations/06-cert-map.md.
"""

import math
import re
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
MAP = HERE / "SYLLABUS-MAP.md"
CERT_MAP = HERE / "03-security-foundations" / "06-cert-map.md"


def ids(per_domain):
    return {f"{d}.{n}" for d, count in per_domain.items() for n in range(1, count + 1)}


# Exam section heading -> (official IDs, name used in the summary table).
EXAMS = {
    "CompTIA A+ Core 1 (220-1201)": (ids({1: 3, 2: 8, 3: 8, 4: 2, 5: 6}), "A+ Core 1 (220-1201)"),
    "CompTIA A+ Core 2 (220-1202)": (ids({1: 11, 2: 11, 3: 4, 4: 10}), "A+ Core 2 (220-1202)"),
    "CompTIA Network+ (N10-009)": (ids({1: 8, 2: 4, 3: 5, 4: 3, 5: 5}), "Network+ (N10-009)"),
    "CompTIA Security+ (SY0-801)": (ids({1: 3, 2: 6, 3: 4, 4: 8, 5: 6}), "Security+ (SY0-801)"),
    "CompTIA CySA+ (CS0-004)": (ids({1: 6, 2: 4, 3: 3, 4: 2}), "CySA+ (CS0-004)"),
    "ISC2 CC (outline from 1 September 2026)": (ids({1: 5, 2: 4, 3: 2, 4: 3, 5: 5}), "ISC2 CC (Sep 2026)"),
    # Microsoft does not number SC-200 skill groups; these IDs are the map's own (3 areas, 4+3+2 groups).
    "Microsoft SC-200 (skills measured as of 19 January 2027)": (ids({1: 4, 2: 3, 3: 2}), "SC-200 (Jan 2027)"),
    "Splunk Core Certified User": ({f"{n}.0" for n in range(1, 9)}, "Splunk Core Certified User"),
    "Splunk Core Certified Power User": ({f"{n}.0" for n in range(1, 11)}, "Splunk Core Certified Power User"),
}
# Exams whose outline lists each objective once (SC-200 has several skill rows per group).
ONE_ROW_PER_ID = set(EXAMS) - {"Microsoft SC-200 (skills measured as of 19 January 2027)"}

ROW_ID = re.compile(r"^\d{1,2}\.\d{1,2}$")
STATUS = re.compile(r"^(COVERED|PARTIAL|GAP|BUILDING)(?=$|[\s:(])")
LINK = re.compile(r"\]\(([^)\s]+)\)")
PLANNED = re.compile(r"cybersecurity-track/[\w./-]+\.md")


def text():
    return MAP.read_text(encoding="utf-8")


def sections():
    """{heading: body} for every level-2 section of the map."""
    out, current = {}, None
    for line in text().splitlines():
        m = re.match(r"^## (.+)$", line)
        if m:
            current = m.group(1).strip()
            out[current] = []
        elif current:
            out[current].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def rows(section_body):
    out = []
    for line in section_body.splitlines():
        if not line.startswith("| "):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if cells and ROW_ID.match(cells[0]):
            out.append((cells[0], cells))
    return out


def exam_rows():
    secs = sections()
    return [(exam, rid, cells) for exam in EXAMS for rid, cells in rows(secs.get(exam, ""))]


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


def local_links(md_text):
    body = re.sub(r"```.*?```", "", md_text, flags=re.S)
    return [h for h in LINK.findall(body) if not h.startswith(("http://", "https://", "mailto:"))]


# ------------------------------------------------------------------ structure


def test_every_exam_section_is_present():
    secs = sections()
    missing = [exam for exam in EXAMS if exam not in secs]
    assert not missing, missing
    for needed in ("In one minute", "How to use this map"):
        assert needed in secs, needed
    assert any(h.startswith("Summary") for h in secs)


@pytest.mark.parametrize("exam", list(EXAMS))
def test_each_section_lists_exactly_the_official_ids(exam):
    found = {rid for rid, _ in rows(sections()[exam])}
    expected = EXAMS[exam][0]
    assert found == expected, f"missing: {sorted(expected - found)}; unexpected: {sorted(found - expected)}"


@pytest.mark.parametrize("exam", sorted(ONE_ROW_PER_ID))
def test_one_row_per_objective(exam):
    found = [rid for rid, _ in rows(sections()[exam])]
    assert len(found) == len(set(found)), sorted(i for i in found if found.count(i) > 1)


def test_every_row_has_six_columns_and_a_done_box():
    for exam, rid, cells in exam_rows():
        assert len(cells) == 6, (exam, rid, len(cells))
        assert cells[5] == "[ ]", (exam, rid)


# ------------------------------------------------------------------ row content


def test_every_row_has_a_valid_status():
    for exam, rid, cells in exam_rows():
        assert STATUS.match(cells[4]), (exam, rid, cells[4])


def test_every_row_links_to_a_lesson_or_says_gap_or_building():
    for exam, rid, cells in exam_rows():
        repo_links = [h for h in LINK.findall(cells[2]) if not h.startswith("http")]
        assert repo_links or cells[4].startswith(("GAP", "BUILDING")), (exam, rid)


def test_partial_gap_and_building_rows_say_what_is_missing():
    for exam, rid, cells in exam_rows():
        status = cells[4]
        if status.startswith(("PARTIAL", "GAP", "BUILDING")):
            assert ":" in status and len(status.split(":", 1)[1].strip()) >= 8, (exam, rid, status)


def test_building_rows_name_the_planned_path_in_plain_text():
    for exam, rid, cells in exam_rows():
        if cells[4].startswith("BUILDING"):
            plain = LINK.sub("]", cells[2])  # drop link targets: the planned path must be plain text
            assert PLANNED.search(plain), (exam, rid)


def test_a_lab_cell_names_a_lab_or_says_none():
    for exam, rid, cells in exam_rows():
        assert LINK.search(cells[3]) or cells[3].startswith("none"), (exam, rid, cells[3])


# ------------------------------------------------------------------ links


def test_every_relative_link_and_anchor_resolves():
    problems, cache = [], {}
    for href in local_links(text()):
        path, _, anchor = href.partition("#")
        target = (MAP.parent / path).resolve() if path else MAP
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
    for href in local_links(text()):
        path = href.partition("#")[0]
        if path:
            resolved = (MAP.parent / path).resolve()
            assert REPO in resolved.parents or resolved == REPO, href


# ------------------------------------------------------------------ summary and facts


def summary_table():
    body = next(v for k, v in sections().items() if k.startswith("Summary"))
    out = {}
    for line in body.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if len(cells) == 7 and cells[1].isdigit():
            out[cells[0]] = [int(c) for c in cells[1:6]] + [cells[6]]
    return out


def test_summary_counts_match_the_rows():
    table = summary_table()
    secs = sections()
    for exam, (_, name) in EXAMS.items():
        assert name in table, name
        statuses = [STATUS.match(cells[4]).group(1) for _, cells in rows(secs[exam])]
        total, covered = len(statuses), statuses.count("COVERED")
        expected = [total, covered, statuses.count("PARTIAL"), statuses.count("BUILDING"), statuses.count("GAP")]
        assert table[name][:5] == expected, (name, table[name][:5], expected)
        assert table[name][5] == f"{math.floor(100 * covered / total)}%", (name, table[name][5])


def test_source_versions_and_dates_are_stated():
    t = text()
    for fact in ("Document Version 4.0", "Document Version 6.0", "Document Version 2.0",
                 "19 January 2027", "1 September 2026", "checked on 30 Dec 2026"):
        assert fact in t, fact


@pytest.mark.parametrize("exam", [e for e in EXAMS if e.startswith("CompTIA")])
def test_comptia_domain_weights_add_up_to_100(exam):
    first = next(line for line in sections()[exam].splitlines() if line.startswith("Max "))
    weights = [int(w) for w in re.findall(r"(\d+)%", first)]
    assert len(weights) in (4, 5) and sum(weights) == 100, weights


@pytest.mark.parametrize("exam", ["Splunk Core Certified User", "Splunk Core Certified Power User"])
def test_splunk_topic_weights_add_up_to_100(exam):
    weights = [int(w) for _, cells in rows(sections()[exam]) for w in re.findall(r", (\d+)%", cells[1])]
    assert sum(weights) == 100, weights


def test_weights_agree_with_the_domain_level_cert_map():
    """Security+ and CySA+ weights here must not contradict 03-security-foundations/06-cert-map.md."""
    cert = CERT_MAP.read_text(encoding="utf-8")
    secs = sections()
    for exam, heading in (("CompTIA Security+ (SY0-801)", "## Security+ SY0-801"),
                          ("CompTIA CySA+ (CS0-004)", "## CompTIA CySA+ CS0-004")):
        part = cert.split(heading, 1)[1].split("\n## ", 1)[0]
        theirs = [int(w) for w in re.findall(r"^\| \d\. [^|]+\| (\d+)% \|", part, flags=re.M)]
        first = next(line for line in secs[exam].splitlines() if line.startswith("Max "))
        ours = [int(w) for w in re.findall(r"(\d+)%", first)]
        assert theirs == ours, (exam, theirs, ours)
