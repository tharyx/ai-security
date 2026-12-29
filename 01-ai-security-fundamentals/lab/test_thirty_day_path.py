"""Checks for the 30-day AI security path (00-program/30-day-ai-security-path.md).

The page lives in 00-program/, which is not a pytest testpath, so its checks live here:
    * exactly 30 day sections, numbered 1..30 in order;
    * each day has a Read link and a Do command block;
    * every relative link and #anchor on the page resolves;
    * every `.venv/Scripts/python <path>` command points at an existing file or folder;
    * both Colab notebooks are valid nbformat-4 JSON with no outputs.

Run from the repository root:
    .venv/Scripts/python -m pytest 01-ai-security-fundamentals/lab/test_thirty_day_path.py -v
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "00-program" / "30-day-ai-security-path.md"
NOTEBOOKS = [
    ROOT / "01-ai-security-fundamentals" / "notebooks" / "day15-generate-text-with-a-small-model.ipynb",
    ROOT / "01-ai-security-fundamentals" / "notebooks" / "day16-tokens-and-context-windows.ipynb",
]

# Files written in parallel by another change may be listed here ONLY until that change lands.
# Empty means every link and command on the page is checked strictly.
PENDING_PARALLEL_FILES: set[str] = set()

DAY_RE = re.compile(r"^### Day (\d+): .+$", re.M)
LINK_RE = re.compile(r"\]\(([^)\s]+)\)")
FENCE_RE = re.compile(r"```.*?```", re.S)
CMD_RE = re.compile(r"\.venv/Scripts/python\s+(-m\s+pytest\s+)?(-c\s+)?([A-Za-z0-9_][\w./\-]*)")


def slugs(markdown: str) -> set[str]:
    """GitHub-style heading anchors, the same rule the repo's link checker uses."""
    out: set[str] = set()
    seen: dict[str, int] = {}
    in_fence = False
    for line in markdown.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = re.match(r"^#{1,6}\s+(.*)", line)
        if not m:
            continue
        text = re.sub(r"<[^>]+>", "", m.group(1)).strip().lower()
        text = re.sub(r"[^\w\- ]", "", text).replace(" ", "-")
        n = seen.get(text, 0)
        seen[text] = n + 1
        out.add(text if n == 0 else f"{text}-{n}")
    return out


def page_text() -> str:
    return PAGE.read_text(encoding="utf-8")


def day_sections() -> list[tuple[int, str]]:
    text = page_text()
    matches = list(DAY_RE.finditer(text))
    sections = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        nxt = text.find("\n## ", m.end())
        if nxt != -1 and nxt < end:
            end = nxt
        sections.append((int(m.group(1)), text[m.start():end]))
    return sections


def rel(path: Path) -> str:
    return path.resolve().relative_to(ROOT).as_posix()


def is_pending(path: Path) -> bool:
    try:
        return rel(path) in PENDING_PARALLEL_FILES
    except ValueError:
        return False


def test_page_exists_and_uses_lf_endings():
    assert PAGE.is_file()
    assert b"\r\n" not in PAGE.read_bytes()


def test_exactly_thirty_days_in_order():
    numbers = [n for n, _ in day_sections()]
    assert numbers == list(range(1, 31))


@pytest.mark.parametrize("day", range(1, 31))
def test_each_day_has_read_link_do_command_and_done_check(day):
    section = dict(day_sections())[day]
    read = [ln for ln in section.splitlines() if ln.startswith("- **Read:**")]
    assert read and LINK_RE.search(read[0]), f"day {day}: no Read line with a link"
    assert "**Do" in section, f"day {day}: no Do block"
    blocks = FENCE_RE.findall(section)
    assert any(".venv/Scripts/python" in b for b in blocks), f"day {day}: no command block"
    for label in ("- **Goal:**", "- **Security point:**", "- **Assignment:**", "- **Done when:**"):
        assert label in section, f"day {day}: missing {label}"


def test_every_relative_link_and_anchor_resolves():
    text = page_text()
    body = FENCE_RE.sub("", text)
    own = slugs(text)
    problems = []
    for href in LINK_RE.findall(body):
        if href.startswith(("http://", "https://", "mailto:")):
            continue
        path, _, anchor = href.partition("#")
        target = (PAGE.parent / path) if path else PAGE
        if not target.exists():
            if not is_pending(target):
                problems.append(f"missing: {href}")
            continue
        if anchor and target.suffix == ".md":
            anchors = own if not path else slugs(target.read_text(encoding="utf-8"))
            if anchor not in anchors:
                problems.append(f"bad anchor: {href}")
    assert not problems, "\n".join(problems)


def test_every_python_command_points_to_an_existing_path():
    problems = []
    commands = 0
    for match in CMD_RE.finditer(page_text()):
        if match.group(2):  # python -c "...": inline code, no path
            continue
        commands += 1
        arg = match.group(3)
        target = ROOT / arg
        if not target.exists() and not is_pending(target):
            problems.append(arg)
    assert commands >= 30
    assert not problems, f"commands point at missing paths: {problems}"


def test_pending_set_only_lists_files_the_page_uses():
    text = page_text()
    for item in PENDING_PARALLEL_FILES:
        assert item.split("/")[-2] in text or item in text


@pytest.mark.parametrize("nb_path", NOTEBOOKS, ids=lambda p: p.name)
def test_notebook_is_valid_nbformat4_without_outputs(nb_path):
    raw = nb_path.read_bytes()
    assert b"\r\n" not in raw
    nb = json.loads(raw.decode("utf-8"))
    assert nb["nbformat"] == 4 and isinstance(nb["nbformat_minor"], int)
    assert "kernelspec" in nb["metadata"]
    assert nb["cells"], "empty notebook"
    for cell in nb["cells"]:
        assert cell["cell_type"] in {"markdown", "code"}
        assert isinstance(cell["metadata"], dict)
        assert isinstance(cell["source"], list) and all(isinstance(s, str) for s in cell["source"])
        if cell["cell_type"] == "code":
            assert cell["outputs"] == [], "outputs must be cleared"
            assert cell["execution_count"] is None
    header = "".join(nb["cells"][0]["source"])
    for word in ("**Goal:**", "**Runtime:**", "**Offline twin:**", "**Safety:**"):
        assert word in header, f"{nb_path.name}: header lacks {word}"


@pytest.mark.parametrize("nb_path", NOTEBOOKS, ids=lambda p: p.name)
def test_notebook_is_linked_from_the_page(nb_path):
    assert nb_path.name in page_text()
