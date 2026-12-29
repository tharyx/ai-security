"""MITRE ATLAS map: look up IDs in a pinned extract and check a repository for stale ATLAS IDs.

Standard library only. The data is atlas-extract.json, a trimmed extract of the official
ATLAS 2026.12 data file (IDs, names and links; no descriptions). build_extract.py rebuilds it.

What it does:
    lookup / name / full_name        an ID -> what it is today ("AML.T0085.003" -> its name)
    tactics_of / techniques_in       technique <-> tactic links
    mitigations_for / covers         technique <-> mitigation links (AML.M00xx)
    case_studies_using               which case studies (AML.CS00xx) use a technique
    replacement                      a retired ID -> the current technique(s)
    current_tactic                   an old tactic name ("Defense Evasion") -> today's ("Stealth")
    check_text / check_repo          find ATLAS IDs in text and report unknown or stale ones
    check_markdown_links             local links and anchors in a page resolve; ATLAS URLs name real IDs

A retired ID is allowed on a line only when the same line also names its replacement (or the
replacement's parent technique). That is how lessons say "AML.T0056 is now AML.T0085.003"
without leaving a dead ID for someone to copy.
"""

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXTRACT = HERE / "atlas-extract.json"

ID_RE = re.compile(r"\bAML\.(?:TA\d{4}|CS\d{4}|M\d{4}|T\d{4}(?:\.\d{3})?)\b")
ATLAS_URL_RE = re.compile(r"https://atlas\.mitre\.org/(tactics|techniques|mitigations|studies)/(AML\.[A-Z]+\d{4}(?:\.\d{3})?)")
LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")
TEXT_SUFFIXES = {".md", ".py", ".json", ".yaml", ".yml", ".txt", ".csv", ".svg", ".html", ".toml", ".cfg", ".ini", ".ipynb"}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache", "aisec_lab.egg-info"}
URL_KIND = {"tactics": "tactic", "techniques": "technique", "mitigations": "mitigation", "studies": "case_study"}


class Atlas:
    """Read-only view of the extract."""

    def __init__(self, data: dict):
        self.data = data
        self.version = data["source"]["version"]
        self.tactics = data["tactics"]
        self.techniques = data["techniques"]
        self.mitigations = data["mitigations"]
        self.case_studies = data["case_studies"]
        self.retired = data["retired"]
        self.renamed_tactics = data["renamed_tactics"]

    # ------------------------------------------------------------ lookups
    def kind(self, oid: str) -> str | None:
        if oid in self.tactics:
            return "tactic"
        if oid in self.techniques:
            return "technique"
        if oid in self.mitigations:
            return "mitigation"
        if oid in self.case_studies:
            return "case_study"
        if oid in self.retired:
            return "retired"
        return None

    def exists(self, oid: str) -> bool:
        """True only for IDs in the current release (retired IDs do not exist any more)."""
        return self.kind(oid) not in (None, "retired")

    def lookup(self, oid: str) -> dict:
        k = self.kind(oid)
        if k is None:
            raise KeyError(f"{oid} is not in ATLAS {self.version}")
        table = {"tactic": self.tactics, "technique": self.techniques, "mitigation": self.mitigations,
                 "case_study": self.case_studies, "retired": self.retired}[k]
        return {"id": oid, "kind": k, **table[oid]}

    def name(self, oid: str) -> str:
        rec = self.lookup(oid)
        return rec.get("old_name") if rec["kind"] == "retired" else rec["name"]

    def full_name(self, oid: str) -> str:
        """'Parent: Sub' for sub-techniques, the plain name for everything else."""
        rec = self.lookup(oid)
        return rec.get("full_name") or self.name(oid)

    def label(self, oid: str) -> str:
        return f"{oid} {self.full_name(oid)}"

    # ------------------------------------------------------------ links
    def tactics_of(self, tech: str) -> list[str]:
        return [self.tactics[t]["name"] for t in self.techniques[tech]["tactics"]]

    def techniques_in(self, tactic: str, include_subs: bool = False) -> list[str]:
        tid = self.tactic_id(tactic)
        return sorted(t for t, v in self.techniques.items()
                      if tid in v["tactics"] and (include_subs or not v["parent"]))

    def tactic_id(self, name_or_id: str) -> str:
        if name_or_id in self.tactics:
            return name_or_id
        current = self.current_tactic(name_or_id)
        for tid, t in self.tactics.items():
            if t["name"].lower() == current.lower():
                return tid
        raise KeyError(f"no tactic {name_or_id!r} in ATLAS {self.version}")

    def current_tactic(self, name: str) -> str:
        for old, new in self.renamed_tactics.items():
            if old.lower() == name.strip().lower():
                return new
        return name.strip()

    def mitigations_for(self, tech: str, include_parent: bool = True) -> list[str]:
        """Mitigations linked to a technique; for a sub-technique, also those of its parent."""
        wanted = {tech}
        parent = self.techniques[tech]["parent"]
        if include_parent and parent:
            wanted.add(parent)
        return sorted(m for m, v in self.mitigations.items() if wanted & set(v["mitigates"]))

    def covers(self, mitigation: str) -> list[str]:
        return list(self.mitigations[mitigation]["mitigates"])

    def case_studies_using(self, tech: str) -> list[str]:
        return sorted(c for c, v in self.case_studies.items() if tech in v["techniques"])

    def replacement(self, oid: str) -> list[str]:
        """Current technique(s) for a retired ID; the ID itself if it is still current."""
        if oid in self.retired:
            return list(self.retired[oid]["replaced_by"])
        if self.exists(oid):
            return [oid]
        raise KeyError(f"{oid} is neither current nor a known retired ID")

    def _accepted_partners(self, retired_id: str) -> set[str]:
        out = set()
        for r in self.retired[retired_id]["replaced_by"]:
            out.add(r)
            parent = self.techniques[r]["parent"]
            if parent:
                out.add(parent)
        return out

    # ------------------------------------------------------------ checks
    def check_text(self, text: str, where: str = "<text>") -> list[str]:
        problems = []
        for n, line in enumerate(text.splitlines(), 1):
            ids = ID_RE.findall(line)
            if not ids:
                continue
            on_line = set(ids)
            for oid in ids:
                k = self.kind(oid)
                if k is None:
                    problems.append(f"{where}:{n}: {oid} is not in ATLAS {self.version}")
                elif k == "retired" and not (on_line & self._accepted_partners(oid)):
                    new = ", ".join(self.retired[oid]["replaced_by"])
                    problems.append(f"{where}:{n}: {oid} was retired in {self.retired[oid]['release']}; "
                                    f"use {new} (or name it on the same line)")
        return problems

    def check_repo(self, root: Path, skip: tuple[Path, ...] = ()) -> list[str]:
        root = Path(root)
        skip_resolved = {p.resolve() for p in skip}
        problems = []
        for path in iter_text_files(root):
            if path.resolve() in skip_resolved:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            problems.extend(self.check_text(text, path.relative_to(root).as_posix()))
        return problems

    def cited_ids(self, root: Path, skip: tuple[Path, ...] = ()) -> dict[str, int]:
        counts: dict[str, int] = {}
        skip_resolved = {p.resolve() for p in skip}
        for path in iter_text_files(Path(root)):
            if path.resolve() in skip_resolved:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for oid in ID_RE.findall(text):
                counts[oid] = counts.get(oid, 0) + 1
        return dict(sorted(counts.items()))

    def check_markdown_links(self, md_path: Path) -> list[str]:
        """Every relative link resolves (file and #anchor); every ATLAS URL names a current ID of the right kind."""
        md_path = Path(md_path)
        text = md_path.read_text(encoding="utf-8")
        problems = []
        for target in LINK_RE.findall(strip_code(text)):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path_part, _, anchor = target.partition("#")
            dest = md_path if not path_part else (md_path.parent / path_part)
            if not dest.exists():
                problems.append(f"missing file: {target}")
                continue
            if anchor and dest.is_file() and dest.suffix == ".md" and anchor not in slugs(dest.read_text(encoding="utf-8")):
                problems.append(f"missing anchor: {target}")
        for kind_word, oid in ATLAS_URL_RE.findall(text):
            if self.kind(oid) != URL_KIND[kind_word]:
                problems.append(f"bad ATLAS URL: {kind_word}/{oid}")
        return problems


def load(path: Path = EXTRACT) -> Atlas:
    return Atlas(json.loads(Path(path).read_text(encoding="utf-8")))


def iter_text_files(root: Path):
    for path in sorted(Path(root).rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES:
            yield path


def strip_code(md_text: str) -> str:
    """Drop fenced code blocks and inline code so example links inside them are not checked."""
    out, fence = [], None
    for line in md_text.splitlines():
        m = re.match(r"^\s*(`{3,}|~{3,})", line)
        if m:
            run = m.group(1)
            if fence is None:
                fence = run[0]
                continue
            if run[0] == fence:
                fence = None
                continue
        if fence is None:
            out.append(re.sub(r"`[^`]*`", "", line))
    return "\n".join(out)


def slugs(md_text: str) -> set[str]:
    """GitHub-style heading anchors of a Markdown page."""
    out, seen = set(), {}
    for line in strip_code(md_text).splitlines():
        m = re.match(r"^#{1,6}\s+(.*)", line)
        if not m:
            continue
        t = re.sub(r"<[^>]+>", "", m.group(1)).strip().lower()
        t = re.sub(r"[^\w\- ]", "", t).replace(" ", "-")
        n = seen.get(t, 0)
        seen[t] = n + 1
        out.add(t if n == 0 else f"{t}-{n}")
    return out
