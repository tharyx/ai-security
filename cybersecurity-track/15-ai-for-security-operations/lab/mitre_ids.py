"""(f) Validate ATT&CK technique ids against MITRE's own STIX data.

An AI-written report can cite a technique id that does not exist (``T1566.099``), one
that MITRE revoked years ago (``T1086``, replaced by ``T1059.001``) or one that is
deprecated (``T1064``). Checking ids by eye or from memory does not scale; this script
checks them against the STIX bundle MITRE publishes.

1. ``load_bundle`` reads a STIX 2.1 bundle (the lab sample by default, or MITRE's real
   ``enterprise-attack.json``).
2. ``build_cache`` keeps only ``attack-pattern`` objects and builds
   ``id -> {name, revoked, deprecated, replaced_by, stix_id}`` from the
   ``external_references`` entry whose ``source_name`` is ``mitre-attack``. Revoked
   objects point to their replacement through a ``revoked-by`` relationship.
3. ``validate(text, cache)`` finds every ``Tnnnn`` / ``Tnnnn.nnn`` in a report.
   ERROR: unknown, revoked or deprecated. WARNING: a name written in brackets after the id
   differs from MITRE's name. Every known id is printed with its official name, so the
   writer can see at a glance whether it means what they meant.

Exit code 1 if there is any error. Run from the repo root:
    .venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/mitre_ids.py
    .venv/Scripts/python .../mitre_ids.py --stix path/to/enterprise-attack.json my_report.md

The bundle in fixtures/ is a tiny hand-made SAMPLE shaped like MITRE's file, not MITRE's file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

LAB = Path(__file__).resolve().parent
SAMPLE_BUNDLE = LAB / "fixtures" / "mitre_attack_stix_sample.json"
SAMPLE_REPORT = LAB / "fixtures" / "evidence_reports" / "attack_mapping_report.md"
REAL_DATA_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
                 "enterprise-attack/enterprise-attack.json")   # verify path and branch first

TID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
NAMED_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\s*\(([^)]+)\)")


def load_bundle(path: Path = SAMPLE_BUNDLE) -> dict:
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError(f"{path} is not a STIX bundle")
    return bundle


def _attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and TID_RE.fullmatch(ref.get("external_id", "")):
            return ref["external_id"]
    return None


def build_cache(bundle: dict) -> dict:
    objs = bundle["objects"]
    by_stix = {o["id"]: o for o in objs if o.get("type") == "attack-pattern"}
    revoked_by = {o["source_ref"]: o["target_ref"] for o in objs
                  if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"}
    techniques: dict[str, dict] = {}
    for sid, o in by_stix.items():
        tid = _attack_id(o)
        if not tid:
            continue
        repl = by_stix.get(revoked_by.get(sid, ""))
        entry = {"name": o.get("name", ""), "revoked": bool(o.get("revoked", False)),
                 "deprecated": bool(o.get("x_mitre_deprecated", False)),
                 "replaced_by": _attack_id(repl) if repl else None, "stix_id": sid}
        old = techniques.get(tid)
        # If an id appears twice, the live object wins over a revoked or deprecated one.
        old_dead = old is not None and (old["revoked"] or old["deprecated"])
        if old is None or (old_dead and not (entry["revoked"] or entry["deprecated"])):
            techniques[tid] = entry
    version = next((o.get("x_mitre_version") for o in objs if o.get("type") == "x-mitre-collection"), None)
    raw = json.dumps(bundle, sort_keys=True).encode()
    return {"attack_version": version, "source_sha256": hashlib.sha256(raw).hexdigest(),
            "techniques": techniques}


def save_cache(cache: dict, path: Path) -> None:
    Path(path).write_text(json.dumps(cache, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def load_cache(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


@dataclass
class Check:
    level: str        # OK, ERROR, WARNING
    tid: str
    line_no: int
    message: str

    def __str__(self) -> str:
        return f"{self.level:<7} line {self.line_no:<3} {self.tid:<10} {self.message}"


def validate(text: str, cache: dict) -> list[Check]:
    tech = cache["techniques"]
    out: list[Check] = []
    seen: set[tuple[int, str]] = set()
    for no, line in enumerate(text.splitlines(), start=1):
        written = {m.group(1): m.group(2).strip() for m in NAMED_RE.finditer(line)}
        for tid in TID_RE.findall(line):
            if (no, tid) in seen:
                continue
            seen.add((no, tid))
            t = tech.get(tid)
            if t is None:
                out.append(Check("ERROR", tid, no, "unknown id: not in the ATT&CK data (invented?)"))
                continue
            official = f"official name: {t['name']!r}"
            if t["revoked"]:
                hint = f"; use {t['replaced_by']} {tech[t['replaced_by']]['name']!r}" if t["replaced_by"] in tech else ""
                out.append(Check("ERROR", tid, no, f"REVOKED ({official}){hint}"))
            elif t["deprecated"]:
                out.append(Check("ERROR", tid, no, f"DEPRECATED ({official}); map the behaviour again"))
            elif tid in written and written[tid].lower() != t["name"].lower():
                out.append(Check("WARNING", tid, no, f"written as {written[tid]!r}, {official}"))
            else:
                out.append(Check("OK", tid, no, t["name"]))
    return out


def exit_code(checks: list[Check]) -> int:
    return 1 if any(c.level == "ERROR" for c in checks) else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate ATT&CK ids in a report against STIX data.")
    ap.add_argument("report", nargs="?", type=Path, default=SAMPLE_REPORT)
    ap.add_argument("--stix", type=Path, default=SAMPLE_BUNDLE, help="STIX 2.1 bundle (default: lab sample)")
    ap.add_argument("--cache", type=Path, help="write the id cache to this JSON file")
    args = ap.parse_args(argv)
    cache = build_cache(load_bundle(args.stix))
    if args.cache:
        save_cache(cache, args.cache)
    checks = validate(args.report.read_text(encoding="utf-8"), cache)
    errors = sum(c.level == "ERROR" for c in checks)
    print(f"ATT&CK data: {args.stix.name}, version {cache['attack_version']}, "
          f"{len(cache['techniques'])} technique ids, sha256 {cache['source_sha256'][:12]}")
    print(f"report: {args.report.name}: {'FAIL' if errors else 'PASS'} "
          f"({errors} error(s), {sum(c.level == 'WARNING' for c in checks)} warning(s))")
    for c in checks:
        print("  " + str(c))
    return exit_code(checks)


if __name__ == "__main__":
    sys.exit(main())
