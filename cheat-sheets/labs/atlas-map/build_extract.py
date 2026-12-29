"""Maintainer tool: rebuild atlas-extract.json from an official MITRE ATLAS data file.

This is NOT part of the lab and the tests never run it. It needs PyYAML (a dev dependency of
this repo, see requirements-dev.txt) because the official file is YAML.

    1. Download the release you want from the official repository (it is data, not code):
       https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.12.yaml
       (dist/ATLAS.yaml is the old format, frozen at 5.6.0; use dist/v6/.)
    2. .venv/Scripts/python cheat-sheets/labs/atlas-map/build_extract.py <path-to-ATLAS-YYYY.MM.yaml>
    3. Check RETIRED below against the CHANGELOG of the new release, then run the tests.

The extract keeps IDs, names, maturity, categories, dates and the links between objects
(technique -> tactic, sub-technique -> parent, mitigation -> technique, case study -> technique).
It copies no descriptions.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "atlas-extract.json"
SOURCE_URL = "https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.12.yaml"
CHANGELOG_URL = "https://github.com/mitre-atlas/atlas-data/blob/main/CHANGELOG.md"

# Technique IDs that existed in ATLAS 5.6.0 (April 2026) and are gone from 2026.12, with the
# current technique that took over the behaviour. "release" is the first release without the ID
# (checked by diffing the dist/v6 files). Replacements come from the CHANGELOG ("moved from",
# "Previously ...") except AML.T0024.002, which the CHANGELOG does not list: its nearest current
# techniques were chosen from the 2026.12 descriptions.
RETIRED = {
    "AML.T0018.002": {"old_name": "Manipulate AI Model: Embed Malware", "replaced_by": ["AML.T0148"], "release": "2026.11"},
    "AML.T0019": {"old_name": "Publish Poisoned Datasets", "replaced_by": ["AML.T0115.000"], "release": "2026.07"},
    "AML.T0024.000": {"old_name": "Exfiltration via AI Inference API: Infer Training Data Membership",
                      "replaced_by": ["AML.T0137.000"], "release": "2026.10"},
    "AML.T0024.001": {"old_name": "Exfiltration via AI Inference API: Invert AI Model",
                      "replaced_by": ["AML.T0137.002"], "release": "2026.10"},
    "AML.T0024.002": {"old_name": "Exfiltration via AI Inference API: Extract AI Model",
                      "replaced_by": ["AML.T0005.001", "AML.T0144"], "release": "2026.10"},
    "AML.T0051.002": {"old_name": "LLM Prompt Injection: Triggered", "replaced_by": ["AML.T0157"], "release": "2026.12"},
    "AML.T0056": {"old_name": "Extract LLM System Prompt (older: LLM Meta Prompt Extraction)",
                  "replaced_by": ["AML.T0085.003"], "release": "2026.10"},
    "AML.T0057": {"old_name": "LLM Data Leakage", "replaced_by": ["AML.T0085.002"], "release": "2026.10"},
    "AML.T0058": {"old_name": "Publish Poisoned Models", "replaced_by": ["AML.T0115.001"], "release": "2026.07"},
    "AML.T0104": {"old_name": "Publish Poisoned AI Agent Tool", "replaced_by": ["AML.T0115.002"], "release": "2026.07"},
}

# Tactic names used in older material -> the 2026.12 name.
RENAMED_TACTICS = {
    "ML Model Access": "AI Model Access",
    "ML Attack Staging": "AI Attack Adaptation",
    "AI Attack Staging": "AI Attack Adaptation",
    "Defense Evasion": "Stealth",
}


def build(data: dict) -> dict:
    rel = data["relationships"]
    techs = data["techniques"]

    def links(obj_id, kind):
        return sorted({e["target"] for e in rel.get(obj_id, {}).get(kind, [])})

    tactics = {}
    for tid, t in data["tactics"].items():
        ref = t.get("attack-reference") or {}
        tactics[tid] = {"name": t["name"], "attack_id": ref.get("id")}

    techniques = {}
    for tid, t in techs.items():
        parents = links(tid, "specializes")
        parent = parents[0] if parents else None
        full = f"{techs[parent]['name']}: {t['name']}" if parent else t["name"]
        techniques[tid] = {"name": t["name"], "full_name": full, "parent": parent,
                           "tactics": links(tid, "achieves"), "maturity": t.get("maturity")}

    mitigations = {}
    for mid, m in data["mitigations"].items():
        mitigations[mid] = {"name": m["name"], "categories": sorted(m.get("categories", [])),
                            "mitigates": links(mid, "mitigates")}

    case_studies = {}
    for cid, c in data["case-studies"].items():
        steps = rel.get(cid, {}).get("employs", [])
        case_studies[cid] = {"name": c["name"].rstrip("."), "type": c.get("type"),
                             "start_date": str(c.get("start-date", ""))[:10],
                             "techniques": sorted({s["target"] for s in steps}),
                             "tactics": sorted({s["tactic"] for s in steps if s.get("tactic")})}

    col = data["collection"]
    return {
        "_note": ("Trimmed extract of MITRE ATLAS (IDs, names and links only, no descriptions), "
                  "built by build_extract.py. ATLAS data is Copyright MITRE, Apache License 2.0. "
                  "Use atlas.mitre.org for the full text."),
        "source": {"url": SOURCE_URL, "changelog": CHANGELOG_URL, "version": col["version"],
                   "modified": str(col["modified-date"]), "format_version": data["format-version"]},
        "counts": {"tactics": len(tactics), "techniques": sum(1 for t in techniques.values() if not t["parent"]),
                   "sub_techniques": sum(1 for t in techniques.values() if t["parent"]),
                   "mitigations": len(mitigations), "case_studies": len(case_studies)},
        "tactics": tactics,
        "techniques": techniques,
        "mitigations": mitigations,
        "case_studies": case_studies,
        "retired": RETIRED,
        "renamed_tactics": RENAMED_TACTICS,
    }


def dumps(extract: dict) -> str:
    """Stable, diff-friendly JSON: one line per ATLAS object, sorted by ID."""
    def one(value):
        return json.dumps(value, sort_keys=True, ensure_ascii=False)

    lines = ["{"]
    keys = sorted(extract)
    for i, key in enumerate(keys):
        value = extract[key]
        end = "," if i < len(keys) - 1 else ""
        if isinstance(value, dict) and value and all(isinstance(v, dict) for v in value.values()):
            lines.append(f" {one(key)}: {{")
            ids = sorted(value)
            for j, oid in enumerate(ids):
                lines.append(f"  {one(oid)}: {one(value[oid])}{',' if j < len(ids) - 1 else ''}")
            lines.append(f" }}{end}")
        else:
            lines.append(f" {one(key)}: {one(value)}{end}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    try:
        import yaml  # dev dependency; only this maintainer tool needs it
    except ImportError:
        print("PyYAML is needed: python -m pip install pyyaml")
        return 2
    data = yaml.safe_load(Path(argv[1]).read_text(encoding="utf-8"))
    extract = build(data)
    known = set(extract["techniques"])
    for old, info in RETIRED.items():
        assert old not in known, f"{old} is back in this release: update RETIRED"
        assert all(r in known for r in info["replaced_by"]), f"replacement for {old} missing"
    OUT.write_text(dumps(extract), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name}: {extract['counts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
