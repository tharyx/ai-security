"""AI security decision tree by asset: which branches does a system hit, and which starter controls?

The tree asks one question per asset and has two cases per question:

    DATA    How could it leak?     staff_prompts (staff paste it in)   | rag (the AI searches your documents)
    MODELS  Who runs it?           vendor_model (a vendor hosts it)    | self_hosted (you host or fine-tune it)
    AGENTS  What can it do?        agent_reads (it only reads)         | agent_acts (it takes actions)
    USERS   Who is signing in?     human_users (a person)              | machine_identities (an agent or app)

Each case fires three starter controls (24 in total, see controls.json). A real system
usually hits several branches. Input: a system description with the assets it touches and
boolean flags named after the cases. Output: the branches that fired, WHY each fired, the
starter controls (deduplicated), a deduplicated reading list, and warnings where the
description and the flags disagree.

Two implication rules are applied, because people forget them:
  * agent_acts -> agent_reads: an agent that acts also reads tool results and documents,
    and injected text in them is how it gets steered.
  * agent_reads or agent_acts -> machine_identities: an agent calls tools with credentials,
    so it is a machine identity, whoever started it.

Stdlib only, deterministic. All systems in fixtures/ are FAKE.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"


def load_catalog(path=None):
    """Load controls.json (assets, cases, 24 controls)."""
    with open(path or HERE / "controls.json", encoding="utf-8") as fh:
        return json.load(fh)


CATALOG = load_catalog()
ASSETS = [a["id"] for a in CATALOG["assets"]]
ASSET_INFO = {a["id"]: a for a in CATALOG["assets"]}
# case id -> {"asset", "label", "risk"}; the case ids are also the input flags
CASES = {}
for _asset in CATALOG["assets"]:
    for _case in _asset["cases"]:
        CASES[_case["id"]] = {"asset": _asset["id"], "label": _case["label"], "risk": _case["risk"]}
FLAGS = tuple(CASES)
CONTROLS = {c["id"]: c for c in CATALOG["controls"]}

WHY = {
    "staff_prompts": "people type or paste company data into prompts or uploads",
    "rag": "the AI retrieves from your documents or a vector index",
    "vendor_model": "the model runs on a vendor's service, under their versions and terms",
    "self_hosted": "you load, host or fine-tune model files and training data yourself",
    "agent_reads": "the AI reads content it did not write (pages, mail, tickets, tool results)",
    "agent_acts": "the AI can change things: write, send, pay, delete, run code",
    "human_users": "people sign in to use it",
    "machine_identities": "an agent, app or service calls it, or it calls tools, with its own credentials",
}

# (source flag, implied case, reason). Applied in this order, so chains resolve.
IMPLICATIONS = (
    ("agent_acts", "agent_reads",
     "an agent that acts also reads tool results and documents; injected text there is how it gets steered"),
    ("agent_reads", "machine_identities",
     "an agent calls tools with its own credentials, so it is a machine identity"),
    ("agent_acts", "machine_identities",
     "an agent calls tools with its own credentials, so it is a machine identity"),
)

DATA_HINT = "if the data only feeds training, the MODELS dataset checks cover it"


def controls_for_case(case):
    return [c["id"] for c in CATALOG["controls"] if c["case"] == case]


def validate_system(system):
    """Raise ValueError on unknown assets or flags, or non-boolean flag values."""
    for key in ("id", "name"):
        if not system.get(key):
            raise ValueError(f"system needs a {key!r}")
    unknown_assets = [a for a in system.get("assets", []) if a not in ASSETS]
    if unknown_assets:
        raise ValueError(f"unknown assets {unknown_assets}; use {ASSETS}")
    flags = system.get("flags", {})
    unknown = sorted(set(flags) - set(FLAGS))
    if unknown:
        raise ValueError(f"unknown flags {unknown}; use {list(FLAGS)}")
    for name, value in flags.items():
        if not isinstance(value, bool):
            raise ValueError(f"flag {name!r} must be true or false, got {value!r}")


def pick(system):
    """Return the branches the system hits and its starter controls."""
    validate_system(system)
    flags = {f: bool(system.get("flags", {}).get(f, False)) for f in FLAGS}
    declared = list(system.get("assets", []))

    reasons = {}  # case -> list of reasons, in firing order
    for case in FLAGS:
        if flags[case]:
            reasons.setdefault(case, []).append(f"{case}=true: {WHY[case]}")
    for source, implied, why in IMPLICATIONS:
        if source in reasons:
            msg = f"implied by {source}: {why}"
            bucket = reasons.setdefault(implied, [])
            if msg not in bucket:
                bucket.append(msg)

    fired = [c for c in FLAGS if c in reasons]  # tree order, each case once
    branches = []
    for case in fired:
        info = CASES[case]
        branches.append({
            "asset": info["asset"],
            "case": case,
            "label": info["label"],
            "risk": info["risk"],
            "reasons": reasons[case],
            "controls": controls_for_case(case),
        })

    seen = set()
    controls = []
    for br in branches:
        for cid in br["controls"]:
            if cid in seen:
                continue
            seen.add(cid)
            ctl = CONTROLS[cid]
            controls.append({
                "id": cid,
                "name": ctl["name"],
                "asset": ctl["asset"],
                "case": ctl["case"],
                "links": [link["path"] for link in ctl["repo_links"]],
            })

    reading_list = []
    for ctl in controls:
        for path in ctl["links"]:
            if path not in reading_list:
                reading_list.append(path)

    warnings = []
    fired_assets = {CASES[c]["asset"] for c in fired}
    for asset in ASSETS:
        if asset in fired_assets and asset not in declared:
            cases = ", ".join(c for c in fired if CASES[c]["asset"] == asset)
            warnings.append(f"{asset} not in assets, but {cases} fired: add {asset} to the description")
    for asset in declared:
        if asset not in fired_assets:
            opts = " or ".join(c["id"] for c in ASSET_INFO[asset]["cases"])
            hint = f"; {DATA_HINT}" if asset == "DATA" else ""
            warnings.append(f"{asset} declared but no case fired: answer '{ASSET_INFO[asset]['question']}' "
                            f"({opts}){hint}")
    if fired and "MODELS" not in fired_assets:
        warnings.append("no MODELS case fired: who runs the model? set vendor_model or self_hosted")

    return {
        "system": system["id"],
        "name": system["name"],
        "branches": branches,
        "controls": controls,
        "reading_list": reading_list,
        "warnings": warnings,
    }


def applicable_control_ids(system):
    return [c["id"] for c in pick(system)["controls"]]


def render(result, links=False):
    """Deterministic text report. links=True also prints the first 'learn' link per control."""
    lines = [f"== {result['name']} ({result['system']}) ==",
             f"branches hit: {len(result['branches'])} of {len(FLAGS)}"]
    for br in result["branches"]:
        lines.append(f"  {br['asset']:<7}{br['case']:<19}{br['label']} -> {br['risk']}")
        for why in br["reasons"]:
            lines.append(f"      why: {why}")
        names = ", ".join(f"{cid} {CONTROLS[cid]['name']}" for cid in br["controls"])
        lines.append(f"      start with: {names}")
    pages = {p.partition("#")[0] for p in result["reading_list"]}
    lines.append(f"starter controls: {len(result['controls'])} (deduplicated) | "
                 f"reading list: {len(result['reading_list'])} links on {len(pages)} pages")
    if links:
        for ctl in result["controls"]:
            lines.append(f"  {ctl['id']:<12}{ctl['links'][0]}")
    lines.append(f"warnings ({len(result['warnings'])}):")
    for w in result["warnings"] or ["none"]:
        lines.append(f"  - {w}")
    return "\n".join(lines)


def to_json(result):
    return json.dumps(result, indent=2, sort_keys=True)


def load_system(name_or_path):
    path = Path(name_or_path)
    if not path.suffix:
        path = FIXTURES / "systems" / f"{name_or_path}.json"
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def list_systems():
    return sorted(p.stem for p in (FIXTURES / "systems").glob("*.json"))


if __name__ == "__main__":
    args = sys.argv[1:]
    as_json = "--json" in args
    with_links = "--links" in args
    names = [a for a in args if not a.startswith("--")] or list_systems()
    for n in names:
        res = pick(load_system(n))
        print(to_json(res) if as_json else render(res, links=with_links))
        print()
