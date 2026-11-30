"""Agent controls and audit evidence: register checks, evidence collector, evidence pack, gap report.

Inputs (all FAKE):
    fixtures/agent_register.json          six agents: owner, purpose, autonomy, tools, data, identity, model, MCP
    fixtures/agent_control_library.json   ten agent controls with objective, test, evidence, frequency,
                                          owner role and mappings (ISO/IEC 42001, ISO/IEC 27090, NIST AI RMF,
                                          EU AI Act, guardrail rule IDs)
    fixtures/agent_evidence/index.json    which evidence file proves which control for which agents,
                                          when it was collected, by what, and its SHA-256

What it checks, per agent and control:
    register (design)   REG-01 no owner · REG-02 no purpose · REG-03 shared or human identity ·
                        REG-04 autonomy under-declared (high-impact write tool at level 1) ·
                        REG-05 MCP server not version-pinned · REG-06 memory without a retention limit
    evidence            OK · MISSING · FILE_MISSING · STALE · TAMPERED · MANUAL_ONLY · SAMPLE_TOO_SMALL

Control rating: EFFECTIVE (design and operating evidence OK) · DESIGN_ONLY (designed, but the records
that prove it runs are missing or bad) · NOT_EFFECTIVE (the design itself fails) · N/A.

Switchable layers, to prove what each one catches: check_freshness, check_integrity,
require_automation, check_samples.

    python 07-ai-governance/lab/agent_controls.py                    # matrix + gap report
    python 07-ai-governance/lab/agent_controls.py --agent AG-05      # every finding for one agent
    python 07-ai-governance/lab/agent_controls.py --out <folder>     # also write the evidence pack
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

LAB = Path(__file__).resolve().parent
FIX = LAB / "fixtures"
CATALOG = LAB.parents[1] / "guardrails" / "rules" / "catalog.json"
AS_OF = date(2026, 11, 15)
FRAMEWORKS = ["eu_ai_act", "iso_42001", "iso_27090", "nist_ai_rmf"]
FRAMEWORK_NAMES = {
    "eu_ai_act": "EU AI Act (Regulation (EU) 2024/1689)",
    "iso_42001": "ISO/IEC 42001:2023 Annex A",
    "iso_27090": "ISO/IEC 27090 (guidance; themes, clause numbers provisional)",
    "nist_ai_rmf": "NIST AI RMF 1.0",
}
RETENTION_DAYS = 6 * 365  # how long the pack is kept; set yours from law and contracts


# --------------------------------------------------------------------------- loading and hashing
def load_json(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha256_normalized(path: str | Path) -> str:
    """SHA-256 of the file with CRLF -> LF, so a checkout on another OS is not 'tampering'."""
    return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def catalog_ids(path: str | Path = CATALOG) -> set[str]:
    return {r["id"] for r in load_json(path)["rules"]}


def validate_library(library: dict, known_guardrails: set[str]) -> list[str]:
    """Problems with the control library itself (run in CI before anyone trusts the report)."""
    problems = []
    conditions = set(library["conditions"])
    for c in library["controls"]:
        for key in ("objective", "test_procedure", "frequency", "owner_role", "evidence"):
            if not c.get(key):
                problems.append(f"{c['id']}: missing {key}")
        if not any(c["mappings"].get(fw) for fw in FRAMEWORKS):
            problems.append(f"{c['id']}: maps to no framework")
        for gid in c["mappings"].get("guardrails", []):
            if gid not in known_guardrails:
                problems.append(f"{c['id']}: unknown guardrail rule {gid}")
        for ev in c["evidence"]:
            for cond in list(ev.get("when", {})) + list(c.get("applies_when", {})):
                if cond not in conditions:
                    problems.append(f"{c['id']}: unknown condition {cond}")
            if ev["kind"] not in ("design", "operating"):
                problems.append(f"{c['id']}: evidence kind must be design or operating")
    return problems


# --------------------------------------------------------------------------- register checks
def effective_autonomy(agent: dict) -> int:
    """Declared autonomy, raised to 2 if a high-impact write tool exists at level 1.

    The tools decide what an agent can do, not the label (same idea as tier gaming in Lesson 01).
    """
    declared = agent.get("autonomy", 1)
    if declared < 2 and any(t["effect"] == "write" and t["impact"] == "high" for t in agent.get("tools", [])):
        return 2
    return declared


@dataclass
class Finding:
    code: str
    control_id: str
    message: str


def register_findings(agent: dict) -> list[Finding]:
    out = []
    if not agent.get("owner"):
        out.append(Finding("REG-01", "AC-01", "no accountable owner"))
    if not agent.get("purpose"):
        out.append(Finding("REG-02", "AC-01", "no documented purpose"))
    if agent.get("identity", {}).get("type") != "workload":
        out.append(Finding("REG-03", "AC-02", f"runs as a {agent.get('identity', {}).get('type', 'missing')} identity, "
                                              "not its own workload identity"))
    if effective_autonomy(agent) > agent.get("autonomy", 1):
        tools = [t["name"] for t in agent["tools"] if t["effect"] == "write" and t["impact"] == "high"]
        out.append(Finding("REG-04", "AC-04", f"declared autonomy {agent['autonomy']} but has high-impact "
                                              f"write tool(s) {', '.join(tools)}"))
    for s in agent.get("mcp_servers", []):
        if s.get("version") in (None, "", "latest"):
            out.append(Finding("REG-05", "AC-10", f"MCP server {s['name']} is not version-pinned"))
    mem = agent.get("memory", {})
    if mem.get("enabled") and not mem.get("retention_days"):
        out.append(Finding("REG-06", "AC-05", "memory enabled with no retention limit"))
    return out


def condition_holds(cond: dict, agent: dict) -> bool:
    level = effective_autonomy(agent)
    checks = {
        "autonomy_min": lambda v: level >= v,
        "autonomy_eq": lambda v: level == v,
        "memory": lambda v: bool(agent.get("memory", {}).get("enabled")) == v,
        "mcp": lambda v: bool(agent.get("mcp_servers")) == v,
        "vendor_model": lambda v: bool(agent.get("model", {}).get("vendor")) == v,
        "high_risk": lambda v: bool(agent.get("eu_ai_act_high_risk")) == v,
    }
    return all(checks[k](v) for k, v in cond.items())


# --------------------------------------------------------------------------- evidence collector
@dataclass
class EvidenceCheck:
    control_id: str
    type: str
    kind: str
    status: str
    detail: str
    evidence_id: str | None = None


@dataclass
class ControlResult:
    agent_id: str
    control_id: str
    rating: str  # EFFECTIVE | DESIGN_ONLY | NOT_EFFECTIVE | N/A
    checks: list[EvidenceCheck] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        return ([f"{f.code} {f.message}" for f in self.findings]
                + [f"{c.status} {c.type}" + (f" ({c.detail})" if c.detail else "")
                   for c in self.checks if c.status != "OK"])


class EvidenceCollector:
    def __init__(self, library: dict, evidence_dir: str | Path, as_of: date = AS_OF, *,
                 check_freshness: bool = True, check_integrity: bool = True,
                 require_automation: bool = True, check_samples: bool = True):
        self.library = library
        self.dir = Path(evidence_dir)
        self.index = load_json(self.dir / "index.json")["items"]
        self.as_of = as_of
        self.check_freshness = check_freshness
        self.check_integrity = check_integrity
        self.require_automation = require_automation
        self.check_samples = check_samples
        self.automated = set(library["collectors"]["automated"])
        self.sample_sizes = {k: v for k, v in library["sample_sizes"].items() if not k.startswith("_")}

    def _items(self, agent_id: str, control_id: str, etype: str) -> list[dict]:
        return [i for i in self.index
                if i["control_id"] == control_id and i["type"] == etype and agent_id in i["agents"]]

    def check_item(self, req: dict, item: dict) -> tuple[str, str]:
        path = self.dir / item["file"]
        if not path.is_file():
            return "FILE_MISSING", f"{item['evidence_id']} points to {item['file']}, which is not there"
        if self.check_integrity and sha256_normalized(path) != item["sha256"]:
            return "TAMPERED", f"{item['evidence_id']} {item['file']} changed after it was indexed"
        age = (self.as_of - date.fromisoformat(item["collected"])).days
        if self.check_freshness and age > req["max_age_days"]:
            return "STALE", f"{item['evidence_id']} is {age} days old, limit {req['max_age_days']}"
        if self.require_automation and req["automated"] and item["collector"] not in self.automated:
            return "MANUAL_ONLY", f"{item['evidence_id']} uploaded by a {item['collector']}; needs a system export"
        occurrence = req.get("occurrence")
        if self.check_samples and occurrence:
            needed = min(item.get("population", 0), self.sample_sizes[occurrence])
            if item.get("sample_size", 0) < needed:
                return "SAMPLE_TOO_SMALL", (f"{item['evidence_id']} sampled {item.get('sample_size', 0)} of "
                                            f"{item.get('population', 0)}, need {needed}")
        return "OK", ""

    def check_requirement(self, agent: dict, control: dict, req: dict) -> EvidenceCheck:
        items = sorted(self._items(agent["id"], control["id"], req["type"]),
                       key=lambda i: i["collected"], reverse=True)
        if not items:
            return EvidenceCheck(control["id"], req["type"], req["kind"], "MISSING", "no evidence indexed for this agent")
        # the newest item decides: an old good file does not rescue a new bad one, and the reverse
        status, detail = self.check_item(req, items[0])
        return EvidenceCheck(control["id"], req["type"], req["kind"], status, detail, items[0]["evidence_id"])

    def assess(self, agent: dict) -> list[ControlResult]:
        reg = register_findings(agent)
        out = []
        for control in self.library["controls"]:
            if not condition_holds(control.get("applies_when", {}), agent):
                out.append(ControlResult(agent["id"], control["id"], "N/A"))
                continue
            checks = [self.check_requirement(agent, control, req) for req in control["evidence"]
                      if condition_holds(req.get("when", {}), agent)]
            findings = [f for f in reg if f.control_id == control["id"]]
            design_ok = not findings and all(c.status == "OK" for c in checks if c.kind == "design")
            operating_ok = all(c.status == "OK" for c in checks if c.kind == "operating")
            rating = ("EFFECTIVE" if design_ok and operating_ok else
                      "DESIGN_ONLY" if design_ok else "NOT_EFFECTIVE")
            out.append(ControlResult(agent["id"], control["id"], rating, checks, findings))
        return out

    def assess_all(self, register: dict) -> dict[str, list[ControlResult]]:
        return {a["id"]: self.assess(a) for a in register["agents"]}


# --------------------------------------------------------------------------- gap report
def gap_report(library: dict, results: dict[str, list[ControlResult]]) -> dict:
    """framework -> reference -> agent -> {'status': PASS|FAIL, 'controls': [...], 'reasons': [...]}.

    A reference passes for an agent when every applicable control mapped to it is EFFECTIVE.
    """
    controls = {c["id"]: c for c in library["controls"]}
    report: dict = {fw: defaultdict(dict) for fw in FRAMEWORKS}
    for agent_id, rows in results.items():
        for row in rows:
            if row.rating == "N/A":
                continue
            for fw in FRAMEWORKS:
                for ref in controls[row.control_id]["mappings"].get(fw, []):
                    cell = report[fw][ref].setdefault(agent_id, {"status": "PASS", "controls": [], "reasons": []})
                    cell["controls"].append(row.control_id)
                    if row.rating != "EFFECTIVE":
                        cell["status"] = "FAIL"
                        cell["reasons"] += [f"{row.control_id} {r}" for r in row.reasons] or [f"{row.control_id} {row.rating}"]
    return {fw: dict(sorted(refs.items(), key=lambda kv: _ref_key(kv[0]))) for fw, refs in report.items()}


def _ref_key(ref: str) -> tuple:
    parts = ref.replace("Art ", "").replace("A.", "").split()[0].split(".")
    return tuple(int(p) if p.isdigit() else 0 for p in parts) + (ref,)


def framework_summary(report: dict) -> dict[str, tuple[int, int]]:
    """framework -> (failing agent-reference cells, total cells)."""
    out = {}
    for fw, refs in report.items():
        cells = [cell for agents in refs.values() for cell in agents.values()]
        out[fw] = (sum(c["status"] == "FAIL" for c in cells), len(cells))
    return out


# --------------------------------------------------------------------------- evidence pack
def build_pack(register: dict, library: dict, collector: EvidenceCollector,
               results: dict[str, list[ControlResult]], out_dir: str | Path) -> Path:
    """Write an audit-ready pack: evidence-pack.md, evidence-index.json, gap-report.json,
    files/ (copies of the evidence that exists) and manifest.sha256 over everything."""
    out = Path(out_dir)
    (out / "files").mkdir(parents=True, exist_ok=True)
    report = gap_report(library, results)
    status_by_item: dict[str, dict[str, str]] = defaultdict(dict)
    for agent_id, rows in results.items():
        for row in rows:
            for c in row.checks:
                if c.evidence_id:
                    status_by_item[c.evidence_id][agent_id] = c.status

    index = []
    for item in collector.index:
        src = collector.dir / item["file"]
        copied = src.is_file()
        if copied:
            shutil.copyfile(src, out / "files" / item["file"])
        collected = date.fromisoformat(item["collected"])
        index.append({
            "evidence_id": item["evidence_id"], "control_id": item["control_id"], "type": item["type"],
            "agents": item["agents"], "source_collector": item["collector"], "collected": item["collected"],
            "indexed_sha256": item["sha256"], "file": f"files/{item['file']}" if copied else None,
            "status_by_agent": status_by_item.get(item["evidence_id"], {}),
            "retain_until": (collected + timedelta(days=RETENTION_DAYS)).isoformat(),
        })
    (out / "evidence-index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    (out / "gap-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "evidence-pack.md").write_text(render_pack_markdown(register, library, results, report, collector.as_of),
                                          encoding="utf-8")
    lines = []
    for path in sorted(p for p in out.rglob("*") if p.is_file() and p.name != "manifest.sha256"):
        lines.append(f"{sha256_normalized(path)}  {path.relative_to(out).as_posix()}")
    (out / "manifest.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def render_pack_markdown(register: dict, library: dict, results: dict[str, list[ControlResult]],
                         report: dict, as_of: date) -> str:
    controls = {c["id"]: c for c in library["controls"]}
    agents = {a["id"]: a for a in register["agents"]}
    md = [f"# Agent controls evidence pack (FAKE, as of {as_of})", "",
          "## 1. Scope and owners", "",
          "| Agent | Name | Owner | Declared / effective autonomy | Tier | EU AI Act high-risk |",
          "|---|---|---|---|---|---|"]
    for a in register["agents"]:
        md.append(f"| {a['id']} | {a['name']} | {a['owner'] or '**none**'} | {a['autonomy']} / {effective_autonomy(a)} "
                  f"| {a['tier']} | {'yes' if a['eu_ai_act_high_risk'] else 'no'} |")
    md += ["", "## 2. Control results", "", "| Agent | " + " | ".join(controls) + " |",
           "|---|" + "---|" * len(controls)]
    short = {"EFFECTIVE": "OK", "DESIGN_ONLY": "design only", "NOT_EFFECTIVE": "FAIL", "N/A": "n/a"}
    for agent_id, rows in results.items():
        md.append(f"| {agent_id} | " + " | ".join(short[r.rating] for r in rows) + " |")
    md += ["", "## 3. Gap report by framework", ""]
    for fw, (bad, total) in framework_summary(report).items():
        md.append(f"- **{FRAMEWORK_NAMES[fw]}:** {bad} of {total} agent-reference checks fail")
    for fw in FRAMEWORKS:
        md += ["", f"### {FRAMEWORK_NAMES[fw]}", "", "| Reference | Failing agents |", "|---|---|"]
        for ref, cells in report[fw].items():
            failing = [a for a, c in cells.items() if c["status"] == "FAIL"]
            md.append(f"| {ref} | {', '.join(failing) or 'none'} |")
    md += ["", "## 4. Exceptions, gaps and limitations", "",
           "Every gap is named here; nothing is left out silently.", ""]
    for agent_id, rows in results.items():
        for r in rows:
            for reason in r.reasons:
                md.append(f"- {agent_id} {r.control_id} ({controls[r.control_id]['area']}): {reason}")
    md += ["", "Limitations: evidence was checked for presence, freshness, integrity, automation and sample size.",
           "The pack does not re-perform the tests; an auditor should re-run at least the tool-denial suite and "
           "rebuild a sample of traces.", "",
           "## 5. Integrity", "", "`manifest.sha256` lists the SHA-256 of every file in this pack "
           "(CRLF normalised to LF). The control owner signs the manifest, not the individual files.", ""]
    return "\n".join(md)


# --------------------------------------------------------------------------- CLI
def load_all(as_of: date = AS_OF, **switches):
    register = load_json(FIX / "agent_register.json")
    library = load_json(FIX / "agent_control_library.json")
    collector = EvidenceCollector(library, FIX / "agent_evidence", as_of, **switches)
    return register, library, collector, collector.assess_all(register)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--agent", help="print every finding for one agent")
    p.add_argument("--out", help="write the evidence pack to this folder")
    p.add_argument("--no-integrity", action="store_true")
    p.add_argument("--no-freshness", action="store_true")
    p.add_argument("--no-automation", action="store_true")
    p.add_argument("--no-samples", action="store_true")
    args = p.parse_args()
    register, library, collector, results = load_all(
        check_integrity=not args.no_integrity, check_freshness=not args.no_freshness,
        require_automation=not args.no_automation, check_samples=not args.no_samples)
    problems = validate_library(library, catalog_ids())
    print(f"As of {AS_OF}. Library {library['version']}: {len(library['controls'])} controls, "
          f"{len(problems)} library problem(s). Register: {len(register['agents'])} agents. FAKE data.")
    for prob in problems:
        print("  LIBRARY", prob)
    short = {"EFFECTIVE": "OK", "DESIGN_ONLY": "DES", "NOT_EFFECTIVE": "FAIL", "N/A": "-"}
    ids = [c["id"] for c in library["controls"]]
    print(f"\n{'agent':6} {'aut':>3} " + " ".join(f"{i:>5}" for i in ids))
    for a in register["agents"]:
        rows = results[a["id"]]
        aut = f"{a['autonomy']}" + (f">{effective_autonomy(a)}" if effective_autonomy(a) != a["autonomy"] else "")
        print(f"{a['id']:6} {aut:>3} " + " ".join(f"{short[r.rating]:>5}" for r in rows))
    print("OK = effective, DES = design only (operating evidence bad), FAIL = design fails, - = not applicable")

    report = gap_report(library, results)
    print("\nGap report (agent x reference checks that fail):")
    for fw, (bad, total) in framework_summary(report).items():
        print(f"  {fw:12} {bad:>3} / {total:<3} {FRAMEWORK_NAMES[fw]}")
    high_risk = {a["id"] for a in register["agents"] if a["eu_ai_act_high_risk"]}
    print("EU AI Act references with failing agents (* = high-risk use, so a legal duty; others: reference only):")
    for ref, cells in report["eu_ai_act"].items():
        failing = [ag + ("*" if ag in high_risk else "") for ag, c in cells.items() if c["status"] == "FAIL"]
        if failing:
            print(f"  {ref:7} {', '.join(failing)}")

    for a in (a for a in register["agents"] if a["id"] == args.agent):
        print(f"\n{a['id']} {a['name']} (owner: {a['owner'] or 'NONE'})")
        for r in results[a["id"]]:
            if r.rating in ("EFFECTIVE", "N/A"):
                continue
            print(f"  {r.control_id} {r.rating}")
            for reason in r.reasons:
                print(f"      {reason}")

    if args.out:
        out = build_pack(register, library, collector, results, args.out)
        print(f"\nEvidence pack written to {out}")


if __name__ == "__main__":
    main()
