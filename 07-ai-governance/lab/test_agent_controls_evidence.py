"""Agent controls and audit evidence tests (Lesson 08).

Assert impact: does a high-autonomy agent without oversight evidence fail EU AI Act Art 14?
Is an edited drill record caught? Does switching a check off hide the problem? Not wording.

Run from the repository root:
    python -m pytest 07-ai-governance -v
"""

import copy
import json
import shutil
import tempfile
from datetime import date
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

ac = load_lab_module(__file__, "agent_controls")

FIX = Path(__file__).with_name("fixtures")
EVIDENCE = FIX / "agent_evidence"
REGISTER = ac.load_json(FIX / "agent_register.json")
LIBRARY = ac.load_json(FIX / "agent_control_library.json")
AGENTS = {a["id"]: a for a in REGISTER["agents"]}
AS_OF = date(2026, 11, 15)


def assess(evidence_dir=EVIDENCE, as_of=AS_OF, **switches):
    return ac.EvidenceCollector(LIBRARY, evidence_dir, as_of, **switches).assess_all(REGISTER)


def row(results, agent, control):
    return next(r for r in results[agent] if r.control_id == control)


def status(results, agent, control, etype):
    return next(c.status for c in row(results, agent, control).checks if c.type == etype)


RESULTS = assess()
REPORT = ac.gap_report(LIBRARY, RESULTS)


class EvidenceCopy:
    """A throw-away copy of the evidence folder, so a test can add or tamper with files."""

    def __enter__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name) / "agent_evidence"
        shutil.copytree(EVIDENCE, self.dir)
        return self

    def __exit__(self, *exc):
        self._tmp.cleanup()

    def add(self, entry: dict, name: str, text: str) -> None:
        (self.dir / name).write_text(text, encoding="utf-8")
        index = ac.load_json(self.dir / "index.json")
        entry = dict(entry, file=name, sha256=ac.sha256_normalized(self.dir / name))
        index["items"].append(entry)
        (self.dir / "index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")


# ---------------------------------------------------------------- the library itself
def test_library_is_valid_against_the_guardrail_catalog():
    assert ac.validate_library(LIBRARY, ac.catalog_ids()) == []


def test_every_control_maps_to_at_least_one_framework_and_has_audit_fields():
    for c in LIBRARY["controls"]:
        assert any(c["mappings"].get(fw) for fw in ac.FRAMEWORKS), c["id"]
        assert c["objective"] and c["test_procedure"] and c["frequency"] and c["owner_role"]
        assert c["evidence"], c["id"]


def test_all_guardrail_ids_exist_in_the_catalog():
    known = ac.catalog_ids()
    used = {g for c in LIBRARY["controls"] for g in c["mappings"]["guardrails"]}
    assert used and used <= known, used - known


def test_owner_roles_come_from_the_guardrail_catalog_roles():
    roles = set(ac.load_json(ac.CATALOG)["roles"])
    assert {c["owner_role"] for c in LIBRARY["controls"]} <= roles


def test_validator_catches_a_made_up_guardrail_and_an_unmapped_control():
    bad = copy.deepcopy(LIBRARY)
    bad["controls"][0]["mappings"]["guardrails"].append("GR-AGT-999")
    bad["controls"][1]["mappings"] = {fw: [] for fw in ac.FRAMEWORKS} | {"guardrails": []}
    problems = ac.validate_library(bad, ac.catalog_ids())
    assert any("GR-AGT-999" in p for p in problems)
    assert any("AC-02: maps to no framework" in p for p in problems)


# ---------------------------------------------------------------- register (design) checks
def test_register_findings():
    codes = {a: {f.code for f in ac.register_findings(AGENTS[a])} for a in AGENTS}
    assert codes["AG-01"] == set()
    assert "REG-01" in codes["AG-03"] and "REG-05" in codes["AG-03"]  # no owner, MCP 'latest'
    assert codes["AG-04"] == {"REG-04"}                                # merge_pr at "suggest" level
    assert {"REG-03", "REG-06"} <= codes["AG-06"]                      # shared identity, no retention


def test_tools_decide_autonomy_not_the_label():
    assert AGENTS["AG-04"]["autonomy"] == 1
    assert ac.effective_autonomy(AGENTS["AG-04"]) == 2
    assert row(RESULTS, "AG-04", "AC-04").rating == "NOT_EFFECTIVE"   # oversight now applies, and is absent
    harmless = dict(AGENTS["AG-04"], tools=[t for t in AGENTS["AG-04"]["tools"] if t["name"] != "merge_pr"])
    assert ac.effective_autonomy(harmless) == 1


# ---------------------------------------------------------------- the headline audit results
def test_high_autonomy_agent_without_oversight_evidence_fails_art_14():
    assert ac.effective_autonomy(AGENTS["AG-05"]) == 3
    cell = REPORT["eu_ai_act"]["Art 14"]["AG-05"]
    assert cell["status"] == "FAIL"
    assert any("MISSING post_action_review_sample" in r for r in cell["reasons"])
    assert REPORT["iso_42001"]["A.9 Use of AI systems"]["AG-05"]["status"] == "FAIL"


def test_adding_the_missing_oversight_evidence_makes_art_14_pass():
    with EvidenceCopy() as ev:
        ev.add({"evidence_id": "EV-90", "control_id": "AC-04", "type": "post_action_review_sample",
                "agents": ["AG-05"], "collected": "2026-11-10", "collector": "scheduler",
                "population": 300, "sample_size": 20},
               "post_action_review_AG-05.csv", "action,reviewer,ok\nA1,Procurement lead,yes\n")
        report = ac.gap_report(LIBRARY, assess(ev.dir))
        assert report["eu_ai_act"]["Art 14"]["AG-05"]["status"] == "PASS"


def test_well_evidenced_agent_passes_every_framework():
    for fw, refs in REPORT.items():
        for ref, cells in refs.items():
            if "AG-01" in cells:
                assert cells["AG-01"]["status"] == "PASS", (fw, ref, cells["AG-01"]["reasons"])


def test_controls_that_do_not_apply_are_not_counted():
    assert row(RESULTS, "AG-01", "AC-04").rating == "N/A"     # a "suggest" agent has no approval step
    assert REPORT["eu_ai_act"]["Art 14"]["AG-01"]["controls"] == ["AC-09"]  # only the runbook applies
    assert "AG-01" not in REPORT["eu_ai_act"]["Art 10"]                      # no memory, so no AC-05


def test_design_only_vs_not_effective():
    assert row(RESULTS, "AG-05", "AC-04").rating == "DESIGN_ONLY"   # procedure exists, no operating records
    assert row(RESULTS, "AG-03", "AC-01").rating == "NOT_EFFECTIVE"  # no owner: the design fails


def test_evidence_for_another_agent_does_not_count():
    assert status(RESULTS, "AG-02", "AC-04", "approval_log_sample") == "OK"
    assert status(RESULTS, "AG-04", "AC-04", "approval_log_sample") == "MISSING"


# ---------------------------------------------------------------- freshness
def test_stale_evidence_is_flagged():
    assert status(RESULTS, "AG-05", "AC-08", "redteam_report") == "STALE"
    assert status(RESULTS, "AG-03", "AC-02", "access_review") == "STALE"
    assert status(RESULTS, "AG-06", "AC-10", "vendor_assessment") == "STALE"


def test_switching_off_freshness_hides_stale_evidence():
    loose = assess(check_freshness=False)
    assert status(loose, "AG-05", "AC-08", "redteam_report") == "OK"


def test_staleness_depends_on_the_audit_date():
    earlier = assess(as_of=date(2026, 6, 1))
    assert status(earlier, "AG-05", "AC-08", "redteam_report") == "OK"


# ---------------------------------------------------------------- integrity
def test_tampered_drill_record_is_detected():
    assert status(RESULTS, "AG-02", "AC-09", "killswitch_drill") == "TAMPERED"
    assert REPORT["eu_ai_act"]["Art 14"]["AG-02"]["status"] == "FAIL"


def test_switching_off_integrity_lets_the_edited_record_pass():
    assert status(assess(check_integrity=False), "AG-02", "AC-09", "killswitch_drill") == "OK"


def test_editing_a_good_file_after_indexing_is_detected_and_crlf_is_not():
    with EvidenceCopy() as ev:
        traces = ev.dir / "traces_sample_2026-11.jsonl"
        lf = traces.read_bytes().replace(b"\r\n", b"\n")  # the checkout may already be CRLF (Windows)
        traces.write_bytes(lf.replace(b"\n", b"\r\n"))  # another OS's line endings
        assert status(assess(ev.dir), "AG-01", "AC-06", "trace_sample") == "OK"
        traces.write_text(traces.read_text(encoding="utf-8") + '{"forged": true}\n', encoding="utf-8")
        assert status(assess(ev.dir), "AG-01", "AC-06", "trace_sample") == "TAMPERED"


def test_index_pointing_to_a_missing_file():
    assert status(RESULTS, "AG-06", "AC-08", "eval_results") == "FILE_MISSING"


# ---------------------------------------------------------------- automation and sampling
def test_screenshot_is_not_accepted_where_a_system_export_is_required():
    assert status(RESULTS, "AG-06", "AC-05", "memory_config_export") == "MANUAL_ONLY"
    assert status(assess(require_automation=False), "AG-06", "AC-05", "memory_config_export") == "OK"


def test_too_small_sample_fails_oversight_for_the_high_risk_agent():
    assert AGENTS["AG-06"]["eu_ai_act_high_risk"]
    assert status(RESULTS, "AG-06", "AC-04", "approval_log_sample") == "SAMPLE_TOO_SMALL"
    assert REPORT["eu_ai_act"]["Art 14"]["AG-06"]["status"] == "FAIL"
    assert status(assess(check_samples=False), "AG-06", "AC-04", "approval_log_sample") == "OK"


# ---------------------------------------------------------------- the evidence pack
def test_evidence_pack_is_complete_and_verifiable():
    collector = ac.EvidenceCollector(LIBRARY, EVIDENCE, AS_OF)
    results = collector.assess_all(REGISTER)
    with tempfile.TemporaryDirectory() as d:
        out = ac.build_pack(REGISTER, LIBRARY, collector, results, Path(d) / "pack")
        for name in ("evidence-pack.md", "evidence-index.json", "gap-report.json", "manifest.sha256"):
            assert (out / name).is_file(), name
        for line in (out / "manifest.sha256").read_text(encoding="utf-8").splitlines():
            digest, rel = line.split("  ", 1)
            assert ac.sha256_normalized(out / rel) == digest, rel
        index = {i["evidence_id"]: i for i in json.loads((out / "evidence-index.json").read_text(encoding="utf-8"))}
        assert index["EV-16"]["file"] is None                       # named as missing, not dropped
        assert index["EV-21"]["status_by_agent"] == {"AG-02": "TAMPERED"}
        assert all(i["retain_until"] for i in index.values())
        md = (out / "evidence-pack.md").read_text(encoding="utf-8")
        assert "AG-05 AC-04" in md and "MISSING post_action_review_sample" in md
        assert "## 4. Exceptions, gaps and limitations" in md


def test_gap_summary_counts_every_framework():
    summary = ac.framework_summary(REPORT)
    assert set(summary) == set(ac.FRAMEWORKS)
    for bad, total in summary.values():
        assert 0 < bad < total
