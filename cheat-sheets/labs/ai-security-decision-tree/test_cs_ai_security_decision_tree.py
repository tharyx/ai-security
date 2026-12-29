"""Tests: the AI security decision tree picker and the evidence-capped maturity scorecard."""

import copy
import datetime as dt
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

tree = load_lab_module(__file__, "tree")
sc = load_lab_module(__file__, "scorecard")

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
TODAY = dt.date(2026, 12, 29)


def system(**flags):
    assets = sorted({tree.CASES[f]["asset"] for f, v in flags.items() if v})
    return {"id": "fake-sys", "name": "FAKE system", "assets": assets, "flags": flags}


def design(claims, system_id="fake-sys"):
    return {"id": "fake-design", "system": system_id, "claims": claims}


def ev(kind, days_ago=None, result=None, ref=None):
    item = {"kind": kind, "ref": ref or f"FAKE {kind}"}
    if days_ago is not None:
        item["date"] = (TODAY - dt.timedelta(days=days_ago)).isoformat()
    if result is not None:
        item["result"] = result
    return item


def full_level3(days_ago=10):
    return {"claimed_level": 3, "evidence": [ev("doc"), ev("config"), ev("monitoring", days_ago),
                                              ev("test_record", days_ago, "pass")]}


# ---------------------------------------------------------------- the catalog


def test_catalog_has_4_assets_8_cases_24_controls_3_per_case():
    assert tree.ASSETS == ["DATA", "MODELS", "AGENTS", "USERS"]
    assert len(tree.CASES) == 8 and len(tree.CONTROLS) == 24
    for case in tree.CASES:
        assert len(tree.controls_for_case(case)) == 3, case
    assert set(tree.FLAGS) == {"staff_prompts", "rag", "vendor_model", "self_hosted",
                               "agent_reads", "agent_acts", "human_users", "machine_identities"}


def test_control_ids_follow_the_asset_and_every_field_is_filled():
    prefix = {"DATA": "DT-DATA-", "MODELS": "DT-MODEL-", "AGENTS": "DT-AGENT-", "USERS": "DT-USER-"}
    for cid, c in tree.CONTROLS.items():
        assert re.fullmatch(r"DT-(DATA|MODEL|AGENT|USER)-0[1-6]", cid)
        assert cid.startswith(prefix[c["asset"]])
        assert tree.CASES[c["case"]]["asset"] == c["asset"]
        assert c["risk"] == tree.CASES[c["case"]]["risk"]
        assert 3 <= len(c["name"]) <= 32, cid
        for key in ("description", "failure_prevented", "fake_version"):
            assert len(c[key]) > 20, (cid, key)
        assert set(c["evidence_examples"]) == {"written", "enforced", "monitored_tested"}
        assert c["repo_links"], cid


def test_owasp_and_asi_ids_are_well_formed():
    for cid, c in tree.CONTROLS.items():
        for item in c["owasp"]:
            assert re.fullmatch(r"LLM(0[1-9]|10):2025( \(verify\))?", item), (cid, item)
        for item in c["asi"]:
            assert re.fullmatch(r"ASI(0[1-9]|10)( \(verify\))?", item), (cid, item)


def _headings(md_text):
    """Heading lines outside fenced code blocks (line-based, as Markdown renderers do)."""
    fence = None  # (char, length) of the open fence
    for line in md_text.splitlines():
        m = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if m:
            run = m.group(1)
            if fence is None:
                fence = (run[0], len(run))
                continue
            if run[0] == fence[0] and len(run) >= fence[1] and not line.strip()[len(run):].strip():
                fence = None
                continue
        if fence is None:
            yield line


def _slugs(md_text):
    out, seen = set(), {}
    for line in _headings(md_text):
        m = re.match(r"^#{1,6}\s+(.*)", line)
        if not m:
            continue
        t = re.sub(r"<[^>]+>", "", m.group(1)).strip().lower()
        t = re.sub(r"[^\w\- ]", "", t).replace(" ", "-")
        n = seen.get(t, 0)
        seen[t] = n + 1
        out.add(t if n == 0 else f"{t}-{n}")
    return out


def test_every_repo_link_resolves_to_an_existing_file_and_anchor():
    problems = []
    for cid, c in tree.CONTROLS.items():
        for link in c["repo_links"]:
            path, _, anchor = link["path"].partition("#")
            target = REPO / path
            if not target.exists():
                problems.append(f"{cid}: missing {path}")
                continue
            if anchor and anchor not in _slugs(target.read_text(encoding="utf-8")):
                problems.append(f"{cid}: no anchor #{anchor} in {path}")
    assert problems == []


# ---------------------------------------------------------------- branch firing


@pytest.mark.parametrize("flag", sorted(tree.FLAGS))
def test_each_flag_fires_its_own_case_with_a_reason(flag):
    res = tree.pick(system(**{flag: True}))
    fired = [b["case"] for b in res["branches"]]
    assert flag in fired
    br = next(b for b in res["branches"] if b["case"] == flag)
    assert br["reasons"][0].startswith(f"{flag}=true: ")
    assert br["controls"] == tree.controls_for_case(flag)


def test_no_flags_means_no_branches_and_no_controls():
    res = tree.pick({"id": "x", "name": "FAKE empty", "assets": [], "flags": {}})
    assert res["branches"] == [] and res["controls"] == [] and res["warnings"] == []


def test_agent_acts_implies_reads_and_machine_identity():
    res = tree.pick(system(agent_acts=True, vendor_model=True))
    cases = [b["case"] for b in res["branches"]]
    assert cases == ["vendor_model", "agent_reads", "agent_acts", "machine_identities"]
    reads = next(b for b in res["branches"] if b["case"] == "agent_reads")
    assert reads["reasons"] == [r for r in reads["reasons"] if r.startswith("implied by agent_acts")]


def test_agent_reads_implies_machine_identity_but_not_acts():
    cases = [b["case"] for b in tree.pick(system(agent_reads=True))["branches"]]
    assert cases == ["agent_reads", "machine_identities"]


def test_a_rag_agent_hits_data_docs_agents_reads_and_users_agent():
    res = tree.pick(system(rag=True, agent_reads=True, vendor_model=True))
    assert {"rag", "agent_reads", "machine_identities"} <= {b["case"] for b in res["branches"]}


def test_branch_hit_twice_is_listed_once_with_both_reasons():
    res = tree.pick(system(agent_reads=True, agent_acts=True, machine_identities=True))
    cases = [b["case"] for b in res["branches"]]
    assert cases.count("agent_reads") == 1 and cases.count("machine_identities") == 1
    mi = next(b for b in res["branches"] if b["case"] == "machine_identities")
    assert len(mi["reasons"]) == 3
    assert mi["reasons"][0].startswith("machine_identities=true")


def test_controls_and_reading_list_are_deduplicated():
    res = tree.pick(system(**{f: True for f in tree.FLAGS}))
    ids = [c["id"] for c in res["controls"]]
    assert len(ids) == len(set(ids)) == 24
    assert len(res["reading_list"]) == len(set(res["reading_list"]))
    all_links = [l["path"] for c in tree.CONTROLS.values() for l in c["repo_links"]]
    assert len(all_links) > len(res["reading_list"])  # some pages teach several controls
    assert set(res["reading_list"]) == set(all_links)


def test_fixture_systems_hit_the_expected_branches():
    expect = {
        "orbit-hr-rag-bot": ["staff_prompts", "rag", "vendor_model", "agent_reads",
                             "human_users", "machine_identities"],
        "quill-coding-agent": ["staff_prompts", "vendor_model", "agent_reads", "agent_acts",
                               "human_users", "machine_identities"],
        "harbor-vendor-chatbot": ["staff_prompts", "vendor_model", "human_users"],
        "ledger-fraud-model": ["self_hosted", "machine_identities"],
    }
    assert tree.list_systems() == sorted(expect)
    for name, cases in expect.items():
        assert [b["case"] for b in tree.pick(tree.load_system(name))["branches"]] == cases, name


def test_flag_for_an_undeclared_asset_warns_but_still_fires():
    res = tree.pick(tree.load_system("harbor-vendor-chatbot"))
    assert "staff_prompts" in [b["case"] for b in res["branches"]]
    assert res["warnings"] == ["DATA not in assets, but staff_prompts fired: add DATA to the description"]


def test_declared_asset_with_no_case_warns_with_the_training_data_hint():
    res = tree.pick(tree.load_system("ledger-fraud-model"))
    assert len(res["warnings"]) == 1
    assert res["warnings"][0].startswith("DATA declared but no case fired")
    assert "dataset checks" in res["warnings"][0]


def test_ai_system_without_a_model_case_asks_who_runs_the_model():
    res = tree.pick(system(rag=True))
    assert any("who runs the model?" in w for w in res["warnings"])


@pytest.mark.parametrize("bad", [
    {"id": "x", "name": "n", "assets": ["DATABASE"], "flags": {}},
    {"id": "x", "name": "n", "assets": [], "flags": {"uses_rag": True}},
    {"id": "x", "name": "n", "assets": [], "flags": {"rag": "yes"}},
    {"name": "n", "assets": [], "flags": {}},
])
def test_invalid_system_descriptions_are_rejected(bad):
    with pytest.raises(ValueError):
        tree.pick(bad)


def test_tree_output_is_deterministic_text_and_json():
    s = tree.load_system("quill-coding-agent")
    a, b = tree.pick(s), tree.pick(copy.deepcopy(s))
    assert tree.render(a) == tree.render(b)
    assert tree.to_json(a) == tree.to_json(b)
    assert json.loads(tree.to_json(a))["system"] == "quill-coding-agent"


# ---------------------------------------------------------------- scorecard: the evidence rule


def test_claim_without_evidence_is_capped_at_1_and_listed():
    r = sc.score_control("DT-DATA-01", {"claimed_level": 3, "evidence": []}, TODAY)
    assert (r["claimed"], r["proven"], r["claimed_not_proven"]) == (3, 1, True)
    assert any("taken on trust" in n for n in r["notes"])


def test_level_2_needs_an_enforcement_artifact_not_a_document():
    doc_only = sc.score_control("DT-DATA-01", {"claimed_level": 2, "evidence": [ev("doc")]}, TODAY)
    assert doc_only["proven"] == 1
    for kind in ("config", "policy_as_code", "test_output"):
        r = sc.score_control("DT-DATA-01", {"claimed_level": 2, "evidence": [ev(kind)]}, TODAY)
        assert r["proven"] == 2 and not r["claimed_not_proven"], kind


def test_level_3_needs_fresh_monitoring_and_a_fresh_passing_test():
    assert sc.score_control("DT-DATA-01", full_level3(), TODAY)["proven"] == 3
    no_test = full_level3()
    no_test["evidence"] = [e for e in no_test["evidence"] if e["kind"] != "test_record"]
    assert sc.score_control("DT-DATA-01", no_test, TODAY)["proven"] == 2
    no_mon = full_level3()
    no_mon["evidence"] = [e for e in no_mon["evidence"] if e["kind"] != "monitoring"]
    assert sc.score_control("DT-DATA-01", no_mon, TODAY)["proven"] == 2


def test_monitoring_without_enforcement_does_not_reach_level_3():
    claim = {"claimed_level": 3, "evidence": [ev("doc"), ev("monitoring", 5), ev("test_record", 5, "pass")]}
    assert sc.score_control("DT-USER-06", claim, TODAY)["proven"] == 1


@pytest.mark.parametrize("days,level", [(0, 3), (90, 3), (91, 2), (400, 2)])
def test_staleness_boundary_is_90_days(days, level):
    assert sc.score_control("DT-DATA-04", full_level3(days), TODAY)["proven"] == level


def test_stale_record_is_named_with_its_age():
    r = sc.score_control("DT-DATA-04", full_level3(120), TODAY)
    assert any("stale: 120 days old" in n for n in r["notes"])
    assert r["next_step"].startswith("re-run the record that did not count")


def test_future_dated_and_failed_tests_do_not_count():
    future = full_level3()
    future["evidence"][3]["date"] = (TODAY + dt.timedelta(days=5)).isoformat()
    r = sc.score_control("DT-AGENT-02", future, TODAY)
    assert r["proven"] == 2 and any("after today" in n for n in r["notes"])
    failed = full_level3()
    failed["evidence"][3]["result"] = "fail"
    assert sc.score_control("DT-AGENT-02", failed, TODAY)["proven"] == 2


def test_evidence_never_raises_a_score_above_the_claim():
    claim = full_level3()
    claim["claimed_level"] = 1
    r = sc.score_control("DT-DATA-01", claim, TODAY)
    assert r["proven"] == 1 and not r["claimed_not_proven"]
    assert sc.score_control("DT-DATA-01", None, TODAY)["proven"] == 0


def test_next_step_follows_the_level_and_uses_the_control_examples():
    ex = tree.CONTROLS["DT-AGENT-06"]["evidence_examples"]
    assert sc.score_control("DT-AGENT-06", None, TODAY)["next_step"].endswith(ex["written"])
    one = sc.score_control("DT-AGENT-06", {"claimed_level": 1, "evidence": [ev("doc")]}, TODAY)
    assert one["next_step"].endswith(ex["enforced"])
    two = sc.score_control("DT-AGENT-06", {"claimed_level": 2, "evidence": [ev("config")]}, TODAY)
    assert two["next_step"].endswith(ex["monitored_tested"])
    three = sc.score_control("DT-AGENT-06", full_level3(30), TODAY)
    assert three["next_step"] == f"keep it at 3: re-test and review monitoring by {TODAY + dt.timedelta(days=60)}"


@pytest.mark.parametrize("claim", [
    {"claimed_level": 4, "evidence": []},
    {"claimed_level": True, "evidence": []},
    {"claimed_level": 2, "evidence": [{"kind": "screenshot", "ref": "x"}]},
    {"claimed_level": 2, "evidence": [{"kind": "config"}]},
    {"claimed_level": 3, "evidence": [{"kind": "monitoring", "ref": "x"}]},
    {"claimed_level": 3, "evidence": [{"kind": "monitoring", "ref": "x", "date": "29/12/2026"}]},
])
def test_malformed_claims_are_rejected(claim):
    with pytest.raises(ValueError):
        sc.score_control("DT-DATA-01", claim, TODAY)


# ---------------------------------------------------------------- scorecard: applicability and totals


def test_only_applicable_controls_are_scored_and_others_are_ignored():
    s = system(vendor_model=True)
    claims = {"DT-MODEL-01": full_level3(), "DT-MODEL-04": full_level3(), "DT-AGENT-06": full_level3()}
    rep = sc.score(design(claims), TODAY, system=s)
    assert [r["id"] for r in rep["controls"]] == ["DT-MODEL-01", "DT-MODEL-02", "DT-MODEL-03"]
    assert rep["not_applicable"] == ["DT-AGENT-06", "DT-MODEL-04"]
    assert rep["overall"]["proven_pct"] == 33  # 3 of 9 points; the ignored level-3 claims add nothing
    assert rep["assets"]["AGENTS"] == {"controls": 0, "claimed_pct": None, "proven_pct": None}


def test_unclaimed_applicable_controls_score_0_and_lead_the_gap_list():
    s = system(human_users=True)
    rep = sc.score(design({"DT-USER-01": {"claimed_level": 2, "evidence": [ev("config")]}}), TODAY, system=s)
    assert [(g["id"], g["proven"]) for g in rep["gaps"]] == [("DT-USER-02", 0), ("DT-USER-03", 0), ("DT-USER-01", 2)]


def test_gap_list_is_weakest_first_then_asset_order():
    rep = sc.score(sc.load_design("quill-agent-design"), TODAY)
    keys = [(g["proven"], tree.ASSETS.index(tree.CONTROLS[g["id"]]["asset"]), g["id"]) for g in rep["gaps"]]
    assert keys == sorted(keys)
    assert all(g["proven"] < 3 for g in rep["gaps"])
    assert [g["id"] for g in rep["gaps"][:2]] == ["DT-AGENT-02", "DT-USER-03"]


def test_self_assessed_3_everywhere_drops_sharply_with_honest_evidence():
    rep = sc.score(sc.load_design("orbit-hr-self-assessed"), TODAY)
    ov = rep["overall"]
    assert ov["controls"] == 18
    assert ov["claimed_pct"] == 100 and ov["proven_pct"] == 50
    assert ov["proven_levels"] == {"0": 0, "1": 12, "2": 3, "3": 3}
    assert len(rep["claimed_not_proven"]) == 15
    assert rep["not_applicable"] == ["DT-AGENT-04", "DT-AGENT-05", "DT-AGENT-06",
                                     "DT-MODEL-04", "DT-MODEL-05", "DT-MODEL-06"]
    by_id = {r["id"]: r["proven"] for r in rep["controls"]}
    assert {k for k, v in by_id.items() if v == 3} == {"DT-DATA-01", "DT-MODEL-03", "DT-USER-01"}
    assert rep["assets"]["AGENTS"]["proven_pct"] == 44


def test_the_same_design_judged_later_loses_its_level_3s():
    later = sc.score(sc.load_design("orbit-hr-self-assessed"), "2027-04-30")
    assert later["overall"]["proven_levels"]["3"] == 0
    assert later["overall"]["proven_pct"] < 50


def test_design_for_another_system_is_rejected():
    with pytest.raises(ValueError):
        sc.score(sc.load_design("quill-agent-design"), TODAY, system=tree.load_system("orbit-hr-rag-bot"))
    with pytest.raises(ValueError):
        sc.score(design({"DT-DATA-99": {"claimed_level": 1}}), TODAY, system=system(rag=True))


def test_scorecard_is_deterministic_and_writes_valid_json():
    d = sc.load_design("orbit-hr-self-assessed")
    a = sc.score(d, TODAY)
    b = sc.score(copy.deepcopy(d), TODAY.isoformat())
    assert sc.render(a) == sc.render(b) and sc.to_json(a) == sc.to_json(b)
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "report.json")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(sc.to_json(a))
        with open(out, encoding="utf-8") as fh:
            back = json.load(fh)
    assert back["overall"]["proven_pct"] == 50 and back["today"] == "2026-12-29"


def test_cli_requires_today_and_prints_the_report():
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert sc.main(["orbit-hr-self-assessed", "--today", "2026-12-29"]) == 0
    assert "claimed 100% -> proven 50%" in buf.getvalue()
    with pytest.raises(SystemExit):
        sc.main(["orbit-hr-self-assessed"])


def test_demo_runs_and_reports_the_honest_score():
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    out = subprocess.run([sys.executable, str(HERE / "demo.py")], capture_output=True, text=True,
                         encoding="utf-8", env=env, cwd=str(REPO), check=True).stdout
    assert "FAKE-Orbit: the team said 100%, the evidence proves 50%" in out
    assert out.count("== Scorecard:") == 2 and out.count("branches hit:") == 4


# ---------------------------------------------------------------- the cheat sheet stays in sync


def test_cheat_sheet_lists_every_control_by_id_and_name():
    sheet = (REPO / "cheat-sheets" / "07-ai-security-decision-tree-by-asset.md").read_text(encoding="utf-8")
    for cid, c in tree.CONTROLS.items():
        assert re.search(rf"\b{cid}\b[^\n]*\*\*{re.escape(c['name'])}\*\*", sheet), cid
