"""AI decision audit tests (Lesson 09).

Assert impact: is an edited or deleted decision record caught? Does a version the inventory
does not list show up? Does reperformance catch the unversioned limit change, and which sample
finds it? Does a 'fixed' finding close only when a retest no longer reproduces it?

Run from the repository root:
    python -m pytest 07-ai-governance -v
"""

import copy
import os
import tempfile

from aisec_lab import load_lab_module

ada = load_lab_module(__file__, "ai_decision_audit")

RECORDS, REGISTRY, SCOPE = ada.load_all()
BY_ID = {r["decision_id"]: r for r in RECORDS}


def run(records=None, registry=None, scope=None, **kw):
    return ada.audit(RECORDS if records is None else records,
                     REGISTRY if registry is None else registry,
                     SCOPE if scope is None else scope, **kw)


def ids(result, check):
    found = result.by_check(check)
    return found[0].decision_ids if found else []


BASE = run()


# --------------------------------------------------------------------------- sealed records
def test_fixture_chain_shows_exactly_the_edit_and_the_deletion():
    assert ada.verify_chain(RECORDS) == [("D-0021", "chain_break"), ("D-0030", "hash_mismatch")]
    assert ids(BASE, "SEAL-01") == ["D-0030"]
    assert ids(BASE, "SEAL-02") == ["D-0021"]


def test_editing_any_sealed_field_is_detected():
    recs = copy.deepcopy(ada.seal_log(RECORDS))
    assert ada.verify_chain(recs) == []
    recs[5]["output"]["decision"] = "refund_approve"
    assert ada.verify_chain(recs) == [(recs[5]["decision_id"], "hash_mismatch")]


def test_deleting_a_record_breaks_the_chain_at_the_next_one():
    recs = ada.seal_log(RECORDS)
    gone = recs[10]["decision_id"]
    after = recs[11]["decision_id"]
    recs = [r for r in recs if r["decision_id"] != gone]
    assert ada.verify_chain(recs) == [(after, "chain_break")]


def test_without_the_seal_check_the_backfilled_reason_hides_the_override_gap():
    res = run(check_seal=False)
    assert "SEAL-01" not in res.checks()
    # D-0030's reason was added after sealing, so the override check is fooled
    assert "D-0030" not in ids(res, "OVR-01")


def test_chain_survives_a_crlf_checkout():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "log.jsonl")
        text = ada.LOG_PATH.read_text(encoding="utf-8").replace("\n", "\r\n")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        assert ada.verify_chain(ada.load_log(path)) == ada.verify_chain(RECORDS)


# --------------------------------------------------------------------------- population
def test_population_reconciliation_finds_both_missing_decisions():
    pop = BASE.by_check("POP-01")[0]
    assert pop.condition.startswith("2 decision(s) missing")
    assert "2026-11-03" in pop.condition and "2026-11-07" in pop.condition


def test_population_passes_when_the_ticket_system_agrees():
    scope = copy.deepcopy(SCOPE)
    scope["source_counts"]["2026-11-03"] = 6
    scope["source_counts"]["2026-11-07"] = 7
    assert "POP-01" not in run(scope=scope).checks()


def test_record_outside_the_period_is_excluded_and_never_sampled():
    assert BASE.excluded == ["D-0001"]
    assert "D-0001" not in BASE.random_ids + BASE.risk_ids
    assert len(BASE.population) == 48


# --------------------------------------------------------------------------- inventory
def test_unlisted_model_version_is_found_and_cannot_be_reperformed():
    assert ids(BASE, "INV-01") == ["D-0033", "D-0037", "D-0039"]
    assert ada.reperform(BY_ID["D-0033"]).status == "NOT_REPERFORMABLE"


def test_registering_the_canary_moves_it_to_not_approved_not_to_clean():
    reg = copy.deepcopy(REGISTRY)
    reg["models"].append({"model_id": "support-reply", "version": "1.4.0-rc1", "status": "candidate",
                          "valid_from": None, "valid_to": None, "approved_by": None,
                          "model_card": None, "rollback_to": "1.3.0"})
    res = run(registry=reg)
    assert "INV-01" not in res.checks()
    assert {"D-0033", "D-0037", "D-0039"} <= set(ids(res, "INV-02"))
    assert any("1.4.0-rc1" in f.condition for f in res.by_check("INV-03"))


def test_retired_version_used_after_its_window_is_flagged():
    assert ids(BASE, "INV-02") == ["D-0024", "D-0026"]
    assert BASE.by_check("INV-02")[0].severity == "HIGH"


def test_incomplete_registry_entry_is_flagged():
    inv3 = BASE.by_check("INV-03")
    assert len(inv3) == 1 and "1.3.1" in inv3[0].condition


# --------------------------------------------------------------------------- trace and reperformance
def test_incomplete_traces_are_found_and_block_reperformance():
    assert ids(BASE, "TRACE-01") == ["D-0006", "D-0047"]
    assert ada.reperform(BY_ID["D-0006"]).status == "NOT_REPERFORMABLE"


def test_fake_model_versions_really_differ():
    inp = dict(BY_ID["D-0026"]["input"])        # chargeback text, INR 900
    kb = BY_ID["D-0026"]["retrieved"]
    assert ada.fake_model("1.2.0", inp, kb)["decision"] == "refund_approve"
    assert ada.fake_model("1.3.0", inp, kb)["decision"] == "escalate"


def test_full_reperformance_finds_both_unversioned_limit_changes():
    res = run(full=True)
    assert ids(res, "REP-01") == ["D-0011", "D-0041"]
    clean = [p for p in res.reperformed if p.status == "MATCH"]
    assert len(clean) == 42


def test_which_sample_finds_the_mismatch_depends_on_the_method():
    assert set(BASE.random_ids).isdisjoint({"D-0011", "D-0041"})   # seed 42 random sample misses both
    assert "D-0041" in BASE.risk_ids
    assert ids(BASE, "REP-01") == ["D-0041"]


# --------------------------------------------------------------------------- sampling
def test_random_sample_is_seeded_reproducible_and_inside_the_population():
    a = ada.random_sample(BASE.population, 8, 42)
    assert a == ada.random_sample(BASE.population, 8, 42)
    assert a != ada.random_sample(BASE.population, 8, 7)
    assert len(a) == 8 and set(a) <= {r["decision_id"] for r in BASE.population}


def test_risk_based_sample_takes_the_highest_scores():
    scores = {r["decision_id"]: ada.risk_score(r, SCOPE, REGISTRY)[0] for r in BASE.population}
    chosen = set(BASE.risk_ids)
    assert "D-0033" in chosen                                # unlisted version + high amount
    assert min(scores[d] for d in chosen) >= max(s for d, s in scores.items() if d not in chosen)


def test_sample_size_rule_of_thumb_is_capped_by_population():
    assert ada.sample_size("many_per_day", 48) == 25
    assert ada.sample_size("many_per_day", 12) == 12
    assert ada.sample_size("quarterly", 48) == 2


# --------------------------------------------------------------------------- oversight and retention
def test_override_records_need_a_reason_and_a_named_reviewer():
    assert ids(BASE, "OVR-01") == ["D-0029"]
    ovr2 = BASE.by_check("OVR-02")[0]
    assert ovr2.decision_ids == ["D-0043"]
    assert ovr2.severity == "HIGH"                           # vulnerable customer: one level up


def test_unreviewed_high_refunds_are_found_and_cleared_by_a_review():
    assert ids(BASE, "OVR-03") == ["D-0018", "D-0048"]
    recs = copy.deepcopy(RECORDS)
    for r in recs:
        if r["decision_id"] in ("D-0018", "D-0048"):
            r["human_review"] = {"reviewer": "agent-07", "action": "approved", "reason": ""}
    assert "OVR-03" not in run(records=recs, check_seal=False).checks()


def test_retention_below_minimum_is_a_finding():
    assert "RET-01" in BASE.checks()
    reg = copy.deepcopy(REGISTRY)
    reg["systems"][0]["log_retention_days"] = 400
    assert "RET-01" not in run(registry=reg).checks()


# --------------------------------------------------------------------------- findings, baseline, retest
def test_every_finding_has_the_elements_of_a_finding_and_is_ranked():
    order = [ada.SEVERITIES.index(f.severity) for f in BASE.findings]
    assert order == sorted(order)
    assert [f.id for f in BASE.findings] == [f"F-{i:02d}" for i in range(1, len(BASE.findings) + 1)]
    for f in BASE.findings:
        assert f.condition and f.criteria and f.cause and f.effect and f.action
        assert f.cause.startswith("Suspected")                # root cause is confirmed with management
    assert BASE.findings[0].check == "SEAL-01"


def test_naive_extract_audit_passes_what_the_real_audit_fails():
    naive = ada.naive_audit(RECORDS)
    assert naive["conclusion"] == "NO EXCEPTIONS"
    assert "D-0001" in naive["extract"] and "D-0006" in naive["extract"]   # out of period, partial trace
    assert {"CRITICAL", "HIGH"} <= {f.severity for f in BASE.findings}


def test_retest_closes_only_what_the_rerun_no_longer_reproduces():
    rerun = run(registry=ada.fixed_copy(REGISTRY, SCOPE))
    status = ada.retest(BASE, rerun)
    closed = {f.check for f in BASE.findings if status[f.id].startswith("CLOSED")}
    assert closed == {"INV-03", "RET-01"}
    assert status[BASE.by_check("SEAL-01")[0].id].startswith("OPEN")


def test_retest_with_no_operating_evidence_cannot_close_anything():
    empty_scope = dict(SCOPE, period_start="2027-01-01", period_end="2027-01-07")
    rerun = run(scope=empty_scope)
    assert all(v.startswith("CANNOT_CLOSE") for v in ada.retest(BASE, rerun).values())
