"""Tests for module 14 lesson 09 (AI continuity and recovery), part (j). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider -k dependency

FAKE service only. One test per claim in lesson 09.
"""

from dataclasses import replace

import pytest

from aisec_lab import load_lab_module

dm = load_lab_module(__file__, "ai_dependency_map")


def rules(findings):
    return {(f.rule, f.target) for f in findings}


def by_id(comps):
    return {c.cid: c for c in comps}


# ---- 1. reviewing the map ------------------------------------------------------------

def test_missing_owner_and_missing_route_are_findings():
    comps, fbs, svc = dm.fixture_map()
    r = rules(dm.review_map(comps, svc, fbs))
    assert ("DM-01", "ticket-api") in r and ("DM-01", "gpu-rerank") in r


def test_backup_older_than_rpo_is_a_finding():
    comps, fbs, svc = dm.fixture_map()
    assert ("DM-06", "vector-kb") in rules(dm.review_map(comps, svc, fbs))


def test_stateful_component_without_backup_is_a_finding():
    comps, fbs, svc = dm.fixture_map()
    comps = [replace(c, backup_age_min=None) if c.cid == "vector-kb" else c for c in comps]
    f = [x for x in dm.review_map(comps, svc, fbs) if x.rule == "DM-06"]
    assert f and "no verified backup" in f[0].detail


def test_guessed_and_untested_recovery_times_are_flagged():
    comps, fbs, svc = dm.fixture_map()
    details = [f.detail for f in dm.review_map(comps, svc, fbs) if f.target == "llm-primary"]
    assert any("guess" in d for d in details) and any("never tested" in d for d in details)


def test_overdue_test_is_flagged_against_the_schedule():
    comps, fbs, svc = dm.fixture_map()
    assert ("DM-08", "gpu-rerank") in rules(dm.review_map(comps, svc, fbs))
    svc_lax = replace(svc, test_every_days=400)
    assert ("DM-08", "gpu-rerank") not in rules(dm.review_map(comps, svc_lax, fbs))


def test_rto_not_shorter_than_mtd_is_a_config_error():
    comps, fbs, svc = dm.fixture_map()
    bad = replace(svc, rto_min=480, mtd_min=480)
    assert ("DM-05", "support-assist") in rules(dm.review_map(comps, bad, fbs))


def test_fixed_map_has_no_static_findings():
    comps, fbs, svc = dm.fixed_map()
    assert dm.review_map(comps, svc, fbs) == []


# ---- 3. fallback parity --------------------------------------------------------------

def test_fallback_missing_a_guardrail_fails_parity():
    _, fbs, svc = dm.fixture_map()
    details = " ".join(f.detail for f in dm.fallback_parity(fbs[0], svc))
    assert "pii_redaction" in details and "tool_allowlist" in details


def test_fallback_below_eval_threshold_or_never_evaluated_fails_parity():
    _, fbs, svc = dm.fixed_map()
    assert dm.fallback_parity(fbs[0], svc) == []
    low = replace(fbs[0], eval_pass_rate=0.90)
    never = replace(fbs[0], eval_pass_rate=None)
    assert dm.fallback_parity(low, svc) and dm.fallback_parity(never, svc)


def test_fallback_in_a_disallowed_region_fails_parity():
    _, fbs, svc = dm.fixed_map()
    assert dm.fallback_parity(replace(fbs[0], region_allowed=False), svc)


# ---- 2. critical path ----------------------------------------------------------------

def test_critical_path_breaches_rto_when_the_fallback_does_not_count():
    comps, fbs, svc = dm.fixture_map()
    plan = dm.recovery_plan(comps, fbs, svc)
    assert plan.critical_path == ["idp", "ai-gateway", "llm-primary"]
    assert plan.total_min == 290 and plan.used_fallbacks == []
    assert ("DM-03", "support-assist") in rules(dm.plan_findings(plan, svc))


def test_parity_passing_fallback_brings_the_service_inside_rto():
    comps, fbs, svc = dm.fixed_map()
    plan = dm.recovery_plan(comps, fbs, svc)
    assert plan.used_fallbacks == ["llm-fallback"]
    assert plan.total_min <= svc.rto_min and dm.plan_findings(plan, svc) == []


def test_critical_path_beyond_mtd_is_critical():
    comps, fbs, svc = dm.fixture_map()
    comps = [replace(c, recovery_min=500) if c.cid == "llm-primary" else c for c in comps]
    f = dm.plan_findings(dm.recovery_plan(comps, fbs, svc), svc)
    assert f[0].rule == "DM-04" and f[0].severity == "critical"


def test_dependencies_recover_first():
    comps, fbs, svc = dm.fixture_map()
    plan = dm.recovery_plan(comps, fbs, svc)
    for c in comps:
        for d in c.depends_on:
            assert plan.finish[c.cid] >= plan.finish[d] + c.recovery_min or c.cid in plan.used_fallbacks


def test_only_failed_components_take_time():
    comps, fbs, svc = dm.fixture_map()
    plan = dm.recovery_plan(comps, fbs, svc, failed={"vector-kb"})
    assert plan.total_min == by_id(comps)["vector-kb"].recovery_min
    assert plan.critical_path == ["vector-kb"]


def test_dependency_cycle_is_rejected():
    comps, fbs, svc = dm.fixture_map()
    comps = [replace(c, depends_on=("guardrail-svc",)) if c.cid == "idp" else c for c in comps]
    with pytest.raises(ValueError, match="cycle"):
        dm.recovery_plan(comps, fbs, svc)


# ---- 4. restore-and-verify -----------------------------------------------------------

def test_restore_finds_all_four_kinds_of_bad_entry():
    snap, src, tomb = dm.fixture_vector_store()
    r = dm.restore_and_verify(snap, src, tomb, snapshot_embed_model="embed-v3", current_embed_model="embed-v3")
    assert r.tampered == ["kb-007"] and r.unknown == ["kb-999"]
    assert r.resurrected == ["kb-013"] and r.missing == ["kb-398", "kb-399", "kb-400"]


def test_small_damage_means_restore_then_fix_and_is_faster():
    snap, src, tomb = dm.fixture_vector_store()
    r = dm.restore_and_verify(snap, src, tomb, snapshot_embed_model="embed-v3", current_embed_model="embed-v3")
    assert r.decision == "restore_then_fix" and r.est_minutes == 22.0


def test_embedding_model_change_forces_full_reindex():
    snap, src, tomb = dm.fixture_vector_store()
    r = dm.restore_and_verify(snap, src, tomb, snapshot_embed_model="embed-v3", current_embed_model="embed-v4")
    assert r.decision == "full_reindex" and "not comparable" in r.reason
    assert r.est_minutes == len(src) / 2.0


def test_too_much_damage_forces_full_reindex():
    snap, src, tomb = dm.fixture_vector_store()
    r = dm.restore_and_verify(snap, src, tomb, snapshot_embed_model="embed-v3",
                              current_embed_model="embed-v3", max_bad_share=0.005)
    assert r.decision == "full_reindex"


def test_clean_snapshot_has_nothing_to_fix():
    _, src, _ = dm.fixture_vector_store()
    r = dm.restore_and_verify(dict(src), src, set(), snapshot_embed_model="e", current_embed_model="e")
    assert (r.tampered, r.unknown, r.resurrected, r.missing) == ([], [], [], [])
    assert len(r.ok) == len(src)
