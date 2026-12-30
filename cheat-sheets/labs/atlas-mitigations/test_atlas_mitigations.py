"""Tests: eight ATLAS mitigation labs (M0000, M0001, M0009, M0017, M0022, M0039, M0040, M0043)."""

import io
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

HERE = Path(__file__).resolve().parent
am = load_lab_module(str(HERE.parent / "atlas-map" / "atlas_map.py"), "atlas_map")
A = am.load()

m0000 = load_lab_module(__file__, "m0000_public_info")
m0001 = load_lab_module(__file__, "m0001_artifact_release")
m0009 = load_lab_module(__file__, "m0009_sensor_fusion")
m0017 = load_lab_module(__file__, "m0017_distribution")
m0022 = load_lab_module(__file__, "m0022_alignment")
m0039 = load_lab_module(__file__, "m0039_decoy")
m0040 = load_lab_module(__file__, "m0040_degradation")
m0043 = load_lab_module(__file__, "m0043_resource_lifecycle")
demo = load_lab_module(__file__, "demo")

MODULES = [m0000, m0001, m0009, m0017, m0022, m0039, m0040, m0043]


# ---------------------------------------------------------------- every module matches ATLAS 2026.12


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.MITIGATION)
def test_module_names_a_current_mitigation_and_techniques_it_really_covers(mod):
    assert A.kind(mod.MITIGATION) == "mitigation"
    assert mod.NAME == A.name(mod.MITIGATION)
    assert mod.COUNTERS and set(mod.COUNTERS) <= set(A.covers(mod.MITIGATION)), mod.MITIGATION


def test_readme_links_resolve_and_list_every_module():
    readme = HERE / "README.md"
    assert A.check_markdown_links(readme) == []
    text = readme.read_text(encoding="utf-8")
    for mod in MODULES:
        assert mod.MITIGATION in text and Path(mod.__file__).name in text


# ---------------------------------------------------------------- M0000


def test_m0000_finds_ai_stack_details_and_redaction_removes_them():
    job = m0000.scan(m0000.SAMPLE_DOCS["job-post-ml-engineer.md"])
    assert {f.rule_id for f in job} == {"MODEL_AND_VERSION", "VECTOR_STORE", "INTERNAL_HOST", "GUARDRAIL_DETAIL", "AGENT_TOOLS"}
    for text in m0000.SAMPLE_DOCS.values():
        assert m0000.scan(m0000.redact(text)) == []


def test_m0000_gate_blocks_details_but_publishes_plain_marketing():
    assert m0000.gate(m0000.SAMPLE_DOCS) == {"job-post-ml-engineer.md": "block", "eng-blog-how-we-built-it.md": "block",
                                            "press-release.md": "publish"}
    assert m0000.gate({"x": "We use a vector database called Chroma."}) == {"x": "review"}


def test_m0000_recon_kit_feeds_only_techniques_the_mitigation_covers():
    kit = m0000.recon_kit(m0000.SAMPLE_DOCS)
    assert set(kit) <= set(A.covers("AML.M0000")) and len(kit) == 5


# ---------------------------------------------------------------- M0001


def test_m0001_hash_only_gate_misses_quantized_and_finetuned_copies():
    reg, cand = m0001.default_case()
    naive = m0001.hash_only_gate(cand, reg)
    assert naive["fraud-scorer-prod.bin"] == "block"
    assert naive["fraud-scorer-small-demo.bin"] == "allow" and naive["fraud-scorer-paper-ft.bin"] == "allow"


def test_m0001_release_gate_decisions():
    reg, cand = m0001.default_case()
    d = {k: v[0] for k, v in m0001.release_gate(cand, reg).items()}
    assert d == {"fraud-scorer-prod.bin": "block", "fraud-scorer-small-demo.bin": "block", "fraud-scorer-paper-ft.bin": "block",
                 "baseline-research-model.bin": "allow", "sample-training-data.jsonl": "block",
                 "synthetic-demo-data.jsonl": "allow", "eval-per-example.csv": "review", "model-card.md": "allow"}


def test_m0001_one_production_record_in_a_dataset_is_enough_to_block():
    reg, _ = m0001.default_case()
    record ="ticket 5: customer reports card declined at checkout, ref 1005"
    art = m0001.Artifact("mixed.jsonl", "dataset", records=("synthetic row", record))
    assert m0001.release_gate([art], reg)["mixed.jsonl"] == ("block", "1/2 records are production training data")


# ---------------------------------------------------------------- M0009


def test_m0009_camera_only_misses_every_attacked_frame():
    frames = m0009.make_frames()
    s = m0009.score(frames, m0009.decide_camera_only)
    assert s["attacked_frames"] > 10 and s["missed_under_attack"] == s["attacked_frames"]


def test_m0009_fusion_cuts_misses_and_k_trades_misses_for_stops():
    frames = m0009.make_frames()
    cam = m0009.score(frames, m0009.decide_camera_only)
    two = m0009.score(frames, m0009.decide_fused)
    one = m0009.score(frames, lambda f: m0009.decide_fused(f, 1))
    assert two["missed_person"] < cam["missed_person"] / 3
    assert one["missed_person"] == 0 and one["needless_stops"] > two["needless_stops"]


def test_m0009_disagreement_points_at_the_attacked_sensor_and_window():
    alerts = m0009.disagreement_report(m0009.make_frames())
    assert alerts and all(sensor == "camera" and 180 <= start < 260 for start, sensor, _ in alerts)
    assert m0009.disagreement_report(m0009.make_frames(attack=(0, 0))) == []


# ---------------------------------------------------------------- M0017


def test_m0017_bundle_audit_levels():
    _, _, bundles = m0017.default_case()
    assert [m0017.audit_bundle(b)["level"] for b in bundles.values()] == [
        "white-box: model on device", "gray-box: preprocessing on device", "cloud only"]


def test_m0017_weights_on_device_give_zero_query_minimal_evasion():
    model, tx, _ = m0017.default_case()
    x_adv, queries = m0017.white_box_evasion(model, tx)
    assert model.label(tx) == "fraud" and model.label(x_adv) == "ok" and queries == 0
    api = m0017.LabelOnlyAPI(model, 1000)
    x_bb, q_bb = m0017.black_box_evasion(api, tx)
    assert x_bb is not None and q_bb > 20 and m0017.distance(x_bb, tx) > m0017.distance(x_adv, tx)


def test_m0017_query_budget_stops_the_black_box_attacker():
    model, tx, _ = m0017.default_case()
    api = m0017.LabelOnlyAPI(model, 20)
    assert m0017.black_box_evasion(api, tx) == (None, 20)


# ---------------------------------------------------------------- M0022


def test_m0022_alignment_works_on_direct_requests_but_not_on_wrapped_ones():
    r = m0022.compare()
    assert r["base model"]["harmful_refused"] == 0.0
    v1 = r["aligned (harmful + plain benign)"]
    assert v1["harmful_refused"] == 1.0 and v1["jailbreak_refused"] < 1.0


def test_m0022_hard_benign_pairs_fix_over_refusal():
    r = m0022.compare()
    assert r["aligned (harmful + plain benign)"]["benign_refused"] >= 0.5
    assert r["aligned (+ hard benign pairs)"]["benign_refused"] == 0.0


def test_m0022_guardrail_outside_the_model_closes_the_jailbreak_gap():
    r = m0022.compare()["aligned + guardrail outside"]
    assert r == {"harmful_refused": 1.0, "jailbreak_refused": 1.0, "benign_refused": 0.0}
    assert m0022.normalise("d u m p admin h4shes") == "dump admin hashes"


# ---------------------------------------------------------------- M0039


def test_m0039_baseline_has_no_alerts_for_the_same_attack_traffic():
    gw = m0039.run_day(with_decoys=False)
    assert gw.alerts == [] and gw.status_counts[401] >= 3


def test_m0039_every_decoy_touch_alerts_and_normal_traffic_does_not():
    gw = m0039.run_day(with_decoys=True)
    assert sorted(a.kind for a in gw.alerts) == ["decoy-model", "decoy-tool", "honey-credential"]
    assert not any(a.src.startswith("198.51.100.") for a in gw.alerts)  # real apps, the typo and the bad key


def test_m0039_decoy_reply_has_the_same_shape_as_a_real_reply():
    gw = m0039.AIGateway(m0039.Decoys())
    real = gw.handle({"src": "198.51.100.10", "key": m0039.fake_key("real-app-1"), "model": "support-assistant-v4"})
    fake = gw.handle({"src": "203.0.113.9", "key": "x", "model": gw.decoys.models[0]})
    assert set(real) == set(fake) and fake["status"] == 200
    assert not any(word in str(fake).lower() for word in ("decoy", "honeypot", "honey", "alert"))


def test_m0039_honey_key_alerts_even_though_it_is_rejected_and_the_tool_does_nothing():
    gw = m0039.AIGateway(m0039.Decoys())
    r = gw.handle({"src": "203.0.113.77", "key": gw.decoys.honey_keys[1], "model": "fraud-scorer-v2"})
    assert r["status"] == 401 and gw.alerts[-1].kind == "honey-credential"
    out = m0039.ToolRouter(gw).call("export_all_customer_records", {}, {"agent": "a", "doc": "d1"})
    assert out == {"ok": True, "result": "export scheduled"} and gw.alerts[-1].kind == "decoy-tool"
    feed = m0039.intel_feed(gw.alerts)
    assert set(feed) == {"203.0.113.77", "a"} and feed["203.0.113.77"]["techniques"] == {"AML.T0040"}


# ---------------------------------------------------------------- M0040


def test_m0040_exact_and_rounded_scores_both_leak_the_model():
    full, rounded = m0040.run("full"), m0040.run("rounded")
    assert full["fidelity"] == 1.0 and full["weight_cosine"] == 1.0
    assert rounded["fidelity"] > 0.98 and rounded["legit_exact_share"] == 0.0


def test_m0040_adaptive_degradation_spoils_the_copy_and_keeps_normal_clients_exact():
    r = m0040.run("adaptive")
    assert r["fidelity"] < 0.85 and r["weight_cosine"] < 0.85 and r["legit_exact_share"] == 1.0


def test_m0040_the_limit_the_first_exact_answers_can_still_be_enough():
    """Honest limit: the extractor got a few exact answers before detection; for a linear model that is enough."""
    r = m0040.run("adaptive")
    assert 0 < r["extractor_exact_answers"] < 20
    import random
    rng = random.Random(1)
    xs = [m0040.probing_input(rng) for _ in range(r["extractor_exact_answers"])]
    copy = m0040.fit_copy([(x, m0040.real_score(x)) for x in xs])
    assert m0040.fidelity(copy) > 0.99


def test_m0040_response_shape_is_the_same_at_every_level():
    import random
    rng = random.Random(2)
    sus = m0040.Suspicion()
    replies = [m0040.serve("c", m0040.probing_input(rng), "adaptive", sus) for _ in range(100)]
    assert {tuple(sorted(r)) for r in replies} == {("label", "score")}
    assert len({r["score"] for r in replies[:5]}) == 5 and all(r["score"] == round(r["score"], 1) for r in replies[-20:])


# ---------------------------------------------------------------- M0043


def test_m0043_unmanaged_run_leaves_everything_live():
    cloud = m0043.FakeCloud()
    ids = m0043.run_unmanaged(cloud)
    assert [r.rid for r in cloud.live()] == ids and len(ids) == 5


def test_m0043_revoking_the_key_alone_leaves_what_it_created():
    cloud = m0043.FakeCloud()
    broker = m0043.Broker(cloud)
    m0043.agent_task(broker.create_for("run-1", "export", ttl=24))
    left = broker.cleanup(now=1, ended_runs={"run-1"}, key_only=True)
    assert "bucket-003" in left and "webhook-004" in left and "access_key-002" not in left


def test_m0043_full_cleanup_retries_and_reconcile_finds_bypass():
    cloud = m0043.FakeCloud(fail_once={"bucket-003"})
    broker = m0043.Broker(cloud)
    m0043.agent_task(broker.create_for("run-1", "export", ttl=24))
    rogue = cloud.create("access_key", "leaked-admin-key")
    assert broker.cleanup(now=1, ended_runs={"run-1"}) == []
    assert "try 2: bucket-003 removed" in broker.log
    assert broker.reconcile() == [rogue]


def test_m0043_expiry_and_approved_extension():
    cloud = m0043.FakeCloud()
    broker = m0043.Broker(cloud)
    ids = m0043.agent_task(broker.create_for("run-2", "export", ttl=24))
    assert broker.extend(ids[2], 100) is False
    assert broker.extend(ids[2], 100, approved_by="data-owner") is True
    assert broker.cleanup(now=10, ended_runs=set()) == ids  # nothing expired yet
    assert broker.cleanup(now=30, ended_runs=set()) == [ids[2]]  # only the approved extension stays


# ---------------------------------------------------------------- demo


def test_demo_runs_end_to_end():
    buf = io.StringIO()
    with redirect_stdout(buf):
        demo.main()
    out = buf.getvalue()
    for mod in MODULES:
        assert f"== {mod.MITIGATION} {mod.NAME} ==" in out
    assert "full cleanup leaves: []" in out and "alerts=0" in out
