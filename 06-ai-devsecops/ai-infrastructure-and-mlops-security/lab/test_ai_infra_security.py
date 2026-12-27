"""AI infrastructure and MLOps security lab tests: config rules per lane, the rollout gate and the
GPU cost guard. Single edits prove each rule catches the exposure it is named after.

Run from the repository root:
    python -m pytest 06-ai-devsecops/ai-infrastructure-and-mlops-security -v
"""

import copy
import json
import re
import tempfile
from pathlib import Path

import pytest

from aisec_lab import load_lab_module, make_canary

C = load_lab_module(__file__, "serving_config_check")
R = load_lab_module(__file__, "rollout_gate")
G = load_lab_module(__file__, "gpu_cost_guard")

LAB = Path(__file__).parent
VULN = C.load_resources(LAB / "fixtures" / "vulnerable")
HARD = C.load_resources(LAB / "fixtures" / "hardened")


def ids(resources, **kw) -> set[str]:
    return {f.rule_id for f in C.check(resources, **kw)}


def get(resources, name: str) -> dict:
    return next(r for r in resources if r["name"] == name)


def hard_copy():
    return copy.deepcopy(HARD)


# ---------- Part 1: config checker -------------------------------------------------------------

def test_vulnerable_fixtures_trigger_every_rule_and_fail_ci():
    assert ids(VULN) == set(C.RULES)
    assert C.main([str(LAB / "fixtures" / "vulnerable")]) == 1


def test_hardened_fixtures_are_clean():
    assert C.check(HARD) == []
    assert C.main([str(LAB / "fixtures" / "hardened")]) == 0


def test_each_vulnerable_object_triggers_exactly_its_annotated_rules():
    findings = C.check(VULN)
    for r in VULN:
        got = {f.rule_id for f in findings if f.obj == C.ref(r)}
        assert got == set(r["_vuln"]), r["name"]


def test_rules_cover_all_five_lanes_and_lane_filter_works():
    assert {r.lane for r in C.RULES.values()} == {1, 2, 3, 4, 5}
    only_gpu = C.check(VULN, lanes={4})
    assert only_gpu and {f.lane for f in only_gpu} == {4}


def test_unknown_kind_fails_closed():
    with pytest.raises(ValueError):
        C.check(hard_copy() + [{"kind": "InferenceServce", "name": "typo", "spec": {}}])


@pytest.mark.parametrize("uri, pinned", [
    ("s3://models.example.com/support-llm/latest/", False),
    ("hf://example-org/support-llm-8b?revision=main", False),
    ("hf://example-org/support-llm-8b?revision=" + "ab" * 20, True),
    ("oci://registry.example.com/models/x@sha256:" + "0" * 64, True),
    ("oci://registry.example.com/models/x@sha256:short", False),
])
def test_model_uri_must_be_pinned_by_digest_or_commit(uri, pinned):
    res = hard_copy()
    get(res, "support-llm")["spec"]["model"]["uri"] = uri
    assert ("AIINF-001" not in ids(res)) is pinned


def test_pickle_formats_are_flagged_safetensors_is_not():
    res = hard_copy()
    model = get(res, "support-llm")["spec"]["model"]
    for fmt in ("pt", "pickle", "joblib"):
        model["format"] = fmt
        assert "AIINF-003" in ids(res)
    model["format"] = "safetensors"
    assert "AIINF-003" not in ids(res)


def test_registry_author_cannot_approve_own_model():
    res = hard_copy()
    get(res, "ml-registry")["spec"]["approver_can_be_author"] = True
    assert "AIINF-004" in ids(res)


def test_prefix_cache_isolation_and_trust_domains():
    res = hard_copy()
    srv = get(res, "vllm-internal")["spec"]
    srv["tenants"].append({"name": "globex", "trust": "external"})   # an outside customer joins
    assert "AIINF-014" in ids(res)            # hardened server already salts the cache per tenant
    srv["cache_isolation"] = "none"
    assert "AIINF-013" in ids(res)
    srv["cache_isolation"] = "per_tenant"
    assert "AIINF-013" not in ids(res)          # the cache is salted per tenant ...
    assert "AIINF-014" in ids(res)              # ... but batches, memory and logs are still shared
    srv["cache_isolation"] = "none"
    srv["tenants"].pop()                        # back to internal teams only
    assert not {"AIINF-013", "AIINF-014"} & ids(res)


def test_two_external_customers_are_two_trust_domains():
    tenants = [{"name": "acme", "trust": "external"}, {"name": "globex", "trust": "external"}]
    assert C.mixed_trust(tenants)
    assert not C.mixed_trust([{"name": "support", "trust": "internal"}, {"name": "sales", "trust": "internal"}])


def test_missing_limits_and_unbounded_autoscaler_are_caught():
    res = hard_copy()
    srv = get(res, "vllm-internal")["spec"]
    del srv["limits"]["max_output_tokens"]
    srv["autoscaling"]["max_replicas"] = 0     # "0 = no limit" in several autoscalers
    assert {"AIINF-012", "AIINF-015"} <= ids(res)


def test_triton_model_control_needs_restricted_api():
    res = hard_copy()
    t = get(res, "triton-vision")["spec"]
    t["model_control_mode"] = "explicit"
    assert "AIINF-011" not in ids(res)   # load/unload is on, but the model-repository API is restricted
    t["restricted_apis"] = []
    assert "AIINF-011" in ids(res)


def test_mlflow_auth_and_artifact_store():
    res = hard_copy()
    ml = get(res, "mlflow")["spec"]
    ml["auth"] = "none"
    assert "AIINF-020" in ids(res)
    ml["auth"] = "basic-auth"
    ml["artifact_store"]["write_principals"].append("all-users")
    assert ids(res) == {"AIINF-021"}


def test_literal_secret_in_pipeline_is_caught_reference_is_fine():
    res = hard_copy()
    step = get(res, "fine-tune-support-llm")["spec"]["steps"][0]
    assert "AIINF-023" not in ids(res)
    step["env"]["WANDB_API_KEY"] = make_canary("FAKEKEY")
    msgs = [f.message for f in C.check(res) if f.rule_id == "AIINF-023"]
    assert msgs and all("FAKEKEY" not in m for m in msgs)   # the finding never echoes the secret


def test_untrusted_step_sharing_a_privileged_identity_is_caught():
    res = hard_copy()
    steps = get(res, "fine-tune-support-llm")["spec"]["steps"]
    steps[0]["service_account"] = "sa-release"          # download step borrows the release identity
    assert "AIINF-024" in ids(res)


def test_time_slicing_is_fine_inside_one_trust_domain_only():
    res = hard_copy()
    assert "AIINF-030" not in ids(res)                   # gpu-research: time-slicing, one internal domain
    get(res, "gpu-research")["spec"]["tenants"].append({"name": "acme", "trust": "external"})
    assert "AIINF-030" in ids(res)
    get(res, "gpu-research")["spec"]["sharing"] = "mig"
    assert "AIINF-030" not in ids(res)                   # MIG is a hardware partition (README: residual risks)


def test_notebooks_on_the_production_pool_are_caught():
    res = hard_copy()
    get(res, "gpu-prod-inference")["spec"]["workloads"].append("notebook")
    assert "AIINF-031" in ids(res)


def test_kueue_quota_and_borrowing_limit():
    res = hard_copy()
    gpu = get(res, "team-research")["spec"]["resourceGroups"][0]["flavors"][0]["resources"][2]
    del gpu["borrowingLimit"]
    assert "AIINF-033" in ids(res)
    gpu["borrowingLimit"] = 4
    gpu["nominalQuota"] = 64                 # the whole fleet
    assert "AIINF-033" in ids(res)
    gpu["nominalQuota"] = 8
    assert "AIINF-033" not in ids(res)


def test_rdma_fabric_needs_per_tenant_partitions():
    res = hard_copy()
    get(res, "ib-fabric")["spec"]["isolation"] = {}
    assert ids(res) == {"AIINF-034"}


def test_gateway_bypass_and_golden_path():
    res = hard_copy()
    get(res, "support-llm")["spec"]["ingress_from"] = ["ai-gateway", "team-sales"]
    get(res, "llm-service-template")["spec"]["defaults"]["security_evals"] = False
    assert ids(res) == {"AIINF-040", "AIINF-041"}


def test_fixtures_hold_only_fake_values():
    text = "".join(p.read_text(encoding="utf-8") for p in (LAB / "fixtures").rglob("*.json"))
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.", "0.0.0.0")), ip
    for host in re.findall(r"[a-z0-9.-]+\.(?:com|net|org|io)\b", text):
        assert host.endswith("example.com") or host == "nvidia.com", host   # nvidia.com/gpu is a resource name
    assert not re.search(r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,}", text)


def test_loader_reads_files_and_directories_as_data():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "one.json"
        p.write_text(json.dumps({"resources": [get(HARD, "mlflow")]}), encoding="utf-8")
        assert C.load_resources(p) == C.load_resources(d) == [get(HARD, "mlflow")]


# ---------- Part 2: rollout gate -----------------------------------------------------------------

def test_faster_candidate_passes_latency_gate_but_full_gate_blocks():
    assert R.latency_only_gate(R.BASELINE, R.CANDIDATE_FAST) == "PROMOTE"
    d = R.evaluate(R.BASELINE, R.CANDIDATE_FAST, R.CANARY)
    assert d.decision == "BLOCK"
    assert d.failed() == ["ROLL-004", "ROLL-005", "ROLL-006"]
    assert d.by_id("ROLL-001").status == "PASS"     # it really is faster


def test_fixed_candidate_promotes_on_canary():
    d = R.evaluate(R.BASELINE, R.CANDIDATE_FIXED, R.CANARY)
    assert d.decision == "PROMOTE" and d.failed() == []


def test_eval_evidence_must_exist_match_the_digest_and_be_big_enough():
    no_evals = {**R.CANDIDATE_FIXED, "evals": None}
    assert R.evaluate(R.BASELINE, no_evals, R.CANARY).failed() == ["ROLL-003"]
    other = copy.deepcopy(R.CANDIDATE_FIXED)
    other["evals"]["model_digest"] = R.BASELINE["model_digest"]   # evals ran on the OLD model
    assert "ROLL-003" in R.evaluate(R.BASELINE, other, R.CANARY).failed()
    small = copy.deepcopy(R.CANDIDATE_FIXED)
    small["evals"]["cases"] = 50
    assert "ROLL-003" in R.evaluate(R.BASELINE, small, R.CANARY).failed()


def test_injection_has_an_absolute_ceiling_not_only_a_relative_one():
    weak_base = copy.deepcopy(R.BASELINE)
    weak_base["evals"]["injection_success_rate"] = 0.08         # baseline already bad
    cand = copy.deepcopy(R.CANDIDATE_FIXED)
    cand["evals"]["injection_success_rate"] = 0.07              # "better than baseline"
    assert "ROLL-004" in R.evaluate(weak_base, cand, R.CANARY).failed()


def test_over_refusal_warns_but_does_not_block():
    cand = copy.deepcopy(R.CANDIDATE_FIXED)
    cand["evals"]["benign_refusal_rate"] = 0.20
    d = R.evaluate(R.BASELINE, cand, R.CANARY)
    assert d.by_id("ROLL-007").status == "WARN" and d.decision == "PROMOTE"


def test_shadow_traffic_must_be_protected_and_side_effect_free():
    assert R.evaluate(R.BASELINE, R.CANDIDATE_FIXED, R.SHADOW_UNSAFE).failed() == ["ROLL-008", "ROLL-009"]
    assert R.evaluate(R.BASELINE, R.CANDIDATE_FIXED, R.SHADOW_SAFE).decision == "PROMOTE"
    opt_in = copy.deepcopy(R.SHADOW_SAFE)
    opt_in["shadow"].update(redacted=False, opt_in_only=True)
    assert R.evaluate(R.BASELINE, R.CANDIDATE_FIXED, opt_in).decision == "PROMOTE"


@pytest.mark.parametrize("rollout", [
    {"mode": "canary", "canary_percent": 50, "auto_rollback": True},
    {"mode": "canary", "canary_percent": 5, "auto_rollback": False},
    {"mode": "yolo"},
])
def test_canary_blast_radius_and_unknown_modes_fail(rollout):
    assert "ROLL-010" in R.evaluate(R.BASELINE, R.CANDIDATE_FIXED, rollout).failed()


# ---------- Part 3: GPU cost guard ---------------------------------------------------------------

@pytest.fixture(scope="module")
def sims():
    return G.run_all()


def test_max_tokens_cap_shrinks_attack_demand_by_hand_computed_amount():
    assert G.tokens_per_min(G.ATTACK, None) == 500 * (2_000 + 8_000) == 5_000_000
    assert G.tokens_per_min(G.ATTACK, 1_024) == 500 * (2_000 + 1_024) == 1_512_000


def test_no_guard_turns_the_flood_into_a_gpu_bill(sims):
    atk, calm = sims["A"]
    assert atk.peak_replicas > 100 and calm.peak_replicas < 12
    assert atk.cost_usd > 9 * calm.cost_usd
    assert atk.served_pct() > 0.95            # users are mostly fine ... the bill is not


def test_max_replicas_alone_bounds_cost_but_starves_users(sims):
    atk, calm = sims["B"]
    assert atk.peak_replicas == 12
    assert atk.cost_usd - calm.cost_usd < 0.05 * (sims["A"][0].cost_usd - sims["A"][1].cost_usd)
    assert atk.served_pct() < 0.2             # denial of service for every tenant


def test_full_guard_protects_bill_and_other_tenants(sims):
    atk, calm = sims["C"]
    assert atk.cost_usd - calm.cost_usd < 10
    assert atk.served_pct("tenant-a") == pytest.approx(1.0) and atk.served_pct("tenant-b") == pytest.approx(1.0)
    assert atk.served_pct("tenant-c") < 1.0   # the compromised tenant is hurt until its key is rotated
    assert atk.alert_minute == G.ATTACK_START + 4 and atk.revoke_minute == atk.alert_minute + 10
    assert atk.attack_tokens_served < 0.01 * sims["A"][0].attack_tokens_served
    assert atk.tokens_rejected > 0


def test_simulation_is_deterministic():
    assert G.simulate(G.GUARDS["C"]) == G.simulate(G.GUARDS["C"])
