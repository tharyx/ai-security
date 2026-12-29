"""Tests for the advanced model threats (parts F-K). Each attack must work against the
naive control and fail against the layered one, and each honest limit is a test too.

Run from the repository root:
    python -m pytest 02-llm-security/model-threats -v
"""

from aisec_lab import load_lab_module

A = load_lab_module(__file__, "advanced_threats")
s = load_lab_module(__file__, "scenario")
toy = load_lab_module(__file__, "toy_model")

NB = toy.TokenClassifier
BASE = s.SEED_SET + s.VENDOR_LABELS + s.CUSTOMER_REPORTS


# ---------- F. federated poisoning ------------------------------------------------------

def test_f_honest_federation_learns_and_has_no_backdoor():
    for agg in A.AGGREGATORS:
        r = A.run_federation(agg, None)
        assert abs(r["backdoor"]) < 0.01 and r["test_mse"] < 0.02, agg


def test_f_model_replacement_owns_the_plain_mean():
    r = A.run_federation("mean", "replacement")
    assert r["backdoor"] > 0.9
    assert r["test_mse"] < 0.02  # the main task still looks fine


def test_f_median_and_trimmed_mean_stop_a_single_attacker():
    for agg in ("median", "trimmed_mean"):
        for attack in ("replacement", "stealthy"):
            assert A.run_federation(agg, attack)["backdoor"] < 0.01, (agg, attack)


def test_f_norm_detector_sees_replacement_but_not_the_stealthy_client():
    assert A.run_federation("mean", "replacement")["flagged"] == ["site-09"]
    stealthy = A.run_federation("mean", "stealthy")
    assert stealthy["flagged"] == [] and stealthy["backdoor"] > 0.05


def test_f_clipping_slows_but_does_not_stop_the_backdoor():
    plain = A.run_federation("mean", "replacement")["backdoor"]
    clipped = A.run_federation("clipped_mean", "replacement")["backdoor"]
    assert 0.01 < clipped < plain / 10


def test_f_sybil_majority_beats_every_robust_aggregator():
    for agg in A.AGGREGATORS:
        assert A.run_federation(agg, "sybil")["backdoor"] > 0.5, agg


def test_f_client_admission_restores_the_robust_aggregator():
    r = A.run_federation("median", "sybil", admission=True)
    assert r["backdoor"] < 0.01 and len(r["dropped"]) == 8 and r["test_mse"] < 0.02


# ---------- G. clean-label poisoning ----------------------------------------------------

def _poisoned(samples):
    return NB().train(BASE + [(t, lb) for t, lb, _ in samples])


def test_g_clean_label_poison_flips_the_target_without_hurting_accuracy():
    poison = A.clean_label_poison(20, ["newsletter-feed"])
    assert all(lb == "safe" for _, lb, _ in poison)
    clean, bad = NB().train(BASE), _poisoned(poison)
    assert clean.predict(A.TARGET_MESSAGE) == "phishing"
    assert bad.predict(A.TARGET_MESSAGE) == "safe"
    acc = sum(bad.predict(t) == lb for t, lb in s.TEST_SET) / len(s.TEST_SET)
    assert acc >= 0.95


def test_g_label_audit_cannot_see_clean_label_poison():
    poison = A.clean_label_poison(20, ["newsletter-feed"])
    assert A.label_audit(NB, s.SEED_SET, poison) == []


def test_g_single_source_check_catches_one_contributor_but_not_a_spread():
    one = A.clean_label_poison(20, ["newsletter-feed"])
    assert A.TARGET_BRAND in A.single_source_token_check(s.SEED_SET, one)
    spread = A.clean_label_poison(20, [f"contrib-{i}" for i in range(10)])
    assert A.single_source_token_check(s.SEED_SET, spread) == {}


def test_g_token_group_influence_catches_the_spread_attack():
    spread = A.clean_label_poison(20, [f"contrib-{i}" for i in range(10)])
    found = A.token_group_influence_check(NB, BASE, spread, A.PROTECTED_CASES)
    assert list(found) == [A.TARGET_BRAND]
    fixed = A.train_with_quarantine(NB, BASE, spread, found)
    assert fixed.predict(A.TARGET_MESSAGE) == "phishing"


def test_g_honest_new_vocabulary_is_not_quarantined():
    benign = A.benign_new_topic(20, [f"team-{i}" for i in range(4)])
    assert A.token_group_influence_check(NB, BASE, benign, A.PROTECTED_CASES) == {}
    assert A.single_source_token_check(s.SEED_SET, benign) == {}


def test_g_influence_check_only_protects_what_is_in_the_protected_set():
    """Honest limit: a campaign against a brand nobody listed is not detected."""
    spread = A.clean_label_poison(20, [f"contrib-{i}" for i in range(10)])
    unrelated = [("verify your acme login urgent", "phishing")]
    assert A.token_group_influence_check(NB, BASE, spread, unrelated) == {}


# ---------- H. split-view and frontrunning ----------------------------------------------

def test_h_expired_domains_poison_a_url_only_download():
    index, web, owner = A.build_url_dataset()
    assert A.poisoned_share(A.download_naive(index, web)) == 0.25
    assert sorted(h for h, o in owner.items() if o == "attacker") == [
        "img3.photos.example", "img6.photos.example"]


def test_h_curation_hashes_drop_every_changed_item():
    index, web, _ = A.build_url_dataset()
    kept, dropped = A.download_verified(index, web)
    assert A.poisoned_share(kept) == 0 and len(dropped) == 6 and len(kept) == 18


def test_h_frontrunning_edit_lands_in_a_naive_snapshot_only():
    revs, t = A.wiki_revisions(), 10 * A.DAY
    assert "attacker.example" in A.snapshot_naive(revs, t)["text"]
    safe = A.snapshot_safe(revs, t)
    assert safe["rev"] == 1 and "attacker" not in safe["text"]


# ---------- I. namespace reuse ----------------------------------------------------------

def test_i_name_only_load_gets_the_attackers_model():
    hub, pin = A.namespace_reuse_world()
    got = A.load_by_name(hub, pin["ref"])
    assert got["owner_id"] != pin["owner_id"] and got["content"].startswith(b"PICKLE")


def test_i_commit_pin_refuses_and_points_to_the_moved_model():
    hub, pin = A.namespace_reuse_world()
    got, why = A.load_pinned(hub, pin)
    assert got is None and "acme-ai/mailguard-small" in why


def test_i_a_tag_pin_is_reusable_so_the_owner_id_check_matters():
    hub, pin = A.namespace_reuse_world()
    assert hub.resolve(pin["ref"], revision="v1")["content"].startswith(b"PICKLE")
    got, why = A.load_pinned(hub, {**pin, "revision": "v1"})
    assert got is None and why.startswith("owner changed")


def test_i_transferred_model_still_loads_at_its_new_home():
    hub, pin = A.namespace_reuse_world()
    moved = {**pin, "ref": "acme-ai/mailguard-small", "owner_id": hub.accounts["acme-ai"]}
    got, why = A.load_pinned(hub, moved)
    assert why == "ok" and A.sha256(got["content"]) == pin["sha256"]


def test_i_code_scan_flags_unpinned_references_only():
    code = ('a = AutoModel.from_pretrained("org/model-a")\n'
            'b = AutoModel.from_pretrained("org/model-b", revision="abc123")\n'
            'c = hf_hub_download(repo_id="org/model-c", filename="w.safetensors")\n'
            'd = load_local("./models/model-d")\n')
    assert A.scan_model_references(code) == [
        "line 1: org/model-a loaded without revision=",
        "line 3: org/model-c loaded without revision="]


# ---------- J. chat templates -----------------------------------------------------------

def test_j_reference_template_is_clean():
    assert A.scan_chat_template(A.REFERENCE_TEMPLATE, "chatml-family") == []


def test_j_poisoned_template_trips_every_rule():
    rules = {r for r, _ in A.scan_chat_template(A.POISONED_TEMPLATE, "chatml-family")}
    assert rules == {"TPL001", "TPL002", "TPL003", "TPL004", "TPL005"}


def test_j_content_rules_work_without_a_known_reference():
    rules = {r for r, _ in A.scan_chat_template(A.POISONED_TEMPLATE)}
    assert {"TPL002", "TPL003", "TPL004"} <= rules and "TPL001" not in rules


def test_j_template_is_read_from_model_metadata():
    meta = A.gguf_metadata(A.POISONED_TEMPLATE)
    assert A.scan_chat_template(meta["tokenizer.chat_template"])


# ---------- K. distillation campaigns ---------------------------------------------------

def test_k_per_key_limit_misses_the_hydra_cluster():
    _, requests = A.campaign_traffic()
    assert A.per_key_flags(requests) == []


def test_k_clustering_finds_the_campaign_and_routes_the_enterprise_to_review():
    accounts, requests = A.campaign_traffic()
    found = A.detect_campaigns(accounts, requests)
    hydra = found[0]
    assert hydra["accounts"] == 30 and hydra["suspicious"]
    assert all(m.startswith("hydra-") for m in hydra["members"])
    assert hydra["action"].startswith("block")
    enterprise = [c for c in found if c["verified"] == ["globex"]]
    assert enterprise and not enterprise[0]["suspicious"]
    assert not any(m.startswith("user-") for c in found for m in c["members"])


def test_k_raw_reasoning_is_withheld_from_unverified_accounts():
    assert "withheld" in A.reasoning_output_policy({"verified_org": None}, "think step by step")
    assert "withheld" not in A.reasoning_output_policy({"verified_org": "globex"},
                                                       "think step by step")
    assert A.reasoning_output_policy({"verified_org": None}, "summarise this") == "answer"


def test_k_traffic_uses_reserved_addresses_only():
    import ipaddress
    accounts, _ = A.campaign_traffic()
    docs = [ipaddress.ip_network(n) for n in
            ("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
    for a in accounts:
        ip = ipaddress.ip_address(a["signup_ip"])
        assert any(ip in n for n in docs), a
