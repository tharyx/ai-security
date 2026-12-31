"""Tests: the poisoned-dataset recall drill finds every direct and indirect artefact, and the
pedigree walk catches an edited hop or a swapped file."""

from aisec_lab import load_lab_module

d = load_lab_module(__file__, "recall_drill")
LIN = d.sample_lineage()
R = d.recall_list(LIN, "ds:vendor-intent", ["3.1", "3.2"])
NODES = {i.node: i for i in R["recall"]}


def test_direct_hits_are_the_model_and_the_index_built_from_the_poisoned_versions():
    assert R["direct"] == ["index:kb-index@4", "model:support-ft@2"]


def test_every_indirect_path_is_followed():
    assert set(R["indirect"]) == {"adapter:support-lora-hi@1", "model:support-ft-q4@2", "model:triage-small@1",
                                  "model:merged-helpdesk@1", "ds:synthetic-faq@1", "model:faq-bot@1"}
    assert NODES["model:faq-bot@1"].hops == 3
    assert NODES["model:faq-bot@1"].path == ("ds:vendor-intent@3.1", "model:support-ft@2",
                                             "ds:synthetic-faq@1", "model:faq-bot@1")


def test_clean_version_and_unrelated_models_are_not_recalled():
    for clean in ("model:support-ft@1", "model:hr-ft@1", "model:base-llm@1", "ds:vendor-intent@3.0"):
        assert clean not in NODES


def test_isolate_list_has_every_endpoint_serving_an_affected_artefact():
    assert R["isolate"] == ["endpoint:faq", "endpoint:hr-assistant", "endpoint:kb-search",
                            "endpoint:support-chat", "endpoint:triage-api"]
    assert "endpoint:legacy-chat" not in R["isolate"]


def test_each_item_has_an_owner_and_a_relation_specific_action():
    assert all(i.owner and i.action for i in R["recall"])
    assert "re-distil" in NODES["model:triage-small@1"].action
    assert "re-merge" in NODES["model:merged-helpdesk@1"].action
    assert "synthetic" in NODES["model:faq-bot@1"].action


def test_rollback_target_is_the_last_clean_version_of_the_same_family():
    assert NODES["model:support-ft@2"].rollback_to == "model:support-ft@1"
    assert NODES["model:triage-small@1"].rollback_to == ""


def test_artefact_with_no_lineage_cannot_be_ruled_out():
    assert R["cannot_rule_out"] == ["model:mystery-ft@1"]


def test_notice_for_a_clean_version_recalls_nothing():
    r = d.recall_list(LIN, "ds:vendor-intent", ["3.0"])
    assert "model:support-ft@1" in {i.node for i in r["recall"]} and "model:support-ft@2" not in {i.node for i in r["recall"]}
    assert d.recall_list(LIN, "ds:vendor-intent", ["9.9"])["recall"] == []


def test_pedigree_walk_reaches_the_poisoned_root_and_verifies():
    chain = d.pedigree(LIN, "model:triage-small@1")
    assert {h["parent"] for h in chain} == {"model:support-ft@2", "ds:vendor-intent@3.1", "model:base-llm@1"}
    held = {n: m["sha256"] for n, m in LIN["nodes"].items()}
    assert d.verify_pedigree(LIN, "model:triage-small@1", held) == []


def test_pedigree_catches_an_edited_hop_and_a_swapped_file():
    lin = d.sample_lineage()
    hop = next(h for h in lin["hops"] if h["child"] == "model:triage-small@1")
    hop["relation"] = "fine_tune"  # someone rewrites history: "it was only a fine-tune"
    held = {n: m["sha256"] for n, m in lin["nodes"].items()}
    held["model:support-ft@2"] = d.fake_digest("swapped")
    problems = d.verify_pedigree(lin, "model:triage-small@1", held)
    assert any("record edited" in p for p in problems)
    assert any(p.startswith("model:support-ft@2: file hash differs") for p in problems)


def test_no_pedigree_is_a_problem_not_a_pass():
    assert d.verify_pedigree(LIN, "model:mystery-ft@1", {}) == ["model:mystery-ft@1: no pedigree recorded"]
