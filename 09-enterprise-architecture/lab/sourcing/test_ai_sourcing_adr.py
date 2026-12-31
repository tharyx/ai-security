"""Build-vs-buy ADR and key ownership checks (lesson 05 sections 2.9 and 2.10).

Run from the repository root:
    python -m pytest 09-enterprise-architecture/lab/sourcing -v
"""

import copy

import pytest

from aisec_lab import load_lab_module

adr = load_lab_module(__file__, "ai_sourcing_adr")
DATA = adr.load()


def fresh():
    return copy.deepcopy(DATA)


def key_codes(plan):
    return [(c, i) for c, i, _ in adr.check_key_plan(plan)]


def test_naive_scoring_picks_an_option_that_breaks_residency():
    assert adr.naive_best_score(DATA) == "OPT-1"
    result = adr.evaluate_options(DATA)
    assert "OPT-1" in result["ruled_out"] and result["decision"] == "OPT-2"


def test_hard_limits_are_applied_before_any_score():
    data = fresh()
    opt1 = data["options"][0]
    opt1["scores"] = {k: 5 for k in opt1["scores"]}  # a perfect score does not rescue it
    result = adr.evaluate_options(data)
    assert result["decision"] != "OPT-1"
    assert [c for c, _ in result["ruled_out"]["OPT-1"]] == ["SRC-01", "SRC-04"]


def test_each_hard_limit_has_its_own_code():
    result = adr.evaluate_options(DATA)
    assert [c for c, _ in result["ruled_out"]["OPT-4"]] == ["SRC-03", "SRC-04", "SRC-05"]
    data = fresh()
    data["requirement"]["data_class"] = "restricted"
    assert "SRC-02" in [c for c, _ in adr.evaluate_options(data)["ruled_out"]["OPT-2"]]


def test_unknown_regions_count_as_outside():
    data = fresh()
    data["options"][1]["processing_regions"] = []
    assert "OPT-2" in adr.evaluate_options(data)["ruled_out"]


def test_weights_must_add_up_and_every_criterion_must_be_scored():
    with pytest.raises(ValueError):
        adr.weighted_score({"security": 0.5, "cost": 0.4}, {"security": 5, "cost": 5})
    with pytest.raises(ValueError):
        adr.weighted_score({"security": 0.5, "cost": 0.5}, {"security": 5})
    assert adr.weighted_score({"security": 0.5, "cost": 0.5}, {"security": 4, "cost": 2}) == 3.0


def test_vendor_accountability_claim_is_noted_not_believed():
    result = adr.evaluate_options(DATA)
    assert any("buyer stays accountable" in n for n in result["notes"])


def test_no_eligible_option_means_no_decision():
    data = fresh()
    data["requirement"]["allowed_regions"] = ["antarctica-1"]
    result = adr.evaluate_options(data)
    assert result["decision"] is None and result["ranking"] == []
    assert "none eligible" in adr.render_adr(data, result)


def test_adr_lists_ruled_out_options_with_reasons_and_has_owner_and_review_date():
    text = adr.render_adr(DATA, adr.evaluate_options(DATA))
    assert "Ruled out first" in text and "SRC-01" in text and "Review by:" in text and "Owner:" in text


def test_key_plan_finds_every_problem_in_the_fixture():
    assert key_codes(DATA["key_plan"]) == [
        ("KEY-01", "vector-index"), ("KEY-05", "k-shared"), ("KEY-02", "k-weights"),
        ("KEY-03", "k-weights"), ("KEY-06", "k-weights"), ("KEY-04", "runbook"),
    ]


def test_fixed_key_plan_is_clean():
    plan = fresh()["key_plan"]
    plan["stores"][1]["key_id"] = "k-vectors"
    plan["keys"]["k-vectors"] = {"model": "customer_managed", "admins": ["grp-key-admins"],
                                 "users": ["mi-hr-assistant"], "deletion_protection": True}
    w = plan["keys"]["k-weights"]
    w.update(external_ha=True, backup_tested=True, admins=["grp-key-admins"])
    plan["leak_runbook"] = ["contain", "scope", "re_encrypt", "verify"]
    assert adr.check_key_plan(plan) == []


def test_rotation_is_not_recovery_and_deletion_protection_matters():
    plan = fresh()["key_plan"]
    plan["keys"]["k-logs"]["deletion_protection"] = False
    assert ("KEY-03", "k-logs") in key_codes(plan)


@pytest.mark.parametrize("steps,ok", [
    (["contain", "scope", "rotate"], True),
    (["contain", "scope", "re_encrypt", "notify"], True),
    (["scope", "contain", "rotate"], False),
    (["contain", "rotate"], False),
    (["rotate"], False),
])
def test_key_leak_runbook_order(steps, ok):
    plan = fresh()["key_plan"]
    plan["leak_runbook"] = steps
    assert (("KEY-04", "runbook") not in key_codes(plan)) is ok
