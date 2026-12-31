"""Tests: the synthetic-share gate caps AI-made rows, keeps feedback loops out of the labels,
and refuses an evaluation set the generator wrote. Plus the model-collapse toy."""

from aisec_lab import load_lab_module

g = load_lab_module(__file__, "synthetic_gate")
ROWS, PROV, HELD, EVAL_PROV = g.scenario()
RES = g.synthetic_share_gate(ROWS, PROV)


def reasons(code):
    return [rid for rid, why in RES.quarantined.items() if why.startswith(code)]


def test_scenario_has_all_three_ways_ai_data_gets_in():
    origins = {p.origin for p in PROV.values()}
    assert {g.HUMAN, g.SYNTHETIC, g.MODEL_LOG, g.MODEL_LABEL} <= origins
    assert sum(1 for r in ROWS if r.rid not in PROV) == 10  # the unflagged vendor file


def test_unflagged_rows_are_quarantined():
    assert sorted(reasons("SYN001")) == [f"vend-{i:04d}" for i in range(10)]


def test_recursive_synthetic_rows_are_quarantined():
    assert len(reasons("SYN002")) == 40
    assert all(PROV[rid].generation >= 2 for rid in reasons("SYN002"))


def test_model_decisions_need_a_person_before_they_become_labels():
    bad = reasons("SYN003")
    assert len(bad) == 20 and all(not PROV[rid].human_verified for rid in bad)
    kept = [r for r in RES.accepted if r.rid.startswith("auto-")]
    assert kept and all(PROV[r.rid].human_verified for r in kept)


def test_overall_and_per_label_caps_hold_on_the_accepted_set():
    assert RES.within_caps
    assert RES.shares["share_overall"] <= 0.20 + 1e-9
    assert all(v <= 0.30 + 1e-9 for k, v in RES.shares.items() if k.startswith("label_"))


def test_the_cap_never_drops_a_human_row():
    human = {rid for rid, p in PROV.items() if p.origin == g.HUMAN}
    assert human <= {r.rid for r in RES.accepted}


def test_without_caps_synthetic_rows_dominate_one_label():
    flat = g.synthetic_share_gate(ROWS, PROV, g.GateConfig(max_share=0.99, max_share_per_label=0.99))
    assert flat.shares["share_overall"] > 0.4 and flat.shares["label_fraud"] > 0.6


def test_low_diversity_synthetic_rows_raise_a_warning():
    assert any(rule == "SYN006" for rule, _ in RES.findings)
    human_only = [r for r in ROWS if PROV.get(r.rid) and PROV[r.rid].origin == g.HUMAN]
    assert not any(rule == "SYN006" for rule, _ in g.synthetic_share_gate(human_only, PROV).findings)


def test_eval_set_must_be_real_human_data():
    assert g.check_eval_set(HELD, EVAL_PROV) == []
    assert g.check_eval_set(g.synthetic_eval_set(), {})[0][0] == "SYN005"


def test_a_synthetic_test_set_hides_what_the_real_one_shows():
    gen_only = [r for r in ROWS if PROV.get(r.rid) and PROV[r.rid].origin == g.SYNTHETIC]
    assert g.accuracy(gen_only, g.synthetic_eval_set()) == 1.0
    assert g.accuracy(gen_only, HELD) < 0.75
    assert g.accuracy(RES.accepted, HELD) >= g.accuracy(ROWS, HELD)


def test_model_collapse_replace_loses_the_tail_and_never_gets_it_back():
    s = g.simulate_generations("replace")
    assert s == sorted(s, reverse=True) and s[-1] < s[0] * 0.6


def test_accumulating_real_data_keeps_the_tail_and_fresh_real_data_slows_the_loss():
    acc = g.simulate_generations("accumulate")
    fresh = g.simulate_generations("fresh_real")
    rep = g.simulate_generations("replace")
    assert len(set(acc)) == 1
    assert fresh[-1] > rep[-1]


def test_gate_is_deterministic():
    again = g.synthetic_share_gate(*g.scenario()[:2])
    assert again.quarantined == RES.quarantined and again.shares == RES.shares
