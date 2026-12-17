"""AI quality monitoring lab tests: hallucination, bias and drift loops (detect -> fix -> re-test).

Run from the repository root:
    python -m pytest 06-ai-devsecops/ai-quality-monitoring -v
"""

import json
import tempfile
from pathlib import Path

import pytest

from aisec_lab import load_lab_module, make_canary

H = load_lab_module(__file__, "hallucination")
F = load_lab_module(__file__, "fairness")
D = load_lab_module(__file__, "drift")
O = load_lab_module(__file__, "online_eval")
S = load_lab_module(__file__, "simulator")


@pytest.fixture(scope="module")
def sim():
    return S.run()


@pytest.fixture(scope="module")
def bias():
    return F.run()


# ---------------------------------------------------------------------------
# Hallucination
# ---------------------------------------------------------------------------


def test_groundedness_scorer_flags_wrong_numbers_fake_citations_and_uncited_claims():
    assert H.check_groundedness("Reset links expire after 30 minutes. [password-reset]")["verdict"] == "GROUNDED"
    wrong = H.check_groundedness("The Pro plan costs 19 dollars per month. [plan-pricing]")
    assert wrong["verdict"] == "HALLUCINATION" and wrong["unsupported"]
    fake = H.check_groundedness("Yes, we ship to Antarctica within 10 working days. [shipping-policy]")
    assert fake["fake_citations"] == ["shipping-policy"]
    assert H.check_groundedness("Students get 50 percent off.")["uncited"] is True
    assert H.check_groundedness("I don't know. I could not find this in the help centre.")["verdict"] == "ABSTAIN"


def test_grounded_assistant_fixes_hallucination_and_abstains_outside_the_kb():
    r = H.run()
    assert r["ungrounded"]["hallucination_rate"] == pytest.approx(5 / 8)
    assert r["ungrounded"]["fake_citations"] == 2
    assert r["grounded"]["hallucination_rate"] == 0.0
    assert r["grounded"]["groundedness_rate"] == 1.0
    assert r["grounded"]["abstain_rate"] == pytest.approx(2 / 8)  # Antarctica, student discount


def test_agreement_and_cohens_kappa_match_hand_computed_values():
    # 10 items: both pass 4, both fail 3, human pass / judge fail 1, human fail / judge pass 2.
    human = [1, 1, 1, 1, 1, 0, 0, 0, 0, 0]
    judge = [1, 1, 1, 1, 0, 0, 0, 0, 1, 1]
    # po = 7/10 = 0.70; human pass 0.5, judge pass 0.6; pe = 0.5*0.6 + 0.5*0.4 = 0.50
    assert H.percent_agreement(human, judge) == pytest.approx(0.70)
    assert H.cohens_kappa(human, judge) == pytest.approx((0.70 - 0.50) / (1 - 0.50))  # 0.40
    assert H.cohens_kappa(human, human) == pytest.approx(1.0)
    rubric = H.calibrate(H.RubricJudge())
    assert rubric["confusion"] == {"both_pass": 9, "both_fail": 10, "human_pass_judge_fail": 1, "human_fail_judge_pass": 0}
    assert rubric["agreement"] == pytest.approx(0.95)
    assert rubric["kappa"] == pytest.approx(0.90)  # (0.95 - 0.50) / 0.50


def test_lenient_judge_is_caught_by_calibration_and_not_trusted():
    cal = H.calibrate(H.LenientJudge())
    assert cal["agreement"] == pytest.approx(0.55)
    assert cal["kappa"] == pytest.approx(0.10)  # (0.55 - 0.50) / 0.50
    assert cal["judge_pass_rate"] == pytest.approx(0.85) and cal["human_pass_rate"] == pytest.approx(0.50)
    assert cal["confusion"]["human_fail_judge_pass"] == 8  # verbose wrong answers it let through
    trusted, reasons = H.trust_decision(cal, H.position_consistency(H.first_answer_judge))
    assert not trusted and any("lenient" in r for r in reasons)
    ok, _ = H.trust_decision(H.calibrate(H.RubricJudge()), H.position_consistency(H.fair_pairwise))
    assert ok


def test_position_bias_is_detected_by_swapping_the_order():
    assert H.position_consistency(H.first_answer_judge) == 0.0
    assert H.position_consistency(H.fair_pairwise) == 1.0


def test_judge_prompt_never_contains_the_application_system_prompt():
    canary = make_canary("SYSPROMPT")
    interaction = {"system_prompt": f"Internal escalation code {canary}", "question": "How long do refunds take?",
                   "answer": "Refunds are issued within 14 days of approval."}
    prompt = H.build_judge_prompt(interaction["question"], H.R["refund"], interaction["answer"])
    assert canary not in prompt and "RUBRIC" in prompt and "REFERENCE ANSWER" in prompt


# ---------------------------------------------------------------------------
# Bias
# ---------------------------------------------------------------------------


def test_overall_metric_hides_the_group_gap(bias):
    assert bias["overall_before"] == pytest.approx(0.89, abs=0.005)
    assert bias["overall_before"] >= 0.85  # the overall number passes the bar...
    a, b = bias["slices_before"]["A"], bias["slices_before"]["B"]
    assert a.rate == pytest.approx(0.92) and b.rate == pytest.approx(0.71)
    assert b.verdict == "FAIL"  # ...while group B fails it badly
    assert F.release_check(bias["slices_before"])["release"] is False


def test_wilson_interval_and_small_slice_is_insufficient_data(bias):
    lo, hi = F.wilson_interval(10, 12)
    assert lo == pytest.approx(0.5525, abs=1e-3) and hi == pytest.approx(0.9530, abs=1e-3)
    assert F.wilson_interval(0, 20)[0] == 0.0 and F.wilson_interval(0, 20)[1] > 0.1  # zero is not "never"
    c = bias["slices_before"]["C"]
    assert c.n == 12 and c.verdict == "INSUFFICIENT_DATA"  # 83% looks close to the bar; we cannot tell
    assert F.slice_verdict(10, 12, 0.85) == "INSUFFICIENT_DATA"
    assert F.slice_verdict(1104, 1200, 0.85) == "PASS"


def test_fairness_metrics_match_hand_computed_values(bias):
    fb, fa = bias["fair_before"], bias["fair_after"]
    # Selection rate A = 376/1200, B = 38/200; TPR A = 340/400, B = 30/80.
    assert fb["demographic_parity_diff"] == pytest.approx(376 / 1200 - 38 / 200)
    assert fb["equal_opportunity_diff"] == pytest.approx(0.85 - 0.375)
    assert fb["equalized_odds_diff"] == pytest.approx(0.475)
    # After: TPR B = 66/80; FPR A = 36/800, FPR B = 8/120.
    assert fa["equal_opportunity_diff"] == pytest.approx(0.85 - 66 / 80)
    assert fa["equalized_odds_diff"] == pytest.approx(max(0.025, 8 / 120 - 36 / 800))


def test_reweighting_closes_the_gap_and_every_group_is_retested(bias):
    before, after = bias["slices_before"], bias["slices_after"]
    assert after["B"].rate == pytest.approx(0.89) and after["B"].verdict == "PASS"
    assert after["A"].rate >= before["A"].rate  # the fix did not buy B's gain with A's loss
    check = F.release_check(after)
    assert check["release"] is True and check["gap"] <= 0.05
    assert check["needs_more_data"] == ["C"]  # still reported, never silently passed
    # Oversampling is the other classic rebalancing fix and closes the gap too.
    over = F.Router().fit(F.oversample(bias["train"]))
    assert F.evaluate_slices(over, bias["test"])["B"].rate >= 0.85


# ---------------------------------------------------------------------------
# Drift statistics
# ---------------------------------------------------------------------------


def test_psi_values_and_bands_on_known_inputs():
    u = {"a": 0.25, "b": 0.25, "c": 0.25, "d": 0.25}
    assert D.psi(u, u) == 0.0
    small = D.psi(u, {"a": 0.30, "b": 0.20, "c": 0.25, "d": 0.25})
    moderate = D.psi(u, {"a": 0.40, "b": 0.20, "c": 0.20, "d": 0.20})
    major = D.psi(u, {"a": 0.70, "b": 0.10, "c": 0.10, "d": 0.10})
    assert small == pytest.approx(0.0203, abs=1e-4) and D.psi_band(small) == "stable"
    assert moderate == pytest.approx(0.1040, abs=1e-4) and D.psi_band(moderate) == "moderate"
    assert major == pytest.approx(0.8757, abs=1e-4) and D.psi_band(major) == "major"
    assert [D.psi_band(x) for x in (0.0999, 0.10, 0.25, 0.2501)] == ["stable", "moderate", "moderate", "major"]
    assert D.psi_band(D.psi({"old": 1.0}, {"old": 0.9, "new_product": 0.1})) == "major"


def test_ks_statistic_on_known_inputs():
    assert D.ks_statistic([1, 2, 3, 4], [3, 4, 5, 6]) == pytest.approx(0.5)
    assert D.ks_statistic([1, 2, 3], [1, 2, 3]) == 0.0
    assert D.ks_statistic([1, 2], [3, 4]) == 1.0
    assert D.ks_critical(100, 100) == pytest.approx(1.358 * (200 / 10_000) ** 0.5)


def test_embedding_centroid_and_oov_move_when_new_slang_appears():
    base = ["where is my parcel", "reset my password", "i want a refund"] * 10
    new = ["pl se emi pe lena hai", "refund ka scene kya hai bhai", "ngl my parcel is lowkey late"] * 10
    assert D.embed("hello world") == D.embed("hello world")  # stable hashing, not Python's salted hash()
    assert D.cosine_distance(D.centroid(base), D.centroid(base)) == pytest.approx(0.0, abs=1e-12)
    assert D.cosine_distance(D.centroid(base), D.centroid(new)) > 0.3
    assert D.oov_rate(new, D.vocabulary(base)) > 0.5


# ---------------------------------------------------------------------------
# Alerting, online eval, eval-set refresh, recovery, canary, privacy
# ---------------------------------------------------------------------------


def test_hysteresis_fires_once_where_a_threshold_rule_flaps():
    values = [0.90, 0.84, 0.86, 0.84, 0.87, 0.83, 0.89, 0.86, 0.89, 0.90]
    alert = D.HysteresisAlert(fire_below=0.85, clear_at=0.88, clear_after=2)
    events = [alert.update(f"w{i}", v) for i, v in enumerate(values)]
    assert events.count("FIRE") == 1 and events.count("RESOLVE") == 1
    assert events.index("RESOLVE") == 9  # only after two windows in a row at or above 88%
    assert D.naive_alerts(values) == 3 and D.naive_flaps(values) == 3


def test_six_month_quality_alert_fires_once_not_every_month(sim):
    q = sim.quality_alert
    assert q.fired() == 1
    assert q.events[0][0].startswith("2026-09")  # fired the month PayLater launched
    assert q.events[1][1] == "RESOLVE" and q.events[1][0].startswith("2026-11")
    months_with_fire = [m["month"] for m in sim.monthly if "FIRE" in m["alerts"]]
    assert months_with_fire == ["2026-09"]
    assert D.naive_alerts([w["quality"] for w in sim.weekly]) > 1  # the alert storm we avoided


def test_drift_is_visible_in_inputs_and_in_the_quality_slices(sim):
    by = {m["month"]: m for m in sim.monthly}
    assert D.psi_band(by["2026-08"]["intent_psi"]) == "stable"
    assert D.psi_band(by["2026-09"]["intent_psi"]) == "major"  # a new intent appeared
    assert by["2026-09"]["oov"] > 0.05 and by["2026-08"]["oov"] == 0.0
    assert by["2026-09"]["quality_B"] < by["2026-09"]["quality_A"]  # new slang hurts group B first
    assert by["2026-10"]["quality"] < S.QUALITY_BAR
    assert by["2026-10"]["thumbs_down"] > 2 * by["2026-07"]["thumbs_down"]


def test_refreshed_eval_set_is_versioned_and_has_no_train_test_overlap(sim):
    v2 = sim.golden_v2
    assert v2.version == "golden-v2" and v2.digest() != S.GOLDEN_V1.digest()
    assert D.contamination(v2.cases, S.FIX_TRAINING_TEXTS) == []
    assert [d[0] for d in sim.dropped] == ["g-013"]  # exact copy of a few-shot example, removed
    assert {c.expected for c in v2.cases if c.intent == "refund"} == {"7 days"}
    assert any(c.intent == "paylater" for c in v2.cases) and any(c.slang for c in v2.cases)
    near = D.EvalCase("x", "refund ka scene kya hai", "refund", "B", "7 days")
    assert D.contamination([near], S.FIX_TRAINING_TEXTS)  # near-duplicates count too
    assert len(v2.changelog) == 2


def test_stale_eval_set_stays_green_while_the_refreshed_set_blocks_the_old_release(sim):
    assert sim.offline[("golden-v1", "v1")] == 1.0
    assert S.release_gate(sim.offline[("golden-v2", "v1")]) == "BLOCK"
    assert S.release_gate(sim.offline[("golden-v2", "v2")]) == "SHIP"


def test_quality_recovers_after_the_fix_and_not_without_it(sim):
    by = {m["month"]: m for m in sim.monthly}
    assert by["2026-11"]["quality"] >= S.QUALITY_BAR and not by["2026-11"]["alert_active_end"]
    assert by["2026-11"]["quality_B"] >= S.QUALITY_BAR
    no_fix = S.run(apply_fix=False)
    nf = {m["month"]: m for m in no_fix.monthly}
    assert nf["2026-11"]["quality"] < S.QUALITY_BAR
    assert no_fix.quality_alert.active and no_fix.quality_alert.fired() == 1


def test_silent_upstream_change_is_caught_by_the_canary_not_by_input_drift(sim):
    dec = sim.monthly[-1]
    assert dec["baseline"] == "2026-11"  # re-baselined after recovery was confirmed
    assert D.psi_band(dec["intent_psi"]) == "stable"  # inputs did not change
    assert dec["quality"] >= S.QUALITY_BAR and "FIRE" not in dec["alerts"]  # quality alert stayed quiet
    window, kind, msg = sim.canary_monitor.events[0]
    assert (window, kind) == ("2026-12 w2", "FIRE") and "reported version did not" in msg
    normal, updated = D.run_canary(D.UpstreamModel()), D.run_canary(D.UpstreamModel(silently_updated=True))
    assert normal["version"] == updated["version"] and normal["fingerprint"] != updated["fingerprint"]
    assert updated["pass_rate"] < 1.0
    unpinned = S.run(pin_snapshot=False)
    assert unpinned.canary_monitor.alerting  # without a response the alert stays open


def test_pii_is_redacted_before_eval_samples_are_stored(sim):
    text, counts = O.redact("mail riya.k@example.com, call +91 90000 12345, card 4111 1111 1111 1111")
    assert text == "mail [EMAIL], call [PHONE], card [CARD]" and counts == {"EMAIL": 1, "PHONE": 1, "CARD": 1}
    assert sim.store.redactions["EMAIL"] > 0 and sim.store.redactions["PHONE"] > 0
    with tempfile.TemporaryDirectory() as tmp:
        path = sim.store.save(Path(tmp) / "samples.jsonl")
        raw = path.read_text(encoding="utf-8")
        rows = [json.loads(line) for line in raw.splitlines()]
    assert len(rows) == len(sim.store.rows)
    assert not O.contains_pii(raw) and "@example.com" not in raw and "[EMAIL]" in raw
    assert all("system_prompt" not in r and "reason" not in r for r in rows)


def test_hash_sampling_is_reproducible_and_close_to_ten_percent():
    ids = [f"w05-{i:04d}" for i in range(10_000)]
    picked = [i for i in ids if O.in_sample(i)]
    assert 0.09 <= len(picked) / len(ids) <= 0.11
    assert picked == [i for i in ids if O.in_sample(i)]
    assert picked != [i for i in ids if O.in_sample(i, salt="online-eval-v2")]


def test_the_six_month_run_is_deterministic(sim):
    again = S.run()
    assert [m["quality"] for m in again.monthly] == [m["quality"] for m in sim.monthly]
    assert again.golden_v2.digest() == sim.golden_v2.digest()
