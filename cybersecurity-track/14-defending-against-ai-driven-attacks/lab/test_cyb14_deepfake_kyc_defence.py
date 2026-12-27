"""Tests for module 14 lesson 06 (deepfakes, liveness and KYC fraud). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider
"""

import json
import os
import tempfile

import pytest

from aisec_lab import load_lab_module

kyc = load_lab_module(__file__, "deepfake_kyc_sessions")
pad = load_lab_module(__file__, "deepfake_pad_metrics")
pay = load_lab_module(__file__, "deepfake_payment_controls")

HQ_DEEPFAKES = {"D2", "D3", "D4"}


# ---- (d) KYC pipeline ------------------------------------------------------------------

def test_high_quality_deepfakes_beat_the_detector_only_policy():
    sc = kyc.scorecard(kyc.run_detector_only())
    assert HQ_DEEPFAKES <= set(sc["attacks_accepted"])
    assert "R1" in sc["attacks_accepted"]            # a replay of real footage scores as "real"


def test_layered_policy_accepts_no_attack():
    sc = kyc.scorecard(kyc.run_layered())
    assert sc["attacks_accepted"] == []
    assert HQ_DEEPFAKES | {"R1"} <= set(sc["attacks_stopped"])


def test_layered_policy_never_hard_rejects_a_genuine_customer():
    sc = kyc.scorecard(kyc.run_layered())
    assert sc["genuine_rejected"] == []
    assert set(sc["genuine_review"]) == {"G3", "G4"}  # bad light -> human; no attestation -> step-up


def test_detector_only_false_rejects_a_genuine_customer():
    assert kyc.scorecard(kyc.run_detector_only())["genuine_rejected"] == ["G3"]


def test_every_layer_is_needed():
    abl = kyc.ablation()
    assert abl == {"device_integrity": ["D3"], "camera_source": ["D2"],
                   "replay": ["R1"], "challenge": ["D4"]}


def test_virtual_camera_is_an_injection_reject_even_with_a_perfect_score():
    s = next(x for x in kyc.SESSIONS if x.sid == "D2")
    d = kyc.LayeredPolicy().decide(s)
    assert d.outcome == "reject" and any("injection" in r for r in d.reasons)


def test_replay_is_caught_by_hash_or_nonce():
    pol = kyc.LayeredPolicy()
    g2 = next(x for x in kyc.SESSIONS if x.sid == "G2")
    assert pol.decide(g2).outcome == "accept"
    same_nonce_new_bytes = kyc._s("R2", "replay with re-encoded video", "injection", 0.05, True,
                                  "physical", "attested", stream="FAKE-STREAM:re-encoded", nonce="nonce-G2")
    assert pol.decide(same_nonce_new_bytes).outcome == "reject"


def test_replay_check_needs_history():
    r1 = next(x for x in kyc.SESSIONS if x.sid == "R1")
    assert kyc.LayeredPolicy().decide(r1).outcome == "accept"   # fresh policy has never seen G2


def test_unknown_layer_name_is_rejected():
    with pytest.raises(ValueError):
        kyc.LayeredPolicy({"vibes"})


# ---- (e) APCER / BPCER -------------------------------------------------------------------

def test_apcer_and_bpcer_definitions_on_a_hand_made_set():
    bona = [0.1, 0.2, 0.6, 0.3]                        # one genuine user scores 0.6
    attacks = {"print": [0.9, 0.8], "mask": [0.4, 0.7]}
    assert pad.bpcer(bona, 0.5) == 0.25               # 1 of 4 genuine rejected
    assert pad.apcer(attacks, 0.5) == {"print": 0.0, "mask": 0.5}
    assert pad.apcer_max(attacks, 0.5) == 0.5


def test_dataset_is_deterministic():
    assert pad.make_dataset() == pad.make_dataset()


def test_trade_off_moves_in_opposite_directions():
    bona, attacks = pad.make_dataset()
    c = pad.curve(bona, attacks)
    apcers, bpcers = [a for _, a, _ in c], [b for _, _, b in c]
    assert apcers == sorted(apcers)                   # higher threshold -> more attacks accepted
    assert bpcers == sorted(bpcers, reverse=True)     # higher threshold -> fewer genuine rejected


def test_no_threshold_makes_both_errors_zero():
    bona, attacks = pad.make_dataset()
    assert all(a > 0 or b > 0 for _, a, b in pad.curve(bona, attacks, [i / 100 for i in range(101)]))


def test_average_apcer_hides_the_worst_species():
    bona, attacks = pad.make_dataset()
    per = pad.apcer(attacks, 0.5)
    assert max(per, key=per.get) == "mask"
    assert pad.apcer_max(attacks, 0.5) > 2 * pad.apcer_average(attacks, 0.5)


def test_tight_apcer_target_costs_genuine_users():
    bona, attacks = pad.make_dataset()
    _, b5 = pad.bpcer_at_apcer(bona, attacks, 0.05)
    _, b10 = pad.bpcer_at_apcer(bona, attacks, 0.10)
    assert b5 > b10 > 0


def test_curve_can_be_exported_for_a_report():
    bona, attacks = pad.make_dataset()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "pad_curve.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(pad.curve(bona, attacks), fh)
        with open(path, encoding="utf-8") as fh:
            assert len(json.load(fh)) == 19


# ---- (f) voice-clone payment request ----------------------------------------------------------

APPROVERS = ["fin-approver-1", "fin-controller"]


def test_naive_policy_pays_the_voice_clone():
    assert pay.naive_policy(pay.VOICE_CLONE_CFO).status == "paid"


def test_callback_to_directory_blocks_the_voice_clone_and_opens_an_incident():
    out = pay.controlled_policy(pay.VOICE_CLONE_CFO, APPROVERS)
    assert out.status == "blocked" and out.raise_incident
    assert any("directory number" in c and "denied" in c for c in out.checks)


def test_genuine_request_still_gets_paid():
    assert pay.controlled_policy(pay.GENUINE_CFO, APPROVERS).status == "paid"


def test_callback_to_the_number_in_the_request_is_worthless():
    out = pay.controlled_policy(pay.VOICE_CLONE_CFO, APPROVERS, callback_to_given_number=True)
    assert any("given by the caller" in c and "confirmed" in c for c in out.checks)
    assert out.status != "paid"                       # only the new-payee hold is left standing


def test_dual_approval_needs_two_distinct_approvers_other_than_the_requester():
    ok, _ = pay.dual_approval_ok(pay.GENUINE_CFO, ["fin-approver-1", "fin-approver-1", "cfo"])
    assert not ok
    assert pay.controlled_policy(pay.GENUINE_CFO, ["fin-approver-1"]).status == "held"


def test_voice_match_does_not_change_the_controlled_outcome():
    weak = pay.PaymentRequest(**{**pay.VOICE_CLONE_CFO.__dict__, "voice_match": 0.10})
    assert (pay.controlled_policy(weak, APPROVERS).status
            == pay.controlled_policy(pay.VOICE_CLONE_CFO, APPROVERS).status == "blocked")


def test_indian_amount_format():
    assert pay.fmt_inr(48_000_000) == "Rs 4,80,00,000"
    assert pay.fmt_inr(1_200_000) == "Rs 12,00,000"
    assert pay.fmt_inr(999) == "Rs 999"
