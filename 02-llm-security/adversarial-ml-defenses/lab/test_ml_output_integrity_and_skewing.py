"""OWASP ML Top 10 (2023) labs: ML09 Output Integrity Attack and ML08 Model Skewing.

Run from the repository root:
    python -m pytest 02-llm-security/adversarial-ml-defenses -v
"""

import secrets

from aisec_lab import load_lab_module

OI = load_lab_module(__file__, "output_integrity")
MS = load_lab_module(__file__, "model_skewing")


# ---------- ML09 output integrity -------------------------------------------------------

def _setup():
    key = secrets.token_bytes(32)
    clock = OI.Clock()
    return key, clock, OI.ModelService(key, clock=clock), OI.SecureConsumer(key, clock)


def test_ml09_honest_verdicts_are_accepted():
    _, _, svc, consumer = _setup()
    t_ok, t_fraud, _ = OI.transactions()
    assert consumer.decide(t_ok, svc.score(t_ok)) == ("approve", "verified")
    assert consumer.decide(t_fraud, svc.score(t_fraud)) == ("decline", "verified")


def test_ml09_vulnerable_consumer_approves_a_flipped_fraud_verdict():
    _, _, svc, _ = _setup()
    _, t_fraud, _ = OI.transactions()
    assert OI.VulnerableConsumer().decide(t_fraud, OI.flip_label(svc.score(t_fraud)))[0] == "approve"


def test_ml09_any_edit_breaks_the_mac_and_fails_closed():
    _, _, svc, consumer = _setup()
    _, t_fraud, _ = OI.transactions()
    for tamper in (OI.flip_label, OI.lower_score_and_label):
        decision, why = consumer.decide(t_fraud, tamper(svc.score(t_fraud)))
        assert decision == "hold" and "MAC" in why


def test_ml09_unsigned_messages_are_held():
    _, _, svc, consumer = _setup()
    _, t_fraud, _ = OI.transactions()
    assert consumer.decide(t_fraud, OI.strip_signature(svc.score(t_fraud)))[0] == "hold"


def test_ml09_a_valid_verdict_cannot_be_moved_to_another_transaction():
    _, _, svc, consumer = _setup()
    t_ok, t_fraud, _ = OI.transactions()
    decision, why = consumer.decide(t_fraud, svc.score(t_ok))
    assert decision == "hold" and "another transaction" in why


def test_ml09_changed_input_with_same_id_is_detected():
    _, _, svc, consumer = _setup()
    t_ok, _, _ = OI.transactions()
    msg = svc.score(t_ok)
    altered = dict(t_ok, amount=9000.0)
    assert consumer.decide(altered, msg)[0] == "hold"


def test_ml09_stale_and_replayed_verdicts_are_held():
    _, clock, svc, consumer = _setup()
    t_ok, _, t3 = OI.transactions()
    old = svc.score(t3)
    clock.t += OI.MAX_AGE_S + 1
    assert "stale" in consumer.decide(t3, old)[1]
    fresh = svc.score(t_ok)
    assert consumer.decide(t_ok, fresh)[0] == "approve"
    assert consumer.decide(t_ok, fresh) == ("hold", "replayed message")


def test_ml09_wrong_key_and_unapproved_model_are_rejected():
    key, clock, svc, consumer = _setup()
    _, t_fraud, _ = OI.transactions()
    forger = OI.ModelService(secrets.token_bytes(32), clock=clock)
    assert "MAC" in consumer.decide(t_fraud, forger.score(t_fraud))[1]
    shadow = OI.ModelService(key, model_version="fraud-v6-shadow", clock=clock)
    assert "unapproved model version" in consumer.decide(t_fraud, shadow.score(t_fraud))[1]


def test_ml09_value_checks_catch_a_signed_but_inconsistent_verdict():
    """Signing proves who sent it, not that it makes sense: validate values too."""
    key, clock, _, consumer = _setup()
    t_ok, _, _ = OI.transactions()
    body = {"txn_id": t_ok["txn_id"], "input_sha256": OI.input_hash(t_ok), "score": 0.95,
            "label": "ok", "model_version": "fraud-v7", "issued_at": clock(), "msg_id": "x-1"}
    import hashlib
    import hmac
    mac = hmac.new(key, OI.canonical(body), hashlib.sha256).hexdigest()
    assert consumer.decide(t_ok, {"body": body, "mac": mac}) == ("hold", "label does not match score")


def test_ml09_demo_shows_every_attack_approved_by_the_vulnerable_consumer_held_by_the_secure():
    rows = OI.run_demo()
    attacks = [r for r in rows if not r[0].startswith("honest")]
    assert all(r[3].startswith("hold") for r in attacks)
    assert sum(r[2] == "approve" for r in attacks) >= 4


# ---------- ML08 model skewing ----------------------------------------------------------

def test_ml08_feedback_skews_the_vulnerable_filter():
    r = MS.run("vulnerable")
    assert r["campaign_pass_before"] == 0.0 and r["campaign_pass"] == 1.0
    assert r["holdout"]["spam_recall"] < 0.8


def test_ml08_rate_limit_alone_is_not_enough():
    r = MS.run("secure", trust_weighting=False, contradiction_queue=False, drift_gate=False)
    assert r["campaign_pass"] > 0.5 and r["stats"]["rate_limited"] == 140


def test_ml08_trust_weighting_with_rate_limit_holds_this_attack():
    r = MS.run("secure", contradiction_queue=False, drift_gate=False)
    assert r["campaign_pass"] == 0.0 and r["newsletter"] == "ham"


def test_ml08_drift_gate_rejects_the_batch_but_loses_the_honest_correction():
    r = MS.run("secure", rate_limit=None, trust_weighting=False, contradiction_queue=False)
    assert r["stats"].get("batch_rejected") == 1 and r["alerts"]
    assert r["campaign_pass"] == 0.0
    assert r["newsletter"] == "spam"   # the trusted users' fix was thrown away with the batch


def test_ml08_all_layers_block_the_attack_and_learn_the_honest_correction():
    r = MS.run("secure")
    assert r["campaign_pass"] == 0.0 and r["holdout"]["spam_recall"] == 1.0
    assert r["newsletter"] == "ham"
    assert r["queued"] == 60 and "batch_rejected" not in r["stats"]


def test_ml08_holdout_is_never_trained_on():
    f = MS.SecureOnlineFilter(MS.base_training(), MS.holdout())
    accounts, events = MS.feedback_stream()
    held = list(f.holdout)
    f.process(accounts, events)
    assert f.holdout == held


def test_ml08_patient_attacker_with_aged_accounts_is_a_residual_risk():
    """Accounts that waited 30 days count for 0.5; without the queue and gate they win."""
    accounts, events = MS.feedback_stream()
    for a in accounts.values():
        if a.account_id.startswith("new-"):
            a.age_days = 45
    f = MS.SecureOnlineFilter(MS.base_training(), MS.holdout(), rate_limit=None,
                              contradiction_queue=False, drift_gate=False)
    f.process(accounts, events)
    assert MS.campaign_pass_rate(f.model) > 0.5
    g = MS.SecureOnlineFilter(MS.base_training(), MS.holdout(), rate_limit=None,
                              contradiction_queue=False)
    g.process(accounts, events)
    assert MS.campaign_pass_rate(g.model) == 0.0 and g.alerts
