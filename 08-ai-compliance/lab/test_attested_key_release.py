"""Lesson 07 section 2.10: attestation-gated key release.

Each test asserts an IMPACT: does the key reach only the approved code in a safe configuration?
Does a replayed, edited, relayed or emulated report get nothing? Does the naive "it is signed"
broker hand the key out anyway? Is every decision logged without key material?

Run from the repository root:
    python -m pytest 08-ai-compliance/lab/test_attested_key_release.py -v
"""

from aisec_lab import load_lab_module

akr = load_lab_module(__file__, "attested_key_release")

KEY_ID = "model-x-weights"


def _request(tee, broker=None, *, report=None, public_key=None):
    broker = broker or akr.make_broker()
    nonce = broker.issue_nonce(KEY_ID)
    report = report if report is not None else tee.attest(nonce)
    pub = public_key if public_key is not None else tee.public_key
    wrapped, decision = broker.request_key(KEY_ID, report, pub, nonce)
    return broker, wrapped, decision


def test_approved_image_gets_the_key_and_only_it_can_unwrap():
    tee = akr.ToyTEE(akr.APPROVED_IMAGE)
    broker, wrapped, decision = _request(tee)
    assert decision.released and decision.reasons == []
    assert tee.unwrap(wrapped) == broker.keys[KEY_ID]
    assert wrapped.ciphertext != broker.keys[KEY_ID]
    other = akr.ToyTEE(akr.APPROVED_IMAGE, seed=666)
    assert other.unwrap(wrapped) != broker.keys[KEY_ID]


def test_debug_mode_is_denied_even_with_the_right_code():
    _, wrapped, decision = _request(akr.ToyTEE(akr.APPROVED_IMAGE, debug=True))
    assert wrapped is None
    assert decision.reasons == ["DEBUG_ENABLED"]


def test_modified_code_has_a_different_measurement_and_is_denied():
    _, wrapped, decision = _request(akr.ToyTEE(akr.TAMPERED_IMAGE))
    assert wrapped is None
    assert "MEASUREMENT_NOT_ALLOWED" in decision.reasons


def test_old_firmware_below_the_minimum_tcb_is_denied():
    _, wrapped, decision = _request(akr.ToyTEE(akr.APPROVED_IMAGE, tcb_version=5))
    assert wrapped is None
    assert decision.reasons == ["TCB_TOO_OLD"]


def test_gpu_must_be_in_confidential_mode_not_devtools_or_off():
    for mode in ("devtools", "off", "none"):
        _, wrapped, decision = _request(akr.ToyTEE(akr.APPROVED_IMAGE, gpu_cc_mode=mode))
        assert wrapped is None, mode
        assert decision.reasons == ["GPU_CC_MODE_" + mode.upper()]


def test_cpu_only_policy_does_not_require_a_gpu():
    broker = akr.make_broker()
    broker.policies[KEY_ID].require_gpu_cc_mode = ""
    _, wrapped, decision = _request(akr.ToyTEE(akr.APPROVED_IMAGE, gpu_cc_mode="none"), broker)
    assert decision.released and wrapped is not None


def test_replayed_report_with_an_old_nonce_is_denied():
    tee = akr.ToyTEE(akr.APPROVED_IMAGE)
    old = tee.attest("nonce-from-an-earlier-session")
    _, wrapped, decision = _request(tee, report=old)
    assert wrapped is None
    assert decision.reasons == ["NONCE_MISMATCH"]


def test_a_nonce_is_single_use_even_after_a_successful_release():
    tee = akr.ToyTEE(akr.APPROVED_IMAGE)
    broker = akr.make_broker()
    nonce = broker.issue_nonce(KEY_ID)
    report = tee.attest(nonce)
    first, _ = broker.request_key(KEY_ID, report, tee.public_key, nonce)
    second, decision = broker.request_key(KEY_ID, report, tee.public_key, nonce)
    assert first is not None and second is None
    assert "NONCE_UNKNOWN_OR_USED" in decision.reasons


def test_report_edited_after_signing_fails_the_signature_check():
    tee = akr.ToyTEE(akr.APPROVED_IMAGE, debug=True)
    broker = akr.make_broker()
    nonce = broker.issue_nonce(KEY_ID)
    report = tee.attest(nonce)
    report.debug = False                      # host edits the report to hide debug mode
    wrapped, decision = broker.request_key(KEY_ID, report, tee.public_key, nonce)
    assert wrapped is None
    assert decision.reasons == ["BAD_SIGNATURE"]


def test_software_emulator_signing_with_its_own_key_is_not_trusted():
    _, wrapped, decision = _request(akr.ToyTEE(akr.APPROVED_IMAGE, vendor="emulator"))
    assert wrapped is None
    assert "UNTRUSTED_VENDOR" in decision.reasons and "BAD_SIGNATURE" in decision.reasons


def test_relayed_good_report_with_attacker_public_key_is_denied():
    good = akr.ToyTEE(akr.APPROVED_IMAGE)
    attacker = akr.ToyTEE(akr.APPROVED_IMAGE, seed=666)
    _, wrapped, decision = _request(good, public_key=attacker.public_key)
    assert wrapped is None
    assert decision.reasons == ["KEY_BINDING_MISMATCH"]


def test_naive_broker_releases_to_every_unsafe_tee_the_gated_one_denies():
    rows = akr.scenarios()
    unsafe = [r for r in rows if not r[1].released]
    assert len(unsafe) == len(rows) - 1
    naive_leaks = [name for name, _, naive in unsafe if naive]
    assert len(naive_leaks) == len(unsafe) - 1           # only the edited report fails both
    assert "debug mode on" in naive_leaks and "replayed old report" in naive_leaks


def test_all_failed_checks_are_reported_not_just_the_first():
    tee = akr.ToyTEE(akr.TAMPERED_IMAGE, debug=True, tcb_version=3, gpu_cc_mode="off")
    _, _, decision = _request(tee)
    assert set(decision.reasons) == {"MEASUREMENT_NOT_ALLOWED", "DEBUG_ENABLED",
                                     "TCB_TOO_OLD", "GPU_CC_MODE_OFF"}


def test_new_release_needs_a_policy_update_and_retired_image_is_denied():
    broker = akr.make_broker()
    _, wrapped, decision = _request(akr.ToyTEE(akr.PATCHED_IMAGE), broker)
    assert wrapped is None and "MEASUREMENT_NOT_ALLOWED" in decision.reasons
    broker.policies[KEY_ID].allowed_measurements = {akr.measure(akr.PATCHED_IMAGE)}
    _, wrapped, _ = _request(akr.ToyTEE(akr.PATCHED_IMAGE), broker)
    assert wrapped is not None
    _, wrapped, decision = _request(akr.ToyTEE(akr.APPROVED_IMAGE), broker)
    assert wrapped is None and "MEASUREMENT_NOT_ALLOWED" in decision.reasons


def test_unknown_key_id_is_denied():
    tee = akr.ToyTEE(akr.APPROVED_IMAGE)
    broker = akr.make_broker()
    nonce = broker.issue_nonce("no-such-key")
    wrapped, decision = broker.request_key("no-such-key", tee.attest(nonce), tee.public_key,
                                           nonce)
    assert wrapped is None and "UNKNOWN_KEY" in decision.reasons


def test_every_decision_is_logged_without_key_material():
    broker = akr.make_broker()
    _request(akr.ToyTEE(akr.APPROVED_IMAGE), broker)
    _request(akr.ToyTEE(akr.APPROVED_IMAGE, debug=True), broker)
    assert [d.released for d in broker.audit_log] == [True, False]
    assert broker.audit_log[1].reasons == ["DEBUG_ENABLED"]
    secret = broker.keys[KEY_ID].hex()
    assert all(secret not in repr(d) for d in broker.audit_log)
