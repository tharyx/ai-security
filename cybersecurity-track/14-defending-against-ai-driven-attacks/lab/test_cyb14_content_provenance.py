"""Tests for module 14 lesson 06, section 2.8 (content provenance as one signal). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider -k provenance

Toy C2PA-style manifests over FAKE assets.
"""

import copy

from aisec_lab import load_lab_module

cp = load_lab_module(__file__, "content_provenance")

PHOTO = b"FAKE-JPEG: test capture"


def cam_manifest(asset=PHOTO):
    return cp.sign(asset, "camera-maker.example", "ExampleCam firmware 4.2",
                   {"action": "captured", "digital_source_type": "digitalCapture"})


def by_name():
    return {name: (asset, m, wm) for name, asset, m, wm in cp.samples()}


def test_signed_capture_verifies():
    r = cp.verify(PHOTO, cam_manifest())
    assert r.status == "VERIFIED" and not r.ai_declared


def test_changing_one_byte_of_the_asset_is_detected():
    m = cam_manifest()
    assert cp.verify(PHOTO + b".", m).status == "TAMPERED"


def test_editing_the_manifest_text_breaks_the_signature():
    m = cam_manifest()
    m["assertions"]["action"] = "captured live at branch 12"
    r = cp.verify(PHOTO, m)
    assert r.status == "TAMPERED" and "signature" in r.detail


def test_missing_manifest_is_unknown_not_fake():
    r = cp.verify(PHOTO, None)
    weight, advice = cp.fraud_signal(r)
    assert r.status == "NO_MANIFEST" and weight == 0 and "UNKNOWN" in advice


def test_a_valid_signature_from_an_untrusted_signer_is_not_trusted():
    m = cp.sign(PHOTO, "studio-unknown.example", "Unknown tool", {"action": "captured"})
    assert cp.verify(PHOTO, m).status == "UNTRUSTED_SIGNER"
    assert cp.verify(PHOTO, m, trusted=cp.TRUSTED_SIGNERS | {"studio-unknown.example"}).status == "VERIFIED"


def test_ingredient_chain_verifies_and_an_untrusted_ingredient_breaks_it():
    s = by_name()
    asset, m, _ = s["cropped by a newsroom (ingredient chain)"]
    assert cp.verify(asset, m).status == "VERIFIED"
    asset, m, _ = s["trusted crop of an untrusted source"]
    r = cp.verify(asset, m)
    assert r.status == "BROKEN_CHAIN" and "studio-unknown.example" in r.detail


def test_swapping_an_ingredient_manifest_is_detected():
    asset, m, _ = by_name()["cropped by a newsroom (ingredient chain)"]
    m = copy.deepcopy(m)
    m["ingredients"][0]["manifest"]["claim_generator"] = "ExampleCam firmware 9.9"
    assert cp.verify(asset, m).status in ("TAMPERED", "BROKEN_CHAIN")


def test_ai_declared_in_a_verified_manifest_is_the_strongest_signal():
    asset, m, wm = by_name()["AI image, signed as AI"]
    r = cp.verify(asset, m)
    assert r.ai_declared and cp.fraud_signal(r, wm)[0] == 3


def test_watermark_detected_flags_ai_even_when_the_manifest_lies():
    asset, m, wm = by_name()["AI image re-signed as 'captured' by unknown signer"]
    r = cp.verify(asset, m)
    assert r.status == "UNTRUSTED_SIGNER" and not r.ai_declared
    assert cp.fraud_signal(r, wm)[0] == 3


def test_watermark_not_detected_does_not_make_content_trusted():
    assert cp.fraud_signal(cp.verify(PHOTO, None), "not_detected")[0] == 0     # still UNKNOWN
    assert "UNKNOWN" in cp.fraud_signal(cp.verify(PHOTO, None), "not_detected")[1]


def test_verified_is_never_advice_to_skip_the_other_layers():
    weight, advice = cp.fraud_signal(cp.verify(PHOTO, cam_manifest()))
    assert weight == 0 and "liveness" in advice


def test_samples_cover_every_status():
    statuses = {cp.verify(a, m).status for _, a, m, _ in cp.samples()}
    assert statuses == {"VERIFIED", "TAMPERED", "UNTRUSTED_SIGNER", "BROKEN_CHAIN", "NO_MANIFEST"}
