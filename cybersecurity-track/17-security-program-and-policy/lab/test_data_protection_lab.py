"""Tests for data_protection.py (lesson 03, sections 2.8 to 2.11). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/17-security-program-and-policy -p no:cacheprovider -k data_protection
"""

import base64
import random

import pytest

from aisec_lab import load_lab_module

dp = load_lab_module(__file__, "data_protection")


def fresh():
    return dp.sample_record(), dp.TokenVault(), dp.demo_key()


def test_structure_types_and_unknown_default():
    assert dp.structure_of("table_row") == "structured"
    assert dp.structure_of("log_line") == "semi-structured"
    assert dp.structure_of("chat_message") == "unstructured"
    assert dp.structure_of("hologram") == "unstructured"


def test_fake_pan_passes_luhn_and_is_deterministic():
    a = dp.make_fake_pan(random.Random(1))
    b = dp.make_fake_pan(random.Random(1))
    assert a == b and len(a) == 16 and dp.luhn_ok(a) and a.startswith("400000")


def test_token_keeps_length_and_last_four_but_fails_luhn():
    rec, vault, _ = fresh()
    tok = vault.tokenize(rec["pan"])
    assert len(tok) == len(rec["pan"]) and tok[-4:] == rec["pan"][-4:]
    assert tok != rec["pan"] and not dp.luhn_ok(tok)


def test_tokens_never_pass_luhn_across_many_values():
    vault = dp.TokenVault(seed=3)
    rng = random.Random(99)
    for _ in range(300):
        assert not dp.luhn_ok(vault.tokenize(dp.make_fake_pan(rng)))


def test_tokenisation_is_deterministic_and_unique():
    vault = dp.TokenVault()
    rng = random.Random(5)
    p1, p2 = dp.make_fake_pan(rng), dp.make_fake_pan(rng)
    assert vault.tokenize(p1) == vault.tokenize(p1)
    assert vault.tokenize(p1) != vault.tokenize(p2)


def test_detokenize_allowed_role_and_audit():
    rec, vault, _ = fresh()
    tok = vault.tokenize(rec["pan"])
    assert vault.detokenize(tok, "payments-service") == rec["pan"]
    assert vault.audit == [{"role": "payments-service", "token_last4": tok[-4:], "allowed": True}]


def test_detokenize_denied_role_is_blocked_and_still_logged():
    rec, vault, _ = fresh()
    tok = vault.tokenize(rec["pan"])
    with pytest.raises(PermissionError):
        vault.detokenize(tok, "support-agent")
    assert vault.audit[-1]["allowed"] is False


def test_static_masks_show_only_what_is_needed():
    rec, _, _ = fresh()
    assert dp.mask_pan(rec["pan"]) == "*" * 12 + rec["pan"][-4:]
    assert dp.mask_email("alice@contoso.example") == "a***@contoso.example"
    assert dp.mask_phone("+1-555-0101").endswith("01") and "555" not in dp.mask_phone("+1-555-0101")


def test_support_view_masks_and_fraud_view_tokenises():
    rec, vault, key = fresh()
    support = dp.view(rec, "support-agent", vault, key)
    fraud = dp.view(rec, "fraud-analyst", vault, key)
    assert support["pan"] == dp.mask_pan(rec["pan"])
    assert fraud["pan"] == vault.tokenize(rec["pan"]) and fraud["pan"] != rec["pan"]


def test_data_scientist_gets_linkable_pseudonyms_only():
    rec, vault, key = fresh()
    v1 = dp.view(rec, "data-scientist", vault, key)
    other = dict(rec, id="C-0002", email="ALICE@contoso.example ")
    v2 = dp.view(other, "data-scientist", vault, key)
    assert set(v1) == {"id", "email"}
    assert v1["email"] == v2["email"]          # same person, same pseudonym: joins still work


def test_unknown_role_gets_nothing_by_default():
    rec, vault, key = fresh()
    assert dp.view(rec, "intern", vault, key) == {"id": rec["id"]}


def test_plain_hash_of_small_space_is_reversible():
    h = dp.plain_hash("E4821")
    assert dp.reverse_by_enumeration(h, dp.employee_ids()) == "E4821"


def test_keyed_pseudonym_cannot_be_enumerated_without_the_key():
    p = dp.pseudonymise("E4821", dp.demo_key())
    wrong_key = b"some-other-key"
    assert all(dp.pseudonymise(c, wrong_key) != p for c in dp.employee_ids())
    assert dp.pseudonymise("E4821", wrong_key) != p


def test_encoding_is_not_protection():
    enc = base64.b64encode(b"alice@contoso.example")
    assert base64.b64decode(enc) == b"alice@contoso.example"
    row = [r for r in dp.COMPARISON if r[0].startswith("encoding")][0]
    assert "not protection" in row[4]


def test_residency_checks_every_copy_including_backups():
    store = {"name": "kyc", "classification": "Restricted", "primary": "IN",
             "replicas": ["IN"], "backups": ["SG"]}
    found = dp.check_store(store)
    assert len(found) == 1 and "SG" in found[0]
    assert dp.check_store(dict(store, backups=["IN"])) == []
    assert dp.check_store({"name": "wiki", "classification": "Internal", "primary": "US"}) == []


def test_geofenced_access_decisions():
    assert dp.access_decision("Restricted", "192.0.2.10") == "allow"
    assert dp.access_decision("Restricted", "203.0.113.5") == "deny"
    assert dp.access_decision("Confidential", "198.51.100.7") == "allow"
    assert dp.access_decision("Restricted", "100.64.0.9") == "step-up"
    assert dp.access_decision("Public", "203.0.113.5") == "allow"
