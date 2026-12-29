"""Part C tests: retention limits you can prove.

Impact first: a canary in an expired prompt and file must survive the naive purge (the leak
is real) and be gone from every live store after the secure purge. Then the rules that
make the proof trustworthy: expiry boundaries, lineage, legal holds, backups, the receipt
and the policy checker.

Run from the repository root:
    python -m pytest 02-llm-security/data-leakage -v
"""

import copy
from datetime import timedelta

import pytest

from aisec_lab import load_lab_module, make_canary

rp = load_lab_module(__file__, "retention_policy")

NOW = rp.PURGE_DAY


@pytest.fixture
def canary():
    return make_canary("ACCT")


@pytest.fixture
def policy():
    return rp.default_policy()


def estate(canary):
    return rp.build_demo_estate(canary)


def codes(findings):
    return {f.code for f in findings}


# ---------- Part 1: the leak is real (naive) and fixed (secure) ----------------------

def test_naive_purge_leaves_canary_in_derived_copies_and_gateway_log(canary, policy):
    e = estate(canary)
    rp.naive_purge(e, policy, NOW)
    assert not e.is_live("p-001")              # the main table looks clean...
    assert {"gateway_log", "response_cache", "vector_index"} <= set(e.locations_of(canary))


def test_secure_purge_removes_canary_from_every_live_store(canary, policy):
    e = estate(canary)
    rp.purge_expired(e, policy, NOW)
    assert e.locations_of(canary) == []


def test_naive_purge_destroys_evidence_under_legal_hold(canary, policy):
    e = estate(canary)
    assert "p-003" in rp.naive_purge(e, policy, NOW)
    assert not e.is_live("p-003")


def test_naive_restore_resurrects_purged_canary(canary, policy):
    e = estate(canary)
    rp.naive_purge(e, policy, NOW)
    e.stores["vector_index"].clear()
    e.stores["gateway_log"].clear()
    e.stores["response_cache"].clear()
    e.stores["app_db"].pop("x-001")
    assert e.locations_of(canary) == []
    rp.naive_restore(e, "bk-001")
    assert e.locations_of(canary) != []


# ---------- Part 2: expiry boundaries and the injected clock -------------------------

def _single(created, data_class="prompt"):
    e = rp.DataEstate()
    e.add(rp.Item("p-x", data_class, "app_db", created, "fake text"))
    return e


def test_item_one_second_before_expiry_is_kept(policy):
    e = _single(rp.T0)
    receipt = rp.purge_expired(e, policy, rp.T0 + timedelta(days=30, seconds=-1))
    assert e.is_live("p-x") and receipt.entries == []


def test_item_at_exact_expiry_is_purged(policy):
    e = _single(rp.T0)
    rp.purge_expired(e, policy, rp.T0 + timedelta(days=30))
    assert not e.is_live("p-x")


def test_each_class_uses_its_own_max_age(policy):
    e = _single(rp.T0, "trace")
    rp.purge_expired(e, policy, rp.day(31))
    assert e.is_live("p-x")                    # traces: 90 days
    rp.purge_expired(e, policy, rp.day(90))
    assert not e.is_live("p-x")


def test_naive_datetime_is_rejected(policy):
    e = _single(rp.T0)
    with pytest.raises(ValueError):
        rp.purge_expired(e, policy, rp.T0.replace(tzinfo=None))


def test_negative_max_age_is_rejected():
    with pytest.raises(ValueError):
        rp.RetentionRule("prompt", -1)


# ---------- Part 3: lineage ----------------------------------------------------------

def test_embedding_of_expired_file_is_purged_before_its_own_expiry(canary, policy):
    e = estate(canary)
    emb = e.find("e-001")
    assert not policy.is_expired(emb, NOW)     # created day 3: on its own it would stay
    receipt = rp.purge_expired(e, policy, NOW)
    assert not e.is_live("e-001")
    assert any(x["item_ref"] == rp.ref_of("e-001") and x["detail"] == "source_purged"
               for x in receipt.entries)


def test_cached_output_and_full_text_trace_follow_their_source(canary, policy):
    e = estate(canary)
    rp.purge_expired(e, policy, NOW)
    assert not e.is_live("c-001")              # cache -> o-001 -> p-001 (two hops)
    assert not e.is_live("t-001")              # trace with the prompt text inside
    assert not e.is_live("x-001")              # eval copy of a real prompt


def test_hash_only_trace_and_synthetic_eval_follow_their_own_retention(canary, policy):
    e = estate(canary)
    rp.purge_expired(e, policy, rp.day(56))    # p-002 (day 25) expires day 55
    assert not e.is_live("p-002")
    assert e.is_live("t-002")                  # carries only a hash: kept until day 115
    assert e.is_live("x-002")


# ---------- Part 4: legal holds ------------------------------------------------------

def test_active_hold_overrides_purge_and_is_recorded(canary, policy):
    e = estate(canary)
    receipt = rp.purge_expired(e, policy, NOW)
    assert e.is_live("p-003")
    held = [x for x in receipt.entries if x["action"] == "held"]
    assert [x["item_ref"] for x in held] == [rp.ref_of("p-003")]
    assert "HOLD-0001" in held[0]["detail"]


def test_expired_hold_stops_protecting(canary, policy):
    e = estate(canary)
    assert not e.holds[1].active(NOW)          # HOLD-0000 ended on day 20
    rp.purge_expired(e, policy, NOW)
    assert not e.is_live("p-004")


def test_item_is_purged_once_its_hold_expires(canary, policy):
    e = estate(canary)
    rp.purge_expired(e, policy, NOW)
    rp.purge_expired(e, policy, rp.day(60))    # HOLD-0001 ends exactly now
    assert not e.is_live("p-003")


def test_hold_needs_owner_reason_and_expiry():
    with pytest.raises(ValueError):
        rp.LegalHold("HOLD-9", "case", " ", rp.day(10), frozenset({"p-1"}))
    with pytest.raises(ValueError):
        rp.LegalHold("HOLD-9", "case", "legal@acme.example", rp.day(10).replace(tzinfo=None),
                     frozenset({"p-1"}))


# ---------- Part 5: backups ----------------------------------------------------------

def test_backup_cannot_be_edited(canary):
    e = estate(canary)
    with pytest.raises(TypeError):
        del e.backups["bk-001"].items["p-001"]


def test_receipt_records_backup_expiry_date_for_purged_items(canary, policy):
    e = estate(canary)
    receipt = rp.purge_expired(e, policy, NOW)
    pending = [x for x in receipt.entries
               if x["action"] == "pending_backup" and x["item_ref"] == rp.ref_of("p-001")]
    assert len(pending) == 1
    assert "expires with backup cycle on 2026-02-06" in pending[0]["detail"]
    assert e.backups_holding(canary) == ["bk-001"]   # honest: the copy still exists


def test_restore_refuses_purged_items(canary, policy):
    e = estate(canary)
    rp.purge_expired(e, policy, NOW)
    result = rp.restore_from_backup(e, policy, "bk-001", NOW)
    assert result.restored == []
    assert ("p-001", "purged earlier (tombstone)") in result.refused
    assert e.locations_of(canary) == []


def test_restore_refuses_expired_items_even_without_a_purge_run(canary, policy):
    e = estate(canary)
    e.stores["app_db"].pop("p-004")            # lost from the live DB, never purged
    result = rp.restore_from_backup(e, policy, "bk-001", NOW)
    assert ("p-004", "expired under policy") in result.refused


def test_restore_brings_back_items_still_inside_retention(canary, policy):
    e = estate(canary)
    e.stores["app_db"].pop("p-004")
    result = rp.restore_from_backup(e, policy, "bk-001", rp.day(10))
    assert result.restored == ["p-004"] and e.is_live("p-004")


def test_backup_past_its_cycle_is_deleted_and_cannot_be_restored(canary, policy):
    e = estate(canary)
    receipt = rp.purge_expired(e, policy, rp.day(36))
    assert "bk-001" not in e.backups
    assert receipt.counts().get("backup_expired") == 1
    assert e.backups_holding(canary) == []


# ---------- Part 6: the receipt ------------------------------------------------------

def test_receipt_verifies_and_never_contains_content_or_raw_ids(canary, policy):
    e = estate(canary)
    receipt = rp.purge_expired(e, policy, NOW)
    assert rp.verify_receipt(receipt, expected_head=receipt.head) == (True, "ok")
    dump = receipt.to_json()
    assert canary not in dump and "p-001" not in dump
    assert receipt.mentions("p-001") and not receipt.mentions("p-002")


def test_edited_receipt_entry_is_detected(canary, policy):
    receipt = rp.purge_expired(estate(canary), policy, NOW)
    receipt.entries[0]["detail"] = "expired"   # hide the legal hold
    ok, why = rp.verify_receipt(receipt)
    assert not ok and "entry 0" in why


def test_deleted_or_reordered_entries_are_detected(canary, policy):
    receipt = rp.purge_expired(estate(canary), policy, NOW)
    cut = copy.deepcopy(receipt)
    del cut.entries[3]
    assert rp.verify_receipt(cut)[0] is False
    swapped = copy.deepcopy(receipt)
    swapped.entries[1], swapped.entries[2] = swapped.entries[2], swapped.entries[1]
    assert rp.verify_receipt(swapped)[0] is False


def test_truncated_tail_needs_the_published_head(canary, policy):
    receipt = rp.purge_expired(estate(canary), policy, NOW)
    head = receipt.head
    receipt.entries.pop()
    assert rp.verify_receipt(receipt)[0] is True     # chain alone cannot see this
    assert rp.verify_receipt(receipt, expected_head=head)[0] is False


def test_purge_is_deterministic_across_runs_and_canaries(policy):
    a = rp.purge_expired(rp.build_demo_estate(make_canary("ACCT")), policy, NOW)
    b = rp.purge_expired(rp.build_demo_estate(make_canary("ACCT")), policy, NOW)
    assert a.head == b.head and a.entries == b.entries


# ---------- Part 7: the policy checker -----------------------------------------------

def test_checker_flags_store_with_no_policy(canary, policy):
    findings = rp.check_policy(estate(canary), policy, NOW)
    assert rp.Finding("NO_POLICY_FOR_STORE", "analytics_export",
                      "1 item(s); the purge job never runs here") in findings


def test_checker_flags_vendor_retention_longer_than_policy(canary, policy):
    e = estate(canary)
    found = {f.where for f in rp.check_policy(e, policy, NOW)
             if f.code == "VENDOR_RETENTION_LONGER"}
    assert "vendor-a/prompt" in found
    e.vendors["vendor-a"] = rp.VendorRetention("vendor-a", "abuse-monitoring window", 30)
    assert "VENDOR_RETENTION_LONGER" not in codes(rp.check_policy(e, policy, NOW))
    e.vendors["vendor-a"] = rp.VendorRetention("vendor-a", "zero data retention", 90,
                                               zero_retention=True, training_opt_out=False)
    assert codes(rp.check_policy(e, policy, NOW)) >= {"VENDOR_TRAINING_ON"}
    assert "VENDOR_RETENTION_LONGER" not in codes(rp.check_policy(e, policy, NOW))


def test_checker_flags_full_prompt_text_in_hash_only_log(canary, policy):
    findings = rp.check_policy(estate(canary), policy, rp.day(10))
    full = [f for f in findings if f.code == "FULL_TEXT_IN_LOG"]
    assert [f.where for f in full] == ["gateway_log/t-001"]   # t-002 keeps a hash only


def test_checker_catches_unlabelled_verbatim_copy_in_log(policy):
    e = _single(rp.T0)
    e.add(rp.Item("t-9", "trace", "gateway_log", rp.T0, "debug dump: fake text",
                  carries_source_content=False))       # mislabelled, no lineage
    assert "FULL_TEXT_IN_LOG" in codes(rp.check_policy(e, policy, rp.day(1)))


def test_checker_flags_orphans_after_naive_purge_and_not_after_secure(canary, policy):
    naive, secure = estate(canary), estate(canary)
    rp.naive_purge(naive, policy, NOW)
    rp.purge_expired(secure, policy, NOW)
    orphans = {f.where for f in rp.check_policy(naive, policy, NOW)
               if f.code == "ORPHAN_DERIVED_COPY"}
    assert orphans == {"app_db/x-001", "gateway_log/t-001", "response_cache/c-001",
                       "vector_index/e-001"}
    left = codes(rp.check_policy(secure, policy, NOW))
    assert "ORPHAN_DERIVED_COPY" not in left and "FULL_TEXT_IN_LOG" not in left


def test_secure_purge_leaves_only_findings_a_human_must_fix(canary, policy):
    e = estate(canary)
    rp.purge_expired(e, policy, NOW)
    findings = rp.check_policy(e, policy, NOW)
    assert codes(findings) == {"NO_POLICY_FOR_STORE", "EXPIRED_NOT_PURGED",
                               "VENDOR_RETENTION_LONGER"}
    assert {f.where for f in findings if f.code == "EXPIRED_NOT_PURGED"} == {
        "analytics_export/a-001"}                    # the store the job cannot see


def test_checker_flags_data_class_with_no_rule(policy):
    e = _single(rp.T0, "voice_recording")
    assert "NO_POLICY_FOR_CLASS" in codes(rp.check_policy(e, policy, rp.day(1)))
