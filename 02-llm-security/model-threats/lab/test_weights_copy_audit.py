"""Tests for part L: every copy of the weights is found and every weak control is reported.

Run from the repository root:
    python -m pytest 02-llm-security/model-threats -v
"""

import copy
import json
import os
import tempfile

from aisec_lab import load_lab_module

W = load_lab_module(__file__, "weights_copy_audit")


def rules(findings, where=None):
    return {f.rule for f in findings if where is None or f.where.startswith(where)}


def test_l_copy_map_finds_every_copy_by_hash_and_by_lineage():
    rows = W.copy_map(W.as_found_inventory())["mailguard-7b-v3"]
    stores = {r["store"] for r in rows}
    assert stores == {"models-prod", "models-backup", "train-checkpoints", "eval-scratch",
                      "laptop-dev-042", "share-demo"}
    assert {r["how"] for r in rows} >= {"same hash", "derived (quantised)", "derived (checkpoint)", "derived (adapter)"}


def test_l_public_store_is_critical_and_first():
    found = W.audit(W.as_found_inventory())
    assert found[0].rule == "WCA001" and found[0].severity == "critical" and found[0].where == "share-demo"


def test_l_unencrypted_laptop_is_reported():
    assert "WCA002" in rules(W.audit(W.as_found_inventory()), "laptop-dev-042")


def test_l_key_outside_kms_is_high():
    inv = W.as_found_inventory()
    inv["stores"]["models-prod"]["key_location"] = "app-config-file"
    hits = [f for f in W.audit(inv) if f.rule == "WCA003" and f.where == "models-prod"]
    assert hits and hits[0].severity == "high"


def test_l_provider_managed_key_is_medium_for_sl3_only():
    inv = W.as_found_inventory()
    assert any(f.rule == "WCA003" and f.where == "models-backup" for f in W.audit(inv))
    inv["registry"][0]["tier"] = "SL2"
    assert not any(f.rule == "WCA003" and f.where == "models-backup" for f in W.audit(inv))


def test_l_missing_access_logs_on_backup_is_found():
    # The backup is an APPROVED location, but its controls are weaker than production.
    assert "WCA004" in rules(W.audit(W.as_found_inventory()), "models-backup")


def test_l_same_hash_outside_approved_store_is_an_unmanaged_copy():
    hits = [f for f in W.audit(W.as_found_inventory()) if f.rule == "WCA005" and f.where.startswith("eval-scratch:tmp")]
    assert hits and "outside its approved stores" in hits[0].detail


def test_l_renamed_copy_is_still_caught_by_hash():
    inv = W.as_found_inventory()
    inv["objects"][3]["path"] = "tmp/totally-not-a-model.dat"
    assert any(f.rule == "WCA005" and "totally-not-a-model" in f.where for f in W.audit(inv))


def test_l_quantised_checkpoint_and_adapter_are_unregistered_derivatives():
    details = [f.detail for f in W.audit(W.as_found_inventory()) if f.rule == "WCA005"]
    for kind in ("quantised", "checkpoint", "adapter"):
        assert any(f"unregistered {kind}" in d for d in details)


def test_l_model_file_with_no_lineage_is_flagged():
    assert any(f.rule == "WCA005" and f.severity == "medium" and "old-model.bin" in f.where
               for f in W.audit(W.as_found_inventory()))


def test_l_single_approver_export_is_not_two_person_control():
    hits = [f for f in W.audit(W.as_found_inventory()) if f.rule == "WCA006" and f.where == "train-checkpoints"]
    assert hits and "1 approval" in hits[0].detail


def test_l_too_many_humans_with_direct_read():
    assert "WCA007" in rules(W.audit(W.as_found_inventory()), "train-checkpoints")
    assert "WCA007" not in rules(W.audit(W.as_found_inventory(), max_humans=6), "train-checkpoints")


def test_l_analyst_should_get_the_serving_interface_not_the_files():
    hits = [f for f in W.audit(W.as_found_inventory()) if f.rule == "WCA008"]
    assert [h.where for h in hits] == ["models-prod"] and "bob@acme.example" in hits[0].detail


def test_l_no_egress_monitoring_and_stale_eval_copy():
    found = W.audit(W.as_found_inventory())
    assert "WCA009" in rules(found, "eval-scratch")
    stale = [f for f in found if f.rule == "WCA010"]
    assert len(stale) == 1 and "205 days" in stale[0].detail


def test_l_hardened_inventory_has_no_findings_and_every_deletion_is_recorded():
    before, after = W.as_found_inventory(), W.hardened_inventory()
    assert W.audit(after) == []
    assert W.unrecorded_deletions(before, after) == []


def test_l_a_copy_that_just_vanished_is_not_accepted_as_deleted():
    before, after = W.as_found_inventory(), W.hardened_inventory()
    after["deletion_records"] = [d for d in after["deletion_records"] if "laptop" not in d["path"]]
    assert W.unrecorded_deletions(before, after) == ["laptop-dev-042:Downloads/mailguard-7b-q4.gguf"]
    one_approver = copy.deepcopy(W.hardened_inventory())
    one_approver["deletion_records"][0]["approved_by"] = 1
    assert W.unrecorded_deletions(before, one_approver) == ["eval-scratch:tmp/mg7b.safetensors"]


def test_l_inventory_round_trips_through_json():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "inventory.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(W.as_found_inventory(), fh)
        assert W.audit(W.load_inventory(path)) == W.audit(W.as_found_inventory())
        assert W.summary(W.audit(W.load_inventory(path)))["critical"] == 1
