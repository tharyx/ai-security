"""Tests for the Defender settings auditor. Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/07-edr-xdr-mdr -p no:cacheprovider
"""

import copy
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

da = load_lab_module(__file__, "defender_settings_audit")
HERE = Path(__file__).resolve().parent


@pytest.fixture()
def vulnerable():
    return da.load(HERE / "defender_settings_vulnerable.json")


@pytest.fixture()
def hardened():
    return da.load(HERE / "defender_settings_hardened.json")


def ids(findings):
    return {f.check_id for f in findings}


def targets(findings, check_id):
    return {f.target for f in findings if f.check_id == check_id}


# ---- the two fixtures ---------------------------------------------------------------------

def test_hardened_fixture_has_no_findings(hardened):
    assert da.audit(hardened) == []


def test_vulnerable_fixture_trips_every_check_family(vulnerable):
    found = ids(da.audit(vulnerable))
    for prefix in ("NOTIF", "FEAT", "IND", "TUNE", "ASR", "DG", "CDC", "INC"):
        assert any(i.startswith(prefix) for i in found), prefix


def test_findings_sorted_worst_first(vulnerable):
    order = [da.SEVERITY_ORDER[f.severity] for f in da.audit(vulnerable)]
    assert order == sorted(order)
    assert da.audit(vulnerable)[0].severity == "critical"


# ---- email notifications -------------------------------------------------------------------

def test_no_high_severity_incident_rule_is_a_finding(vulnerable):
    assert "NOTIF-001" in ids(da.check_notifications(vulnerable))


def test_external_recipients_flagged_for_every_notification_type(vulnerable):
    t = targets(da.check_notifications(vulnerable), "NOTIF-002")
    assert t == {"incidents:Low noise only", "threat_analytics:All reports"}


def test_subdomain_of_org_domain_is_internal(hardened):
    hardened["email_notifications"]["incidents"][0]["recipients"] = ["soc@mail.contoso.example"]
    assert "NOTIF-002" not in ids(da.check_notifications(hardened))


def test_rule_scoped_to_missing_device_group(vulnerable):
    assert targets(da.check_notifications(vulnerable), "NOTIF-003") == {"incidents:Low noise only"}


def test_action_rule_without_failed_status(vulnerable, hardened):
    assert "NOTIF-004" in ids(da.check_notifications(vulnerable))
    assert "NOTIF-004" not in ids(da.check_notifications(hardened))


# ---- advanced features and network protection ---------------------------------------------

def test_tamper_protection_off_is_critical(vulnerable):
    f = next(f for f in da.audit(vulnerable) if f.check_id == "FEAT-001")
    assert f.severity == "critical"


def test_network_indicators_need_feature_and_block_mode(hardened):
    hardened["advanced_features"]["custom_network_indicators"] = False
    hardened["network_protection_mode"] = "audit"
    assert {"FEAT-004", "FEAT-005"} <= ids(da.check_advanced_features(hardened))


def test_network_checks_quiet_when_no_network_block_indicators(hardened):
    hardened["indicators"] = [i for i in hardened["indicators"] if i["type"] not in da.NETWORK_TYPES]
    hardened["network_protection_mode"] = "audit"
    assert "FEAT-005" not in ids(da.check_advanced_features(hardened))


# ---- indicators ----------------------------------------------------------------------------

def test_allow_beats_block_conflict_is_case_insensitive(vulnerable):
    assert targets(da.check_indicators(vulnerable), "IND-006") == {"domain:bad-updates.example"}


def test_allow_without_expiry_and_certificate_allow(vulnerable):
    found = da.check_indicators(vulnerable)
    assert "domain:BAD-UPDATES.example" in targets(found, "IND-002")
    assert "certificate:LabVendor Code Signing CA" in targets(found, "IND-003")


def test_action_not_valid_for_type_and_expired(vulnerable):
    found = da.check_indicators(vulnerable)
    assert "ip:198.51.100.23" in targets(found, "IND-001")
    assert "ip:198.51.100.23" in targets(found, "IND-004")


def test_indicator_limit_headroom(hardened):
    hardened["indicator_count_total"] = 13_499
    assert "IND-007" not in ids(da.check_indicators(hardened))
    hardened["indicator_count_total"] = 13_500
    assert "IND-007" in ids(da.check_indicators(hardened))


# ---- alert tuning --------------------------------------------------------------------------

def test_wildcard_only_resolve_rule_is_critical_and_hits_custom_detections(vulnerable):
    found = da.check_alert_tuning(vulnerable)
    assert "tuning:Stop the noise" in targets(found, "TUNE-001")
    assert "tuning:Stop the noise" in targets(found, "TUNE-002")


def test_disabled_tuning_rule_is_ignored(vulnerable):
    for r in vulnerable["alert_tuning"]:
        r["enabled"] = False
    assert da.check_alert_tuning(vulnerable) == []


def test_review_date_passed(vulnerable):
    assert targets(da.check_alert_tuning(vulnerable), "TUNE-004") == {"tuning:Legacy admin script"}


# ---- ASR -----------------------------------------------------------------------------------

def test_warn_on_rule_without_warn_support(vulnerable):
    assert targets(da.check_asr(vulnerable), "ASR-002") == {"lsass_credential_theft"}


def test_standard_protection_not_block(vulnerable):
    assert targets(da.check_asr(vulnerable), "ASR-004") == {"vulnerable_signed_drivers",
                                                             "wmi_event_persistence"}


def test_audit_age_boundary(hardened):
    hardened["asr"]["rules"]["obfuscated_scripts"]["audit_since"] = "2026-11-30"   # 30 days
    assert "ASR-003" not in ids(da.check_asr(hardened))
    hardened["asr"]["rules"]["obfuscated_scripts"]["audit_since"] = "2026-11-29"   # 31 days
    assert "ASR-003" in ids(da.check_asr(hardened))


def test_folder_and_wildcard_exclusions_flagged_but_single_file_is_not(vulnerable, hardened):
    assert targets(da.check_asr(vulnerable), "ASR-005") == {"exclusion:C:\\Tools\\*",
                                                             "exclusion:D:\\Scripts\\"}
    assert "ASR-005" not in ids(da.check_asr(hardened))


def test_invalid_mode_and_unknown_rule(vulnerable):
    found = da.check_asr(vulnerable)
    assert "email_executable_content" in targets(found, "ASR-001")
    assert "block_everything_rule" in targets(found, "ASR-000")


def test_mode_values_match_microsoft_list():
    assert da.ASR_MODES == {0: "Off", 1: "Block", 2: "Audit", 5: "Not configured", 6: "Warn"}


# ---- device groups, custom data collection, incidents --------------------------------------

def test_device_group_checks(vulnerable):
    found = da.check_device_groups(vulnerable)
    assert targets(found, "DG-002") == {"group:Domain controllers"}
    assert targets(found, "DG-003") == {"group:Domain controllers"}
    assert "group:Finance laptops" in targets(found, "DG-001")     # old level name
    assert "DG-004" in ids(found)


def test_custom_data_collection_checks(vulnerable):
    found = da.check_custom_data_collection(vulnerable)
    assert targets(found, "CDC-003") == {"cdc:Everything everywhere"}
    assert targets(found, "CDC-002") == {"cdc:Finance file audit"}
    assert targets(found, "CDC-001") == {"cdc:Finance file audit"}


def test_incident_hygiene(vulnerable, hardened):
    found = da.check_incidents(vulnerable)
    assert targets(found, "INC-001") == {"incident:8001"}
    assert targets(found, "INC-003") == {"incident:8002"}
    assert da.check_incidents(hardened) == []    # in-progress with 'Not set' is fine


# ---- reviewing a proposed change -----------------------------------------------------------

def test_new_findings_only_lists_what_the_change_added(hardened):
    after = da.proposed_change(hardened)
    added = da.new_findings(hardened, after)
    assert ids(added) == {"TUNE-001", "TUNE-002", "TUNE-003", "IND-002", "IND-006"}
    assert da.new_findings(hardened, copy.deepcopy(hardened)) == []


def test_proposed_change_does_not_modify_input(hardened):
    before = copy.deepcopy(hardened)
    da.proposed_change(hardened)
    assert hardened == before


def test_report_text(vulnerable, hardened):
    assert "No findings." in da.report(da.audit(hardened))
    text = da.report(da.audit(vulnerable))
    assert text.splitlines()[2].startswith("critical: 2")
