"""Tests for sentinel_pitfalls.py: naive counts vs the correct dedupe, pivots and hunts.

Run from the repository root:
    python -m pytest cybersecurity-track/06-siem-sentinel-splunk -v
"""

import contextlib
import io
from datetime import timedelta

from aisec_lab import load_lab_module

p = load_lab_module(__file__, "sentinel_pitfalls")


# ---------- 1. incidents and alerts --------------------------------------------------

def test_naive_count_counts_updates_not_incidents():
    assert p.naive_incident_count(p.INCIDENT_ROWS) == 9
    assert len(p.latest_incidents(p.INCIDENT_ROWS, drop_redirected=False)) == 4


def test_status_comes_from_the_newest_row_and_merged_sources_are_dropped():
    latest = p.latest_incidents(p.INCIDENT_ROWS)
    assert [r["IncidentNumber"] for r in latest] == [101, 103, 104]
    assert p.status_counts(latest) == {"Active": 1, "Closed": 1, "New": 1}
    assert next(r for r in latest if r["IncidentNumber"] == 101)["Owner"] == "analyst1@example.com"


def test_newest_row_with_empty_alert_ids_loses_alerts():
    assert p.alert_ids_from_latest_rows(p.INCIDENT_ROWS) == {"a4", "a5", "a6"}
    assert p.alert_ids_all_versions(p.INCIDENT_ROWS)[101] == {"a1", "a2", "a3"}


def test_merged_alert_is_counted_once_under_the_target():
    per = p.alerts_per_live_incident(p.INCIDENT_ROWS)
    assert per == {101: ["a1", "a2", "a3"], 103: ["a4", "a5"], 104: ["a6"]}
    assert sum(len(v) for v in per.values()) == 6


def test_security_alert_dedupe_and_alert_without_incident():
    alerts = p.distinct_alerts(p.ALERT_ROWS)
    assert len(p.ALERT_ROWS) == 9 and len(alerts) == 7
    assert next(a for a in alerts if a["SystemAlertId"] == "a1")["Status"] == "Resolved"
    linked = {a for ids in p.alerts_per_live_incident(p.INCIDENT_ROWS).values() for a in ids}
    assert {a["SystemAlertId"] for a in alerts} - linked == {"a7"}


def test_count_phrase_names_time_and_tables():
    s = p.count_phrase(7, "alerts", p.at(90), ["SecurityAlert", "SecurityIncident"])
    assert s == "7 alerts at 2026-12-01 09:30 UTC, from SecurityAlert, SecurityIncident"


# ---------- 2. related incidents -----------------------------------------------------

def test_pivot_without_exclusions_links_noise():
    found, _ = p.related_incidents(p.INCIDENT_ENTITIES, 201, exclude_noise=False)
    assert {205, 207} <= {inc for _, inc, _ in found}


def test_pivot_with_exclusions_follows_the_real_chain_and_stops_at_three_hops():
    found, more = p.related_incidents(p.INCIDENT_ENTITIES, 201)
    assert [(h, i) for h, i, _ in found] == [(1, 202), (2, 203), (3, 204)]
    assert more is True  # 206 is one hop further: say so in the report


def test_pivot_stops_early_when_nothing_new():
    found, more = p.related_incidents(p.INCIDENT_ENTITIES, 201, max_hops=10)
    assert [i for _, i, _ in found] == [202, 203, 204, 206]
    assert more is False


def test_noise_rules():
    assert p.is_noise(("domain", "example.com"))
    assert p.is_noise(("ip", "198.51.100.25"))
    assert not p.is_noise(("domain", "lure.example.net"))


# ---------- 3. email -----------------------------------------------------------------

def test_email_rows_are_deduped_per_message_and_recipient():
    assert p.naive_message_count(p.EMAIL_EVENTS) == 6
    assert len(p.current_location(p.EMAIL_EVENTS, p.POST_DELIVERY_EVENTS)) == 4


def test_current_location_comes_from_post_delivery_events():
    rows = {r["Recipient"]: r for r in p.current_location(p.EMAIL_EVENTS, p.POST_DELIVERY_EVENTS)}
    assert rows["ana@example.com"]["CurrentLocation"] == "Quarantine"
    assert rows["ana@example.com"]["VerdictAtDelivery"] == "none"
    assert rows["ben@example.com"]["CurrentLocation"] == "Inbox/folder"  # still needs a purge


# ---------- 4. clicks and QR ---------------------------------------------------------

def test_click_join_needs_message_and_recipient():
    assert p.naive_click_join(p.EMAIL_EVENTS, p.URL_CLICKS) == ["ana@example.com", "ben@example.com"]
    assert p.correct_click_join(p.EMAIL_EVENTS, p.URL_CLICKS) == ["ana@example.com"]


def test_qr_hunt_finds_mobile_signin_without_click_row():
    hits = p.qr_to_mobile_signin(p.EMAIL_EVENTS, p.EMAIL_URL_INFO, p.SIGNINS)
    assert [(h["User"], h["OS"]) for h in hits] == [("cara@example.com", "iOS")]
    assert not any(c["AccountUpn"] == "cara@example.com" for c in p.URL_CLICKS)


def test_qr_hunt_respects_window_and_mobile_only():
    hits = p.qr_to_mobile_signin(p.EMAIL_EVENTS, p.EMAIL_URL_INFO, p.SIGNINS, window=timedelta(hours=6))
    assert ("dan@example.com", "Android") in [(h["User"], h["OS"]) for h in hits]
    assert all(h["OS"] in p.MOBILE_OS for h in hits)


# ---------- 5. CA block --------------------------------------------------------------

def test_ca_block_flags_correct_password_only():
    flagged = p.password_was_right(p.CA_SIGNINS)
    assert set(flagged) == {"eve@example.com", "gail@example.com"}
    assert flagged["eve@example.com"]["Code"] == "53003"
    assert "frank@example.com" not in flagged  # 50126 only: the password was wrong


# ---------- 6. help-desk reset chain -------------------------------------------------

def test_reset_rows_are_deduped_and_keep_the_human_actor():
    resets = p.dedupe_resets(p.AUDIT_ROWS)
    assert [(r["Target"], r["Actor"]) for r in resets] == [
        ("hana@example.com", "helpdesk1@example.com"), ("ivan@example.com", "helpdesk2@example.com")]


def test_service_row_first_still_keeps_human_actor():
    rows = [dict(r) for r in p.AUDIT_ROWS]
    rows[0]["TimeGenerated"], rows[1]["TimeGenerated"] = rows[1]["TimeGenerated"], rows[0]["TimeGenerated"]
    assert p.dedupe_resets(rows)[0]["Actor"] == "helpdesk1@example.com"


def test_reset_then_new_asn_unmanaged_signin():
    baseline = [s for s in p.SIGNINS if s["TimeGenerated"] < p.T0]
    hits = p.reset_then_new_asn(p.AUDIT_ROWS, p.RESET_SIGNINS, baseline)
    assert [h["User"] for h in hits] == ["hana@example.com"]
    assert "Admin deleted security info" in hits[0]["After"]


def test_reset_chain_outside_window_is_quiet():
    baseline = [s for s in p.SIGNINS if s["TimeGenerated"] < p.T0]
    assert p.reset_then_new_asn(p.AUDIT_ROWS, p.RESET_SIGNINS, baseline, window=timedelta(minutes=10)) == []


# ---------- 7. SASE egress -----------------------------------------------------------

def test_impossible_travel_without_asn_check_flags_both():
    assert [r["Verdict"] for r in p.impossible_travel(p.TRAVEL_SIGNINS)] == ["investigate", "investigate"]


def test_corporate_egress_asn_is_labelled_not_travel():
    out = {r["User"]: r["Verdict"] for r in p.impossible_travel(p.TRAVEL_SIGNINS, egress_asns=p.CORPORATE_EGRESS_ASNS)}
    assert out == {"jo@example.com": "corporate egress, not travel", "kim@example.com": "investigate"}


# ---------- demo and data hygiene ----------------------------------------------------

def test_demo_runs_and_prints_each_part():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        p.demo()
    out = buf.getvalue()
    for part in range(1, 8):
        assert f"== {part}." in out


def test_only_fake_values():
    import re
    from pathlib import Path
    text = Path(p.__file__).read_text(encoding="utf-8")
    for dom in re.findall(r"@([a-z0-9.-]+)", text):
        assert dom in ("example.com", "example.net", "dataclass"), dom
    for ip in re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", text):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), ip
    for asn in re.findall(r'"ASN": (\d+)', text):
        assert 64496 <= int(asn) <= 64511, asn
