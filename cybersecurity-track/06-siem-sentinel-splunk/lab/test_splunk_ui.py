"""Tests for splunk_ui.py: fields sidebar, field summary, rename, search modes, timeline
and search job lifetime rules (lesson 04, sections 2.8-2.14).

Run from the repository root:
    python -m pytest cybersecurity-track/06-siem-sentinel-splunk -v
"""

import contextlib
import io

import pytest

from aisec_lab import load_lab_module

ui = load_lab_module(__file__, "splunk_ui")
EVENTS = ui.load_events()


def names(group):
    return [n for n, _ in ui.fields_sidebar(EVENTS)[group]]


def test_load_events_matches_the_lesson_04_upload():
    assert len(EVENTS) == 173
    assert {ev["sourcetype"] for ev in EVENTS} == {"lab_events"}
    assert all("_time" in ev and "ts" not in ev for ev in EVENTS)
    assert not any("" in ev.values() for ev in EVENTS)         # empty cells give no field


def test_default_fields_are_the_selected_fields():
    assert names("selected") == ["host", "source", "sourcetype"]


def test_interesting_fields_use_the_20_percent_line():
    interesting = names("interesting")
    assert "src_ip" in interesting and "user" in interesting
    assert "country" not in interesting                       # 34/173 = 19.7 %
    assert "country" in names("other")


def test_threshold_boundary_exactly_20_percent_is_interesting():
    evs = [{"_time": "2026-11-10T00:00:00Z", "a": "1"}] + [{"_time": "2026-11-10T00:00:00Z"}] * 4
    side = ui.fields_sidebar(evs, selected=())
    assert side["interesting"] == [("a", 1)]                   # 1 of 5 = 20 %


def test_hidden_underscore_fields_never_show():
    side = ui.fields_sidebar(EVENTS)
    assert all(not n.startswith("_") for g in side.values() for n, _ in g)


def test_field_summary_country_counts_and_percent():
    s = ui.field_summary(EVENTS, "country")
    assert s["events_with_field"] == 34 and s["coverage_pct"] == 19.7
    assert s["top"][0] == ("US", 21, 61.8)
    assert s["numeric"] is None


def test_field_summary_numeric_field_has_stats():
    s = ui.field_summary(EVENTS, "bytes_out")
    assert s["numeric"]["min"] == 0 and s["numeric"]["max"] == 600000000
    assert len(ui.field_summary(EVENTS, "bytes_out", top=10)["top"]) == 10


def test_rename_quoted_name_with_space():
    out = ui.rename([{"src_ip": "203.0.113.50"}], [("src_ip", "Source IP")])
    assert out == [{"Source IP": "203.0.113.50"}]


def test_rename_wildcards_keep_the_matched_part():
    out = ui.rename([{"dst_ip": "198.51.100.20", "dst_port": "443", "user": "bob"}],
                    [("dst_*", "destination_*")])
    assert out == [{"destination_ip": "198.51.100.20", "destination_port": "443", "user": "bob"}]


def test_rename_wildcard_mismatch_is_an_error():
    with pytest.raises(ValueError, match="wildcard mismatch"):
        ui.rename([{"dst_ip": "x"}], [("dst_*", "destination")])


def test_rename_one_field_to_two_names_is_an_error():
    with pytest.raises(ValueError, match="two names"):
        ui.rename([{"a": "1"}], [("a", "b"), ("a", "c")])


def test_rename_missing_source_nulls_the_target_it_does_not_merge():
    out = ui.rename([{"pid": "7"}, {"product_id": "keep-me?"}], [("pid", "product_id")])
    assert out == [{"product_id": "7"}, {}]


def test_rename_does_not_change_the_input_events():
    ev = {"src_ip": "203.0.113.50"}
    ui.rename([ev], [("src_ip", "ip")])
    assert ev == {"src_ip": "203.0.113.50"}


def test_is_transforming():
    assert ui.is_transforming("index=main | stats count by src_ip")
    assert ui.is_transforming("index=main | where x=1 | timechart count")
    assert not ui.is_transforming("index=main action=logon_failure | table _time user")


def test_search_modes_fast_smart_verbose():
    event_search = "index=main action=logon_failure | table _time user"
    report = "index=main action=logon_failure | stats count by src_ip"
    assert ui.discovered_fields("fast", report, EVENTS) == ["action", "host", "source", "sourcetype", "src_ip"]
    assert ui.discovered_fields("smart", report, EVENTS) == ui.discovered_fields("fast", report, EVENTS)
    assert ui.discovered_fields("smart", event_search, EVENTS) == ui.discovered_fields("verbose", event_search, EVENTS)
    assert "country" in ui.discovered_fields("verbose", report, EVENTS)
    with pytest.raises(ValueError):
        ui.discovered_fields("turbo", report, EVENTS)


def test_timeline_buckets_add_up_and_zoom_filters():
    buckets = ui.timeline(EVENTS, span_minutes=120)
    assert sum(c for _, c in buckets) == 173
    assert dict(buckets)["2026-11-10T02:00Z"] == 43
    assert len(ui.zoom(EVENTS, "2026-11-10T02:00:00Z", "2026-11-10T04:00:00Z")) == 43
    with pytest.raises(ValueError):
        ui.timeline(EVENTS, span_minutes=7)


def test_job_default_lifetime_is_ten_minutes_and_private():
    job = ui.SearchJob("sid-1", "alice", now=0)
    assert job.read == "private" and job.expires == 600
    assert not job.expired(599) and job.expired(600)


def test_job_pause_resume_finalize_keeps_results():
    job = ui.SearchJob("sid-2", "alice", now=0)
    job.pause(10)
    job.resume(20)
    job.finalize(30)
    assert job.status == "finalized" and job.results_kept
    with pytest.raises(RuntimeError):
        job.pause(40)


def test_job_open_resets_lifetime_and_share_gives_seven_days_everyone():
    job = ui.SearchJob("sid-3", "alice", now=0)
    job.open(500)
    assert job.expires == 1100
    job.share(600)
    assert job.read == "everyone" and job.expires == 600 + 7 * 24 * 3600


def test_expired_or_deleted_job_cannot_be_extended():
    job = ui.SearchJob("sid-4", "alice", now=0)
    with pytest.raises(RuntimeError, match="expired"):
        job.extend(601)
    gone = ui.SearchJob("sid-5", "alice", now=0)
    gone.delete()
    assert not gone.results_kept
    with pytest.raises(RuntimeError, match="deleted"):
        gone.share(1)


def test_demo_runs():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ui.main()
    out = buf.getvalue()
    assert "NOT an interesting field" in out and "wildcard mismatch" in out
