"""Tests for the Diamond Model lab (lesson 03, section 2.8).

Run from the repository root:
    python -m pytest cybersecurity-track/05-soc-fundamentals -p no:cacheprovider
"""

import copy

import pytest

from aisec_lab import load_lab_module

dm = load_lab_module(__file__, "diamond")
ALERTS, SHARED = dm.load_alerts()


@pytest.fixture()
def events():
    return [dm.from_alert(a) for a in copy.deepcopy(ALERTS)]


def by_id(events, event_id):
    return next(e for e in events if e.event_id == event_id)


def test_fields_land_on_the_right_vertex(events):
    e = by_id(events, "A-2003")
    assert e.infrastructure == ("203.0.113.77", "update-check.example")
    assert e.capability == ("sha256:FAKE-LOADER-01", "T1071.001")
    assert e.victim == ("WS-FIN-03", "alice@contoso.example")
    assert e.adversary == ("FAKE-GROUP-7",)
    assert (e.phase, e.result, e.direction) == ("command-and-control", "success", "bidirectional")


def test_meta_features_are_validated():
    bad = dict(ALERTS[0], direction="sideways")
    with pytest.raises(ValueError, match="direction"):
        dm.from_alert(bad)
    with pytest.raises(ValueError, match="phase"):
        dm.from_alert(dict(ALERTS[0], phase="lateral"))


def test_the_paper_has_seven_direction_values():
    assert len(dm.DIRECTIONS) == 7 and "unknown" in dm.DIRECTIONS


def test_empty_adversary_is_a_gap_with_a_pivot_hint(events):
    lines = dm.gaps(by_id(events, "A-2004"))
    assert len(lines) == 1 and lines[0].startswith("adversary:")
    assert "pivot from infrastructure" in lines[0]


def test_missing_victim_and_capability_are_both_reported():
    e = dm.from_alert({"id": "X-1", "time": "2026-12-08T00:00:00Z", "phase": "reconnaissance",
                       "src_ip": "198.51.100.9"})
    found = [line.split(":")[0] for line in dm.gaps(e)]
    assert found == ["adversary", "capability", "victim"]


def test_pivot_on_c2_address_finds_the_second_victim(events):
    assert dm.pivot(events, "203.0.113.77") == [("A-2003", "infrastructure"), ("A-2004", "infrastructure")]


def test_pivot_on_hash_crosses_from_capability(events):
    assert dm.pivot(events, "sha256:FAKE-LOADER-02") == [("A-2004", "capability"), ("A-2005", "capability")]


def test_shared_hosting_glues_unrelated_adware_into_the_group(events):
    naive = dm.activity_groups(events)
    assert ["A-2002", "A-2003", "A-2004", "A-2005", "A-2006"] in naive


def test_ignoring_shared_hosting_separates_the_adware(events):
    groups = dm.activity_groups(events, ignore=SHARED)
    assert ["A-2002", "A-2003", "A-2004", "A-2005"] in groups
    assert ["A-2006"] in groups and ["A-2007"] in groups


def test_technique_ids_do_not_link_events_by_default():
    common = {"phase": "command-and-control", "technique": "T1071.001", "time": "2026-12-09T00:00:00Z"}
    a = dm.from_alert(dict(common, id="X-1", dst_ip="203.0.113.5", host="H1"))
    b = dm.from_alert(dict(common, id="X-2", dst_ip="198.51.100.5", host="H2"))
    assert dm.activity_groups([a, b]) == [["X-1"], ["X-2"]]
    assert dm.activity_groups([a, b], link_techniques=True) == [["X-1", "X-2"]]


def test_links_name_what_holds_the_group_together(events):
    group = ["A-2002", "A-2003", "A-2004", "A-2005"]
    assert dm.links(events, group, ignore=SHARED) == {
        "203.0.113.77": ["A-2003", "A-2004"],
        "sha256:FAKE-LOADER-01": ["A-2002", "A-2003"],
        "sha256:FAKE-LOADER-02": ["A-2004", "A-2005"],
    }


def test_group_is_a_cluster_not_an_attribution(events):
    d = dm.describe_group(events, ["A-2002", "A-2003", "A-2004", "A-2005"])
    assert d["adversary_claims"] == [("A-2003", "FAKE-GROUP-7", "intel feed, low confidence")]
    assert "lead, not a fact" in d["attribution"]
    assert dm.describe_group(events, ["A-2007"])["attribution"].startswith("none")


def test_activity_thread_orders_by_phase_and_names_the_missing_step(events):
    t = dm.activity_thread(events, "WS-FIN-03")
    assert t["events"] == ["A-2001", "A-2002", "A-2003"]
    assert t["missing_phases"] == ["exploitation"]


def test_thread_orders_by_phase_even_when_timestamps_disagree(events):
    late_delivery = dict(ALERTS[0], id="A-2099", time="2026-12-02T00:00:00Z")
    evs = events + [dm.from_alert(late_delivery)]
    assert dm.activity_thread(evs, "WS-FIN-03")["events"][:2] == ["A-2001", "A-2099"]


def test_render_marks_unknown_vertices(events):
    text = dm.render(by_id(events, "A-2001"))
    assert "adversary      : ?" in text and "invoice-portal.example" in text
