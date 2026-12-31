"""Tests for aivss_v1.py against the published OWASP AIVSS v1.0 examples (22 December 2026).
Run from the repo root:
    .venv/Scripts/python -m pytest 02-llm-security/ai-vuln-scoring-and-disclosure -p no:cacheprovider -k v1

Expected values are the spec's own worked examples (Section 8), reference fixtures (Table 15)
and conformance cases (Section 6.9).
"""

from itertools import product

import pytest

from aisec_lab import load_lab_module

v1 = load_lab_module(__file__, "aivss_v1")


def test_asi06_memory_poisoning_reference_fixture():
    r = v1.score(7.8, "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W")
    assert (r.effect_class, r.u_min, r.aivss) == ("A2", 9, 9.5)
    assert not r.evidence_incomplete


def test_asi01_low_cia_goal_hijack_keeps_the_v08_example_value():
    r = v1.score(2.1, "AIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M")
    assert (r.effect_class, r.u_min, r.aivss) == ("A2", 8, 7.1)


def test_echoleak_illustration_is_provisional_with_a_range():
    r = v1.score(7.8, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M")
    assert (r.effect_class, r.class_min, r.class_max) == ("A1", "A1", "A2")
    assert (r.u_min, r.u_max, r.aivss, r.aivss_max) == (5, 9, 8.7, 9.5)
    assert r.provisional_class and r.provisional_u and r.x_metrics == ["RH"]


@pytest.mark.parametrize("cvss,vector,cls,u,aivss", [
    (9.2, "AIVSS:1.0/LC:D/CP:S/AP:C/RH:N/ES:M", "A1", 5, 9.7),   # ASI01 fixture
    (8.3, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M", "A1", 5, 8.7),   # ASI02 fixture
    (9.4, "AIVSS:1.0/LC:M/CP:N/AP:N/RH:N/ES:M", "A0", 1, 9.4),   # ASI03 fixture keeps cvss_score
])
def test_published_reference_fixtures(cvss, vector, cls, u, aivss):
    r = v1.score(cvss, vector)
    assert (r.effect_class, r.u_min, r.aivss) == (cls, u, aivss)


def test_unknown_reward_hacking_alone_gives_ax_with_a_range():
    r = v1.score(6.0, "AIVSS:1.0/LC:N/CP:N/AP:N/RH:X/ES:N")
    assert (r.effect_class, r.class_min, r.class_max) == ("AX", "A0", "A1")
    assert (r.aivss, r.aivss_max) == (6.0, 7.5) and r.provisional_class


def test_known_a2_condition_is_firm_even_with_an_unknown_metric():
    r = v1.score(6.0, "AIVSS:1.0/LC:N/CP:N/AP:L/RH:X/ES:N")
    assert (r.effect_class, r.class_min, r.class_max) == ("A2", "A2", "A2")
    assert r.evidence_incomplete and not r.provisional_class


def test_demonstrated_reward_hacking_without_language_control_is_a1():
    assert v1.effect_class({"LC": "N", "CP": "N", "AP": "N", "RH": "D", "ES": "N"}) == "A1"
    assert v1.effect_class({"LC": "I", "CP": "N", "AP": "N", "RH": "D", "ES": "N"}) == "A2"


def test_higher_of_rule_keeps_high_cvss_scores():
    assert v1.score(8.8, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:N").aivss == 8.8   # High x A1 cell is 8.7
    assert v1.score(9.8, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:N").aivss == 9.8   # Critical x A1 cell is 9.7


def test_none_row_stays_zero_for_every_class():
    assert v1.score(0.0, "AIVSS:1.0/LC:D/CP:C/AP:L/RH:D/ES:W").aivss == 0.0


def test_aivss_is_never_lower_than_cvss_and_es_never_changes_it():
    for lc, cp, ap, rh in product("DIMN", "CSN", "LCN", "DPN"):
        for cvss in (0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0):
            scores = {v1.score(cvss, f"AIVSS:1.0/LC:{lc}/CP:{cp}/AP:{ap}/RH:{rh}/ES:{es}").aivss for es in "WMN"}
            assert len(scores) == 1 and scores.pop() >= cvss


def test_uplift_table_never_takes_the_value_four():
    assert 4 not in {u for row in v1.TABLE_U.values() for u in row.values()}


def test_band_edges_publish_the_adjacent_cell():
    low = v1.score(3.9, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:N")
    assert (low.aivss, low.boundary_adjacent_aivss) == (5.5, 7.5)
    med = v1.score(6.9, "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:N")
    assert (med.aivss, med.boundary_adjacent_aivss) == (8.9, 9.5)
    assert v1.score(5.5, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:N").boundary_adjacent_aivss is None


@pytest.mark.parametrize("bad", [
    "AIVSS:0.8/LC:D/CP:C/AP:N/RH:N/ES:W",        # wrong version
    "AIVSS:1.0/CP:C/LC:D/AP:N/RH:N/ES:W",        # wrong order
    "AIVSS:1.0/LC:Q/CP:C/AP:N/RH:N/ES:W",        # unknown value
    "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N",             # missing ES
])
def test_malformed_vectors_are_rejected(bad):
    with pytest.raises(ValueError):
        v1.score(7.0, bad)


def test_out_of_range_cvss_is_rejected():
    with pytest.raises(ValueError):
        v1.score(10.5, "AIVSS:1.0/LC:N/CP:N/AP:N/RH:N/ES:N")
