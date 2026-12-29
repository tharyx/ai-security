"""Privacy attacks on trained models: canary exposure and attribute inference.

Run from the repository root:
    python -m pytest 02-llm-security/data-leakage -v
"""

import math

import pytest

from aisec_lab import load_lab_module

P = load_lab_module(__file__, "privacy_attacks")
MAX_BITS = math.log2(10 ** 4)


@pytest.fixture(scope="module")
def table():
    return {copies: (raw, dd, sc) for copies, raw, dd, sc in P.exposure_table()}


def test_no_canary_means_random_exposure(table):
    raw, _, _ = table[0]
    assert raw < 3


def test_one_copy_is_already_highly_exposed(table):
    raw, _, _ = table[1]
    assert raw > 8          # the canary ranks in the top few of 10,000 candidates


def test_repeated_canary_is_fully_memorised(table):
    raw, _, _ = table[16]
    assert raw == pytest.approx(MAX_BITS)


def test_dedupe_lowers_exposure_but_one_copy_remains(table):
    raw16, dd16, _ = table[16]
    raw1, _, _ = table[1]
    assert dd16 < raw16 and dd16 == pytest.approx(raw1)


def test_scrubbing_before_training_removes_the_canary(table):
    for copies in (1, 4, 16):
        assert table[copies][2] < 3


def test_scrub_replaces_only_the_secret_pattern():
    lines = [["my", "locker", "code", "is", "1", "2", "3", "4"], ["the", "code", "is", "in", "the", "email"]]
    assert P.scrub(lines) == [["my", "locker", "code", "is", "<pin>"],
                              ["the", "code", "is", "in", "the", "email"]]


def test_canary_is_built_from_a_seed_not_hard_coded():
    assert P.make_canary(1) != P.make_canary(2)
    assert len(P.make_canary()) == 4 and all(d.isdigit() for d in P.make_canary())


def test_attribute_inference_with_full_scores_beats_the_baseline():
    acc, base = P.attack_accuracy("score")
    assert acc == 1.0 and base < 0.9


def test_coarse_bands_reduce_but_do_not_remove_the_leak():
    full, base = P.attack_accuracy("score")
    coarse, _ = P.attack_accuracy("band")
    assert base < coarse < full


def test_a_model_that_does_not_use_the_attribute_leaks_nothing_about_it():
    acc, base = P.attack_accuracy("score", use_sensitive=False)
    assert acc == pytest.approx(base)
