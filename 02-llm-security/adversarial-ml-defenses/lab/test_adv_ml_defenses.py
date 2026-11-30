"""Tests for the adversarial ML defenses lab. Each test asserts one claim in the README.

Run from the repository root:
    python -m pytest 02-llm-security/adversarial-ml-defenses -v
"""

import contextlib
import io
import math

from aisec_lab import load_lab_module

ex = load_lab_module(__file__, "experiments")
sc, tm, at, df = ex.sc, ex.tm, ex.at, ex.df


# ----------------------------------------------------------------- basics


def test_datasets_are_fake_and_deterministic():
    assert tm.make_groups(30, seed=7) == tm.make_groups(30, seed=7)
    assert tm.make_rings(30, seed=7) == tm.make_rings(30, seed=7)
    X, _ = tm.make_signs(10, seed=7)
    assert all(0.0 <= p <= 1.0 for img in X for p in img)


def test_manifold_data_really_lies_on_a_plane():
    X, _ = tm.make_manifold(50, seed=9)
    off_plane = [math.dist(x, tm.project_to_plane(x)) for x in X]
    assert max(off_plane) < 0.15  # only the tiny noise leaves the plane


def test_logit_gradient_matches_finite_differences():
    _, _, Xt, _, target = sc.groups()
    x = Xt[0]
    g = target.logit_gradient(x)
    h = 1e-5
    for i in (0, 5, 9):
        up = list(x)
        up[i] += h
        assert abs((target.logit(up) - target.logit(x)) / h - g[i]) < 1e-3


# ----------------------------------------------------------------- A. attacks beyond FGSM


def test_pgd_beats_fgsm_at_the_same_epsilon():
    a = ex.part_a_attacks()
    for eps, (fgsm, pgd) in a["rows"].items():
        assert pgd >= fgsm, eps
    fgsm02, pgd02 = a["rows"][0.2]
    assert pgd02 - fgsm02 > 0.2  # 49.5% -> 79.2%


def test_pgd_stays_inside_the_epsilon_ball():
    _, _, Xt, yt, target = sc.groups()
    for x, t in list(zip(Xt, yt))[:10]:
        adv = at.pgd(target, x, t, 0.2, stop_early=False)
        assert tm.linf([p - q for p, q in zip(adv, x)]) <= 0.2 + 1e-12


def test_fgsm_can_get_worse_with_a_bigger_budget():
    """One linear guess goes further in the wrong direction; PGD does not have this problem."""
    rows = ex.part_a_attacks()["rows"]
    assert rows[0.3][0] < rows[0.2][0]
    assert rows[0.3][1] > rows[0.2][1]


def test_cw_finds_smaller_changes_than_pgd():
    a = ex.part_a_attacks()
    assert a["cw_success"] == 1.0
    assert a["cw_smaller"] >= 0.9 * a["paired"]
    assert a["cw_median_l2"] < a["pgd_median_l2"] < a["fgsm_median_l2"]


# ----------------------------------------------------------------- B. gradient masking


def test_quantization_masks_gradients_but_bpda_and_transfer_break_it():
    q = ex.part_b_masking()["quant"]
    assert q["clean_acc"] >= 0.9
    assert q["fgsm"] == 0.0 and q["pgd"] == 0.0  # looks perfectly robust...
    assert q["bpda"] > 0.6                       # ...but it is not
    assert q["transfer"] > 0.4


def test_bpda_on_masked_model_is_about_as_strong_as_pgd_on_the_plain_model():
    b = ex.part_b_masking()
    assert abs(b["quant"]["bpda"] - b["plain_pgd"]) < 0.1


def test_saturated_logits_zero_the_gradient_but_logit_attacks_win():
    s = ex.part_b_masking()["saturated"]
    assert s["zero_gradient_share"] > 0.9
    assert s["fgsm"] < 0.05 and s["pgd_ce"] < 0.05
    assert s["pgd_margin"] > 0.6
    assert s["cw"] > 0.9


def test_saturation_does_not_move_the_decision_boundary():
    _, _, Xt, _, target = sc.groups()
    sat = df.SaturatedModel(target, 100.0)
    assert all(sat.predict(x) == target.predict(x) for x in Xt)


# ----------------------------------------------------------------- C. randomized smoothing


def test_clopper_pearson_lower_bound_is_conservative():
    assert df.clopper_pearson_lower(500, 500, 0.001) < 1.0
    lb = df.clopper_pearson_lower(450, 500, 0.001)
    assert 0.85 < lb < 0.9
    # the bound must be below the observed rate, and tighter with more samples
    assert df.clopper_pearson_lower(90, 100, 0.001) < df.clopper_pearson_lower(900, 1000, 0.001) < 0.9


def test_smoothing_certifies_a_radius_and_never_answers_wrong():
    c = ex.part_c_smoothing()
    for sigma, r in c.items():
        assert r["wrong"] == 0, sigma
        assert r["certified"][0.25] > 0.7
        # certified accuracy can only fall as the required radius grows
        values = [r["certified"][rad] for rad in ex.RADII]
        assert values == sorted(values, reverse=True)


def test_certificates_are_sound_in_spot_checks():
    for sigma, r in ex.part_c_smoothing().items():
        assert r["overclaims"] == 0, sigma
        assert r["spot_checks"] > 40 and r["spot_flips"] == 0, sigma


def test_bigger_sigma_buys_bigger_radius_at_the_cost_of_clean_accuracy():
    c = ex.part_c_smoothing()
    assert c[0.5]["max_radius"] > c[0.25]["max_radius"]
    assert c[0.5]["certified"][0.75] > c[0.25]["certified"][0.75]
    assert c[0.5]["certified"][0.0] < c[0.25]["certified"][0.0]  # more abstentions
    assert c[0.5]["abstain"] > 0


def test_radius_formula_matches_cohen_et_al():
    """R = sigma * PhiInverse(pA): pA just above 1/2 gives almost nothing."""
    g = df.SmoothedClassifier(sc.rings()[4][0.25], 0.25, seed=1)
    cls, radius = g.certify([0.0, 0.0])  # the centre of the inner disk
    assert cls == 0
    pa = df.clopper_pearson_lower(500, 500, 0.001)
    assert abs(radius - 0.25 * df.NormalDist().inv_cdf(pa)) < 1e-9


# ----------------------------------------------------------------- D. ensembles


def test_ensemble_is_more_accurate_and_slightly_harder_to_transfer_to_at_small_eps():
    d = ex.part_d_ensemble()
    assert d["ensemble_acc"] >= max(d["member_accs"])
    small = d["rows"][0.1]
    assert small["ensemble_transfer"] < small["single_transfer"]


def test_ensemble_does_not_stop_transfer_or_white_box_attacks():
    d = ex.part_d_ensemble()
    for eps, r in d["rows"].items():
        assert r["ensemble_transfer"] > 0.2, eps
        assert r["ensemble_whitebox"] >= r["ensemble_transfer"], eps
    big = d["rows"][0.2]
    assert abs(big["ensemble_transfer"] - big["single_transfer"]) < 0.05  # no real gain at eps 0.2


# ----------------------------------------------------------------- E. statistical detection


def test_detector_threshold_respects_the_false_positive_budget():
    e = ex.part_e_detector()
    assert e["fpr"] <= 0.06


def test_detector_catches_naive_off_manifold_attacks():
    naive = ex.part_e_detector()["naive"]
    assert naive["success"] > 0.3
    assert naive["tpr"] > 0.7
    assert naive["auc"] > 0.9


def test_adaptive_attacker_evades_the_detector_but_pays_in_success():
    e = ex.part_e_detector()
    assert e["adaptive"]["tpr"] <= 0.05
    assert 0.0 < e["adaptive"]["success"] < e["naive"]["success"]


def test_roc_auc_helper():
    assert df.roc_auc([0.1, 0.2], [0.3, 0.4]) == 1.0
    assert df.roc_auc([0.3, 0.4], [0.1, 0.2]) == 0.0
    assert df.roc_auc([0.5], [0.5]) == 0.5


# ----------------------------------------------------------------- F. adversarial patch


def test_universal_patch_turns_stop_into_yield_at_trained_positions():
    f = ex.part_f_patch()
    assert f["clean_acc"] == 1.0
    trained = [f["per_position"][p] for p in ex.PATCH_POSITIONS]
    assert sum(v > 0.9 for v in trained) >= 3
    assert all(0.0 <= p <= 1.0 for p in f["patch"])


def test_patch_is_optimised_not_luck_and_only_partly_survives_a_new_position():
    f = ex.part_f_patch()
    assert f["noise_flip"] < 0.1
    assert 0.2 < f["per_position"][ex.UNSEEN_POSITION] < 0.9


def test_patch_changes_only_nine_pixels():
    f = ex.part_f_patch()
    changed = sum(a != b for a, b in zip(f["example_before"], f["example_after"]))
    assert changed <= at.PATCH * at.PATCH


def test_occlusion_check_flags_patched_images_not_clean_ones():
    f = ex.part_f_patch()
    assert f["clean_flagged"] <= 0.05
    assert f["patched_flagged"] >= 0.9


def test_two_stickers_beat_the_occlusion_check():
    """Known limit: the check blanks ONE window. Two stickers far apart survive it,
    because hiding either one still leaves the other. A defence sized for one threat
    model (one small patch) fails outside it."""
    _, _, Xt, yt, model = sc.signs()
    stop = next(x for x, t in zip(Xt, yt) if t == 1 and model.predict(x) == 1)
    bar = [1.0 if c == 1 else 0.0 for r in range(3) for c in range(3)]  # a 3x3 vertical bar
    one = at.apply_patch(stop, bar, 0, 0)
    two = at.apply_patch(one, bar, 5, 5)
    assert model.predict(one) == 0 and df.occlusion_flag(model, one)
    assert model.predict(two) == 0 and not df.occlusion_flag(model, two)


def test_demo_prints_every_part():
    demo = load_lab_module(__file__, "demo")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        demo.main()
    text = out.getvalue()
    for heading in ("A. Attacks", "B. Gradient masking", "C. Randomized smoothing", "D. Ensembles",
                    "E. Statistical detection", "F. Adversarial patch"):
        assert heading in text
