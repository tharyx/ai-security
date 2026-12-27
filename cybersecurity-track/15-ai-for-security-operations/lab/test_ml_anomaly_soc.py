"""Tests for part (e), lesson 06: ML anomaly detection for the SOC. One test per claim.
Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/15-ai-for-security-operations -p no:cacheprovider
"""

import math
import pathlib

import pytest

from aisec_lab import load_lab_module

at = load_lab_module(__file__, "anomaly_telemetry")
am = load_lab_module(__file__, "anomaly_models")
ev = load_lab_module(__file__, "anomaly_eval")


@pytest.fixture(scope="module")
def ds():
    return ev.build_dataset()


@pytest.fixture(scope="module")
def comparison(ds):
    return ev.compare(ds)


# ---- the data ---------------------------------------------------------------------------------

def test_data_is_deterministic_and_fake():
    a, b = at.generate(), at.generate()
    assert [(r.sid, r.hour, r.mb_out) for r in a] == [(r.sid, r.hour, r.mb_out) for r in b]
    assert all(r.user.endswith("@corp.example") for r in a)


def test_training_window_is_clean_and_attacks_are_rare(ds):
    assert sum(r.label for r in ds.train) == 0
    assert sum(ds.y_test) == 7
    assert sum(ds.y_test) / len(ds.y_test) < 0.02
    assert {r.scenario for r in ds.test if r.label} == {
        "impossible_travel", "dba_offhours_export", "rare_process", "password_spray"}


def test_impossible_travel_feature_separates_cleanly(ds):
    assert 6500 < at.haversine_km("Bengaluru", "Frankfurt") < 8000
    col = at.FEATURES.index("travel_kmh")
    travel = [x[col] for x, r in zip(ds.x_test, ds.test) if r.scenario == "impossible_travel"]
    benign = [x[col] for x, r in zip(ds.x_test, ds.test) if not r.label]
    assert min(travel) > 3.5 > 2.5 > max(benign)       # >3,000 km/h vs a normal day's travel


def test_never_seen_process_is_rarer_than_anything_in_training(ds):
    col = at.FEATURES.index("proc_rarity")
    rclone = [x[col] for x, r in zip(ds.x_test, ds.test) if r.scenario == "rare_process"]
    assert min(rclone) > 2 * max(x[col] for x in ds.x_train)


# ---- Isolation Forest mechanics ---------------------------------------------------------------

def test_c_factor_normaliser():
    assert am.c_factor(1) == 0.0 and am.c_factor(2) == 1.0
    assert am.c_factor(256) == pytest.approx(2 * (math.log(255) + 0.5772156649) - 2 * 255 / 256)
    assert 10.2 < am.c_factor(256) < 10.3


def test_outlier_is_isolated_in_fewer_splits():
    rows = [[i * 0.01, (i * 7 % 13) * 0.01] for i in range(200)] + [[5.0, 5.0]]
    f = am.IsolationForest(n_trees=50, sample_size=128, seed=1).fit(rows)
    assert f.avg_path(rows[-1]) < 0.5 * f.avg_path(rows[100])
    out, inl = f.score([rows[-1], rows[100]])
    assert out > 0.7 and inl < 0.55


def test_forest_is_deterministic_with_a_seed(ds):
    a = am.IsolationForest(seed=7).fit(ds.x_train).score(ds.x_test[:20])
    b = am.IsolationForest(seed=7).fit(ds.x_train).score(ds.x_test[:20])
    c = am.IsolationForest(seed=8).fit(ds.x_train).score(ds.x_test[:20])
    assert a == b and a != c


def test_forest_cannot_see_past_its_training_range(ds):
    far, at_max, train_max = ev.iforest_range_saturation(ds)
    assert far == at_max
    assert train_max < 4.1


# ---- statistical baselines and the linear autoencoder ------------------------------------------

def test_outliers_in_history_mask_plain_z_but_not_robust_z():
    m = ev.masking_demo()
    assert m["plain_z"] < 3.5 < m["robust_z"]
    assert m["plain_z_clean_history"] > 3.5          # same value, clean history: plain z works again


def test_robust_z_survives_a_mostly_zero_feature(ds):
    rz = am.RobustZ().fit(ds.x_train)
    assert all(s > 0 and math.isfinite(s) for s in rz.scale)


def test_seasonal_baseline_stops_the_nightly_backup_false_positive():
    s = ev.seasonality_demo()
    assert s["global_z_nightly_backup"] > 3.5         # global baseline: alert every night
    assert s["seasonal_z_nightly_backup"] < 3.5       # per-hour baseline: normal for 01:00
    assert s["seasonal_z_2pm_transfer"] > 3.5         # and still catches the odd 14:00 transfer


def test_power_iteration_finds_principal_directions():
    v1, v2 = am.power_iteration([[2.0, 1.0], [1.0, 2.0]], k=2)
    assert abs(v1[0]) == pytest.approx(math.sqrt(0.5), abs=1e-6)
    assert abs(v1[0] * v2[0] + v1[1] * v2[1]) < 1e-6


def test_reconstruction_error_flags_a_broken_correlation():
    rows = [[i / 10, 2 * i / 10 + ((i * 3) % 5 - 2) * 0.01] for i in range(100)]   # MB out ~ 2 x minutes
    pca = am.PCAReconstruction(k=1).fit(rows)
    on_line, off_line = pca.score([[5.0, 10.0], [5.0, 1.0]])   # many MB in a short session
    assert off_line > 100 * on_line


# ---- comparison under an alert budget ---------------------------------------------------------

def test_isolation_forest_precision_at_k(comparison):
    r = comparison["isolation_forest"]
    assert r["p_at_k"] == 0.5
    assert r["caught"] == ["dba_offhours_export", "impossible_travel", "password_spray"]


def test_every_detector_beats_random_ordering(comparison, ds):
    random_p = sum(ds.y_test) / len(ds.y_test)
    assert all(r["p_at_k"] > 10 * random_p for r in comparison.values())


def test_no_model_alone_catches_the_rare_process(comparison):
    for name in ("isolation_forest", "robust_z (MAD)", "plain_z (std)", "pca_reconstruction"):
        assert "rare_process" not in comparison[name]["caught"]


def test_one_rule_plus_the_forest_beats_every_model_alone(comparison):
    combo = comparison["rule + isolation_forest"]
    assert combo["p_at_k"] == 0.7 and combo["r_at_k"] == 1.0
    assert combo["p_at_k"] > max(r["p_at_k"] for n, r in comparison.items() if n != "rule + isolation_forest")


def test_anomalous_is_not_malicious(comparison):
    fps = comparison["robust_z (MAD)"]["top_fp_roles"]
    assert fps.count("engineering") >= 5            # on-call engineers logging in at night


# ---- rare-event evaluation --------------------------------------------------------------------

def test_base_rate_fallacy_in_numbers():
    assert ev.base_rate_precision(0.99, 0.01, 1e-4) < 0.01
    t = {row["prevalence"]: row for row in ev.base_rate_table()}
    assert t[1e-4]["true_alerts"] == 99 and t[1e-4]["false_alerts"] == 9999
    assert t[1e-2]["precision"] == pytest.approx(0.5)


def test_roc_auc_ignores_volume_but_average_precision_does_not(ds):
    r = ev.roc_vs_pr(ds)
    assert r["roc_auc"] == r["roc_auc_big"] and r["roc_auc"] > 0.9
    assert r["ap_big"] < r["ap"] - 0.1


def test_precision_at_k_helpers():
    scores, labels = [0.9, 0.8, 0.7, 0.1], [1, 0, 1, 0]
    assert ev.precision_at_k(scores, labels, 2) == 0.5
    assert ev.recall_at_k(scores, labels, 3) == 1.0
    assert ev.average_precision(scores, labels) == pytest.approx((1 / 1 + 2 / 3) / 2)
    assert ev.roc_auc(scores, labels) == 0.75         # 3 of 4 (attack, benign) pairs in the right order


# ---- concept drift ---------------------------------------------------------------------------

def test_business_change_spikes_false_positives_and_retrain_fixes_it():
    d = ev.drift_demo()
    assert d["fp_after_change_old_model"] >= 10 * d["fp_before_change"]
    assert d["fp_after_change_old_model_sales"] > 0.9 * d["fp_after_change_old_model"]
    assert d["fp_after_retrain"] <= d["fp_before_change"]
    assert d["attacks_caught_after_retrain"] == d["attacks_b"] == 2


# ---- evasion and the peer-group feature -------------------------------------------------------

@pytest.fixture(scope="module")
def evasion():
    return ev.evasion_demo()


def test_low_and_slow_stays_under_every_per_session_detector(evasion):
    assert evasion["static_rule_hits"] == 0
    assert evasion["max_session_mb"] < ev.STATIC_RULE_MB
    assert evasion["max_session_egress_z"] < ev.Z_ALERT
    assert evasion["iforest_alerts"] <= 1            # that one: a short early session with a failed login


def test_self_baseline_absorbs_the_slow_ramp(evasion):
    zs = [w["self_z"] for w in evasion["per_week"] if w["self_z"] is not None]
    assert zs and max(zs) < ev.Z_ALERT


def test_peer_group_feature_catches_it(evasion):
    weeks = evasion["per_week"]
    assert weeks[0]["peer_z"] < ev.Z_ALERT                     # week 1: before the attacker
    assert all(w["peer_z"] > ev.Z_ALERT for w in weeks[1:])     # weeks 2-6: odd one out among sales
    assert [w["risk"] for w in weeks] == sorted(w["risk"] for w in weeks)   # risk builds with persistence


def test_victim_tops_the_entity_risk_list(evasion):
    (r1, u1), (r2, _u2) = evasion["top_risk"][:2]
    assert u1 == evasion["victim"] and r1 > r2


# ---- lab hygiene -----------------------------------------------------------------------------

def test_lab_code_is_offline():
    here = pathlib.Path(__file__).parent
    for name in ("anomaly_telemetry.py", "anomaly_models.py", "anomaly_eval.py", "anomaly_demo.py"):
        src = (here / name).read_text(encoding="utf-8")
        assert not any(w in src for w in ("import socket", "import requests", "urllib", "http.client"))
