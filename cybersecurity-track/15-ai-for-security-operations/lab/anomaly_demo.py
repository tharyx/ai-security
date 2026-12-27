"""Part (e) of the module 15 lab: ML anomaly detection for the SOC, from scratch.

From the repository root:
    .venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/anomaly_demo.py

Pure Python, offline, deterministic (fixed seeds), about 10 seconds. Every user, city
and "attack" is FAKE.
"""

from __future__ import annotations

from aisec_lab import load_lab_module

ev = load_lab_module(__file__, "anomaly_eval")
at = ev.at


def main() -> None:
    ds = ev.build_dataset()
    print("=== (e) ML ANOMALY DETECTION FOR THE SOC ===\n")
    print(f"sessions: {len(ds.train)} training (weeks 1-2, clean), {len(ds.test)} scored (weeks 3-4), "
          f"{sum(ds.y_test)} planted attacks (base rate {sum(ds.y_test) / len(ds.test):.1%})")
    print(f"features: {', '.join(at.FEATURES)}\n")

    print(f"1) Alert budget k={ev.ALERT_BUDGET}: which detector fills the queue best?")
    print(f"  {'detector':<26}{'P@k':>5}{'R@k':>6}  caught | false positives by role")
    for name, r in ev.compare(ds).items():
        print(f"  {name:<26}{r['p_at_k']:>5.1f}{r['r_at_k']:>6.2f}  {', '.join(r['caught'])} | "
              f"{', '.join(r['top_fp_roles']) or '-'}")
    s_far, s_max, train_max = ev.iforest_range_saturation(ds)
    print(f"  forest score of the rclone session: {s_far:.3f}; same row with rarity cut to the training "
          f"max {train_max}: {s_max:.3f} (identical: the forest cannot see past its training range)\n")

    print("2) Base-rate fallacy: a detector with TPR 99% and FPR 1%, on 1,000,000 events a day")
    for row in ev.base_rate_table():
        print(f"  prevalence {row['prevalence']:<7g} true alerts {row['true_alerts']:>6,}  false alerts "
              f"{row['false_alerts']:>6,}  precision {row['precision']:.2%}")
    rp = ev.roc_vs_pr(ds)
    print(f"  ROC AUC {rp['roc_auc']:.3f} -> {rp['roc_auc_big']:.3f} when benign traffic is 20x bigger; "
          f"average precision {rp['ap']:.3f} -> {rp['ap_big']:.3f} "
          f"(base rate {rp['base_rate']:.2%} -> {rp['base_rate_big']:.3%})\n")

    print("3) Baselines: masking and seasonality")
    m = ev.masking_demo()
    print(f"  2,500 MB tonight vs 60 nights of ~120 MB plus two old 18 GB exports: plain z {m['plain_z']:.1f}, "
          f"robust z {m['robust_z']:.1f} (plain z with the old exports removed: {m['plain_z_clean_history']:.1f})")
    sz = ev.seasonality_demo()
    print(f"  nightly 01:00 backup 2,050 MB: global z {sz['global_z_nightly_backup']:.0f}, "
          f"per-hour z {sz['seasonal_z_nightly_backup']:.2f}")
    print(f"  1,800 MB at 14:00:           global z {sz['global_z_2pm_transfer']:.0f}, "
          f"per-hour z {sz['seasonal_z_2pm_transfer']:.0f}\n")

    print("4) Concept drift: the business opens a night support desk (sales log in ~21:30, MB out x3)")
    d = ev.drift_demo()
    print(f"  false positives before the change: {d['fp_before_change']} of {d['benign_test_sessions_a']} "
          f"benign sessions")
    print(f"  after the change, old model:       {d['fp_after_change_old_model']} of "
          f"{d['benign_test_sessions_b']} ({d['fp_after_change_old_model_sales']} of them sales)")
    print(f"  after retraining on the new normal: {d['fp_after_retrain']}; planted DBA exports still "
          f"caught: {d['attacks_caught_after_retrain']} of {d['attacks_b']}\n")

    print("5) Evasion: low-and-slow exfiltration from a sales account, and the peer-group feature")
    e = ev.evasion_demo()
    print(f"  {e['victim']}: {e['victim_sessions']} sessions, biggest {e['max_session_mb']} MB; static "
          f"'> {ev.STATIC_RULE_MB} MB' rule hits: {e['static_rule_hits']}; max per-session egress z: "
          f"{e['max_session_egress_z']:.1f}; forest alerts: {e['iforest_alerts']}")
    print(f"  {'week':>4}{'MB':>6}{'self z':>8}{'peer z':>8}{'risk':>6}")
    for w in e["per_week"]:
        sz_txt = "  n/a" if w["self_z"] is None else f"{w['self_z']:.1f}"
        print(f"  {w['week']:>4}{w['mb']:>6}{sz_txt:>8}{w['peer_z']:>8.1f}{w['risk']:>6}")
    print("  top entity risk in week 6:", ", ".join(f"{u} {r}" for r, u in e["top_risk"]))


if __name__ == "__main__":
    main()
