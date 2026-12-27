"""(e) Evaluate anomaly detectors the way a SOC lives with them.

* compare models under an alert budget (precision@k), and add one plain rule
* the base-rate fallacy, in numbers
* ROC AUC vs average precision when attacks are rare
* masking: why the median/MAD baseline beats mean/std when history has outliers
* seasonality: the 01:00 backup job
* concept drift after a business change, and the retrain fix
* low-and-slow evasion that beats every per-session detector, and the peer-group UEBA
  feature that catches it

All data comes from ``anomaly_telemetry`` (FAKE). Deterministic.
"""

from __future__ import annotations

import random
import statistics
from collections import defaultdict
from dataclasses import dataclass

from aisec_lab import load_lab_module

am = load_lab_module(__file__, "anomaly_models")
at = load_lab_module(__file__, "anomaly_telemetry")

ALERT_BUDGET = 10   # anomaly alerts the team can review in the two-week test window (1 a day)


# ---- metrics ------------------------------------------------------------------------------------

def rank(scores: list[float]) -> list[int]:
    """Indices from most to least anomalous. Ties keep input order (stable, deterministic)."""
    return sorted(range(len(scores)), key=lambda i: -scores[i])


def precision_at_k(scores: list[float], labels: list[int], k: int) -> float:
    top = rank(scores)[:k]
    return sum(labels[i] for i in top) / k


def recall_at_k(scores: list[float], labels: list[int], k: int) -> float:
    top = rank(scores)[:k]
    return sum(labels[i] for i in top) / max(1, sum(labels))


def roc_auc(scores: list[float], labels: list[int]) -> float:
    """Probability that a random attack scores above a random benign row (ties count half)."""
    pos = [s for s, y in zip(scores, labels) if y]
    neg = [s for s, y in zip(scores, labels) if not y]
    wins = 0.0
    for p in pos:
        for n in neg:
            wins += 1.0 if p > n else 0.5 if p == n else 0.0
    return wins / (len(pos) * len(neg))


def average_precision(scores: list[float], labels: list[int]) -> float:
    """Area under the precision-recall curve (mean precision at each attack's rank)."""
    hits, total, out = 0, sum(labels), 0.0
    for n, i in enumerate(rank(scores), start=1):
        if labels[i]:
            hits += 1
            out += hits / n
    return out / max(1, total)


def base_rate_precision(tpr: float, fpr: float, prevalence: float) -> float:
    """Bayes: P(attack | alert) = TPR * p / (TPR * p + FPR * (1 - p))."""
    tp = tpr * prevalence
    fp = fpr * (1 - prevalence)
    return tp / (tp + fp)


def base_rate_table(events_per_day: int = 1_000_000, tpr: float = 0.99, fpr: float = 0.01,
                    prevalences=(1e-2, 1e-3, 1e-4, 1e-5)) -> list[dict]:
    rows = []
    for p in prevalences:
        attacks = events_per_day * p
        rows.append({
            "prevalence": p,
            "true_alerts": round(attacks * tpr),
            "false_alerts": round(events_per_day * (1 - p) * fpr),
            "precision": base_rate_precision(tpr, fpr, p),
        })
    return rows


# ---- the main comparison ----------------------------------------------------------------------

@dataclass
class Dataset:
    train: list
    test: list
    x_train: list
    x_test: list
    y_test: list
    baseline: at.Baseline


def build_dataset(seed: int = at.SEED) -> Dataset:
    rows = at.generate(seed)
    train, test = at.split_train_test(rows)
    base = at.fit_baseline(train)
    return Dataset(train, test, at.featurize(train, base), at.featurize(test, base),
                   [r.label for r in test], base)


def make_models() -> dict:
    return {
        "isolation_forest": am.IsolationForest(n_trees=100, sample_size=256, seed=7),
        "robust_z (MAD)": am.RobustZ(),
        "plain_z (std)": am.PlainZ(),
        "pca_reconstruction": am.PCAReconstruction(k=1),
    }


def first_seen_process_rule(ds: Dataset) -> list[int]:
    """A plain rule: a process never seen anywhere in the fleet during training."""
    return [i for i, r in enumerate(ds.test) if any(ds.baseline.proc_count.get(p, 0) == 0 for p in r.processes)]


def compare(ds: Dataset | None = None, k: int = ALERT_BUDGET) -> dict:
    ds = ds or build_dataset()
    out = {}
    for name, model in make_models().items():
        model.fit(ds.x_train)
        s = model.score(ds.x_test)
        top = rank(s)[:k]
        out[name] = {
            "scores": s,
            "p_at_k": precision_at_k(s, ds.y_test, k),
            "r_at_k": recall_at_k(s, ds.y_test, k),
            "caught": sorted({ds.test[i].scenario for i in top if ds.y_test[i]}),
            "top_fp_roles": [ds.test[i].role for i in top if not ds.y_test[i]],
        }
    # rule + ML: rule hits go to the queue first, the forest fills the rest of the budget
    rule_hits = first_seen_process_rule(ds)
    iso = out["isolation_forest"]["scores"]
    queue = rule_hits + [i for i in rank(iso) if i not in rule_hits]
    queue = queue[:k]
    out["rule + isolation_forest"] = {
        "scores": None,
        "p_at_k": sum(ds.y_test[i] for i in queue) / k,
        "r_at_k": sum(ds.y_test[i] for i in queue) / sum(ds.y_test),
        "caught": sorted({ds.test[i].scenario for i in queue if ds.y_test[i]}),
        "top_fp_roles": [ds.test[i].role for i in queue if not ds.y_test[i]],
    }
    return out


def iforest_range_saturation(ds: Dataset | None = None) -> tuple[float, float, float]:
    """Isolation Forest only splits inside the range it saw in training. A process-rarity value
    twice the training maximum gets the same score as the maximum itself."""
    ds = ds or build_dataset()
    f = am.IsolationForest(seed=7).fit(ds.x_train)
    idx = next(i for i, r in enumerate(ds.test) if r.scenario == "rare_process")
    x = ds.x_test[idx]
    train_max = max(r[4] for r in ds.x_train)
    at_max = x[:4] + [train_max] + x[5:]
    return f.score([x])[0], f.score([at_max])[0], train_max


def roc_vs_pr(ds: Dataset | None = None, benign_copies: int = 20) -> dict:
    """Same model, same attacks. Make benign traffic 20x bigger: ROC AUC does not move,
    average precision falls. Real SOC volume looks like the second case."""
    ds = ds or build_dataset()
    s = am.IsolationForest(seed=7).fit(ds.x_train).score(ds.x_test)
    y = ds.y_test
    big_s = [v for v, l in zip(s, y) if l] + [v for v, l in zip(s, y) if not l] * benign_copies
    big_y = [1] * sum(y) + [0] * ((len(y) - sum(y)) * benign_copies)
    return {
        "roc_auc": roc_auc(s, y), "ap": average_precision(s, y),
        "roc_auc_big": roc_auc(big_s, big_y), "ap_big": average_precision(big_s, big_y),
        "base_rate": sum(y) / len(y), "base_rate_big": sum(big_y) / len(big_y),
    }


# ---- masking and seasonality --------------------------------------------------------------------

def masking_demo(seed: int = 3) -> dict:
    """History of a DBA host's nightly MB out, with two old 18 GB exports nobody removed.
    Tonight: 2,500 MB. Mean/std is inflated by the old outliers; median/MAD is not."""
    rng = random.Random(seed)
    history = [max(1.0, rng.gauss(120, 25)) for _ in range(60)] + [18000.0, 16500.0]
    tonight = 2500.0
    plain = am.PlainZ().fit([[v] for v in history]).score([[tonight]])[0]
    robust = am.RobustZ().fit([[v] for v in history]).score([[tonight]])[0]
    clean_plain = am.PlainZ().fit([[v] for v in history[:-2]]).score([[tonight]])[0]
    return {"plain_z": plain, "robust_z": robust, "plain_z_clean_history": clean_plain}


def seasonality_demo(seed: int = 4) -> dict:
    """svc-backup sends ~2 GB every night at 01:00 and ~50 MB in other hours."""
    rng = random.Random(seed)
    by_hour = defaultdict(list)
    flat = []
    for _day in range(28):
        for h in range(24):
            v = rng.gauss(2000, 100) if h == 1 else max(1.0, rng.gauss(50, 10))
            by_hour[h].append(v)
            flat.append([v])
    seasonal = am.seasonal_baseline(by_hour)
    glob = am.RobustZ().fit(flat)
    nightly, odd = (1, 2050.0), (14, 1800.0)
    return {
        "global_z_nightly_backup": glob.score([[nightly[1]]])[0],
        "seasonal_z_nightly_backup": am.seasonal_z(nightly[1], nightly[0], seasonal),
        "global_z_2pm_transfer": glob.score([[odd[1]]])[0],
        "seasonal_z_2pm_transfer": am.seasonal_z(odd[1], odd[0], seasonal),
    }


# ---- concept drift ------------------------------------------------------------------------------

def _threshold(model, x_train, q: float = 0.99) -> float:
    s = sorted(model.score(x_train))
    return s[int(q * (len(s) - 1))]


def drift_demo() -> dict:
    """Month A: fit on weeks 1-2, alert threshold = 99th percentile of training scores.
    Month B: the business opens a night support desk (sales log in ~21:30, MB out x3).
    Old model on month B weeks 3-4: false positives spike. Retrain on month B weeks 1-2 (after
    the change ticket confirms the new normal): false positives fall, the DBA export still alerts."""
    a = build_dataset()
    m_old = am.IsolationForest(seed=7).fit(a.x_train)
    thr_old = _threshold(m_old, a.x_train)
    fp_before = sum(1 for s, y in zip(m_old.score(a.x_test), a.y_test) if s > thr_old and not y)

    month_b = at.generate_after_change()
    b_train, b_test = at.split_train_test(month_b)
    y_b = [r.label for r in b_test]
    x_b_old = at.featurize(b_test, a.baseline)                # old baselines, old model
    s_old = m_old.score(x_b_old)
    fp_after_old = sum(1 for s, y in zip(s_old, y_b) if s > thr_old and not y)
    fp_sales_old = sum(1 for s, y, r in zip(s_old, y_b, b_test) if s > thr_old and not y and r.role == "sales")

    base_new = at.fit_baseline(b_train)                         # retrain: new baselines and model
    x_b_train = at.featurize(b_train, base_new)
    m_new = am.IsolationForest(seed=7).fit(x_b_train)
    thr_new = _threshold(m_new, x_b_train)
    s_new = m_new.score(at.featurize(b_test, base_new))
    fp_after_new = sum(1 for s, y in zip(s_new, y_b) if s > thr_new and not y)
    tp_new = sum(1 for s, y in zip(s_new, y_b) if s > thr_new and y)
    return {
        "benign_test_sessions_a": len(a.y_test) - sum(a.y_test),
        "benign_test_sessions_b": len(y_b) - sum(y_b),
        "fp_before_change": fp_before,
        "fp_after_change_old_model": fp_after_old,
        "fp_after_change_old_model_sales": fp_sales_old,
        "fp_after_retrain": fp_after_new,
        "attacks_b": sum(y_b),
        "attacks_caught_after_retrain": tp_new,
    }


# ---- evasion: low and slow, and the peer-group feature -------------------------------------------

STATIC_RULE_MB = 500       # "alert on any session sending more than 500 MB"
Z_ALERT = 3.5              # the usual modified z-score cut-off


def weekly_totals(rows) -> dict[tuple[str, int], float]:
    tot = defaultdict(float)
    for r in rows:
        tot[(r.user, r.day // 7)] += r.mb_out
    return tot


def self_baseline_z(tot, user: str, week: int, window: int = 4) -> float | None:
    """This week vs the same user's previous weeks (the baseline keeps learning, so a slow ramp
    becomes 'normal'). Std is floored at 10% of the mean so a quiet user does not explode."""
    hist = [tot[(user, w)] for w in range(max(0, week - window), week)]
    if len(hist) < 2:
        return None
    mu = statistics.fmean(hist)
    sd = max(statistics.pstdev(hist), 0.1 * mu)
    return (tot[(user, week)] - mu) / sd


def peer_group_z(tot, roster: dict[str, list[str]], user: str, role: str, week: int) -> float:
    """This week vs the same week of the other people in the same role (robust z)."""
    peers = [tot[(u, week)] for u in roster[role] if u != user]
    med = statistics.median(peers)
    mad = statistics.median(abs(v - med) for v in peers) or 1e-9
    return 0.6745 * (tot[(user, week)] - med) / mad


def ueba_risk(self_z: float | None, peer_z: float, weeks_flagged_before: int, session_alerts: int = 0) -> int:
    """Tiny entity risk score, 0-100: points per signal, plus persistence, capped.
    Low and slow is, by definition, persistent: every earlier peer-anomalous week adds 10.
    Real UEBA products weight and decay many more signals; the idea is the same."""
    score = 0
    if peer_z > Z_ALERT:
        score += 50 + 10 * weeks_flagged_before
    if self_z is not None and self_z > Z_ALERT:
        score += 30
    score += 20 * session_alerts
    return min(100, score)


def _entity_week_risk(tot, roster, user, role, week) -> tuple[int, float, float | None]:
    prior = 0
    for w in range(week - 1, -1, -1):          # consecutive earlier weeks above the peer cut-off
        if peer_group_z(tot, roster, user, role, w) > Z_ALERT:
            prior += 1
        else:
            break
    pz = peer_group_z(tot, roster, user, role, week)
    sz = self_baseline_z(tot, user, week)
    return ueba_risk(sz, pz, prior), pz, sz


def evasion_demo(victim: str = "sal-13@corp.example", weeks: int = 6) -> dict:
    rows = at.generate_low_and_slow(victim=victim, weeks=weeks)
    roster = at.users_by_role()
    role_of = {u: r for r, us in roster.items() for u in us}

    # per-session detectors trained on week 1 (before the attacker arrived)
    train = [r for r in rows if r.day < 7]
    test = [r for r in rows if r.day >= 7]
    base = at.fit_baseline(train)
    x_train, x_test = at.featurize(train, base), at.featurize(test, base)
    forest = am.IsolationForest(seed=7).fit(x_train)
    thr = _threshold(forest, x_train)
    rz = am.RobustZ().fit(x_train)
    victim_idx = [i for i, r in enumerate(test) if r.user == victim]
    mb_col = at.FEATURES.index("log_mb_out")

    tot = weekly_totals(rows)
    per_week = []
    for w in range(0, weeks):
        risk, pz, sz = _entity_week_risk(tot, roster, victim, "sales", w)
        per_week.append({"week": w + 1, "mb": round(tot[(victim, w)]), "self_z": sz, "peer_z": pz,
                         "risk": risk})

    last = weeks - 1
    risk_rank = sorted(((_entity_week_risk(tot, roster, u, role_of[u], last)[0], u) for u in role_of),
                       key=lambda t: (-t[0], t[1]))
    return {
        "victim": victim,
        "victim_sessions": len(victim_idx),
        "max_session_mb": max(r.mb_out for r in test if r.user == victim),
        "static_rule_hits": sum(1 for r in test if r.user == victim and r.mb_out > STATIC_RULE_MB),
        "max_session_egress_z": max(rz.per_feature(x_test[i])[mb_col] for i in victim_idx),
        "iforest_alerts": sum(1 for i in victim_idx if forest.score([x_test[i]])[0] > thr),
        "per_week": per_week,
        "top_risk": risk_rank[:3],
    }
