# 06. ML anomaly detection for the SOC: baselines, Isolation Forest, UEBA and the traps

> **Module:** 15 · AI for Security Operations · **Week:** 19 · **Time:** ~7 hours
> **You will:** decide when a rule, a statistical baseline, an ML model or an LLM is the right detector; build an Isolation Forest, a median/MAD baseline and a PCA "autoencoder" from scratch on fake login and egress telemetry; rank alerts under an alert budget with precision@k; see the base-rate fallacy, concept drift and low-and-slow evasion in numbers; and catch the evasion with a peer-group UEBA feature.
> **Certification map:** CySA+ (security monitoring, behavioural analysis); SC-200 (Sentinel UEBA and anomalies); Splunk MLTK topics; GIAC/SANS-style detection engineering; NIST AI 100-2 (evasion and poisoning).
> **Lab:** [`lab/anomaly_models.py`](lab/anomaly_models.py), [`lab/anomaly_eval.py`](lab/anomaly_eval.py), [`lab/anomaly_telemetry.py`](lab/anomaly_telemetry.py), demo [`lab/anomaly_demo.py`](lab/anomaly_demo.py), tests [`lab/test_ml_anomaly_soc.py`](lab/test_ml_anomaly_soc.py).

**Navigation:** [← 05 SOC copilot and hunting](05-soc-copilot-and-threat-hunting.md) · [Module 15 README](README.md) · [07 Building a guarded SOC agent →](07-building-a-guarded-soc-agent.md)

---

## In one minute

- Lessons 01 to 05 used **LLMs** to draft text. This lesson is the older kind of AI in the SOC: **anomaly detection** on numbers (logins, bytes, processes). It does not write; it **ranks**.
- **Rules** catch what you can describe. **Baselines** (z-score, median/MAD, per-hour) catch "far from normal" on one measure. **Isolation Forest** and **autoencoders** catch unusual *combinations*. **LLMs** explain and summarise; they are not detectors for this job.
- **Anomalous is not malicious.** In the lab, on-call engineers logging in at 23:00 fill the z-score list. The output is a ranked queue for analysts, never a verdict.
- Judge a detector with **precision@k under your alert budget**, not accuracy or ROC AUC. With 1 attack in 10,000 events, a "99% accurate" detector gives **99 true and 9,999 false alerts a day**.
- In the lab: the forest alone fills a 10-alert queue at **P@10 = 0.5**; one plain rule ("process never seen in the fleet") plus the forest reaches **0.7 and finds all 7 attacks**.
- Models go stale: after a business change false positives jump **from 7 to 120**; retraining on the confirmed new normal brings them to **4**. Attackers adapt: a **low-and-slow** exfiltration beats every per-session detector, and a **peer-group** comparison catches it (peer z 5 to 19 for five weeks, entity risk 90).

![ML anomaly detection in the SOC](../../images/cyb-15-ml-anomaly-detection.svg)

---

## 1. Why it matters in a SOC / cloud-security job

Every SIEM now ships "ML" or "UEBA" features: Sentinel UEBA and anomaly rules, Splunk's Machine Learning Toolkit, Elastic ML jobs, plus EDR and NDR products with behavioural models. Vendors sell them as "finds the unknown unknowns". In practice the analyst gets a score, a "first time" flag, or an "unusual volume" alert, and must decide whether to act.

The interview question is rarely "what is an Isolation Forest". It is "this UEBA alert says the DBA's behaviour is anomalous: what do you do, and how do you know the model is any good?" This lesson gives you the mechanics, the evaluation maths and the failure modes so you can answer with numbers. It builds on [SIEM concepts](../06-siem-sentinel-splunk/01-siem-concepts.md), [detection engineering](../06-siem-sentinel-splunk/02-detection-engineering.md), [Sentinel UEBA](../06-siem-sentinel-splunk/03-microsoft-sentinel.md#27-ueba-and-watchlists) and [precision and recall in SOC words](04-detection-engineering-with-ai.md#23-precision-and-recall-in-soc-words).

---

## 2. Understand it

### 2.1 Rules, statistics, ML or an LLM: which one fits

| Detector | Best when | Weak when | Lab example |
|---|---|---|---|
| **Rule / signature** | You can describe the bad thing exactly (a known tool, a known sequence, a never-seen value) | The attacker changes one detail; "unusual" is relative to a person | "Process never seen anywhere in the fleet" catches `rclone.exe` |
| **Statistical baseline** (z-score, MAD, per-hour) | One measure, a clear "normal" for an entity (bytes per user, logins per hour) | Many weak signals that matter only together; strong seasonality you did not model | Median/MAD flags a 2,500 MB night on a ~120 MB host |
| **Unsupervised ML** (Isolation Forest, autoencoder) | Many features; unusual *combinations*; no labels | Explaining "why"; values outside the training range; drift | Forest ranks the DBA's 02:30 18 GB export first |
| **Supervised ML** (classifier) | Lots of good labels for a stable attack class (phishing, malware families) | New attack types; label noise; attackers probing the model | Not in this lab; see the [evasion lab](../../cheat-sheets/labs/evasion-and-adversarial-training/README.md) |
| **LLM** | Explaining an alert, drafting a query or summary, reading messy text | Scoring millions of numeric events; arithmetic; consistency | Lessons 01 to 05 |

A good SOC uses all of them in layers: rules for the known, baselines and ML to rank the unusual, an LLM to explain, and an analyst to decide. The [detection signals lab](../../cheat-sheets/labs/detection-signals/README.md) has 37 rule-based detections; its **insider threat** rule (a DBA pulling bulk rows outside their own baseline hours, raised by a DLP copy) is a hand-written version of what UEBA does with statistics.

### 2.2 Isolation Forest: anomalies are easy to cut off

**Idea.** Pick a random feature, pick a random split value between its min and max, and split the data. Repeat inside each half. A normal point sits in a crowd, so it takes many cuts to get it alone. A strange point sits far from the crowd, so a few random cuts isolate it. **Short average path = anomaly.**

**DBA analogy.** Think of a B-tree index built with random keys. Looking up a common value walks deep into the tree. An odd value ends up alone in a leaf near the top.

| Piece | What it does | Lab value |
|---|---|---|
| Trees | Many random trees; average the path lengths to cut the noise | 100 |
| Sample size (psi) | Each tree sees a small random sample; anomalies are easier to isolate in small samples | 256 (the usual default) |
| Max depth | Stop at about log2(psi); deeper levels only separate normal points | 8 |
| `c(n)` | Average path length of a failed search in a binary search tree of n points: `2 H(n-1) - 2(n-1)/n`, with `H(i) ≈ ln(i) + 0.5772`. Used to normalise, and added at leaves that still hold several points | c(256) ≈ 10.24 |
| Score | `s(x) = 2^(-E[h(x)] / c(psi))`. Close to 1 = anomaly; about 0.5 or less = normal | DBA export 0.75; median benign session 0.42 |

Two traps the lab proves:

- **It cannot see past its training range.** Splits are drawn between the training min and max. In the lab, the `rclone.exe` session has a process rarity of 8.3, twice the training maximum of 4.04, and it gets **exactly** the same score as a row at 4.04. A value that is extreme on one feature only, in a feature with a long benign tail, can rank low. A first-seen rule fixes that for free.
- **scikit-learn flips the sign.** `IsolationForest.score_samples` returns the *negative* of the paper's score (lower = more abnormal), and `decision_function` subtracts an offset set by `contamination`. Read the docs for your version before you set a threshold.

### 2.3 Autoencoders: anomalies are hard to rebuild

**Idea.** Train a network to squeeze each row into a few numbers (encode) and rebuild it (decode). It learns the main patterns of normal data, such as "more minutes online means more MB out". A row that breaks those patterns, like 18 GB in a 40-minute session, rebuilds badly. **High reconstruction error = anomaly.**

The lab uses the simplest autoencoder there is: **PCA**. Power iteration finds the strongest direction in the standardised training data; each row is projected onto it and rebuilt; the score is the squared error. A deep autoencoder does the same with curved patterns. The lessons carry over: train on clean data (if attacks are in the training set, the model learns to rebuild them), and expect it to miss attacks that look normal on every measure.

### 2.4 Statistical baselines: z-score, MAD and seasonality

| Method | Formula (per feature) | Use it for | Trap |
|---|---|---|---|
| **z-score** | (x − mean) / std | Quick check on clean, bell-shaped data | Old outliers inflate the std and hide new ones (**masking**) |
| **Robust z (median/MAD)** | 0.6745 × (x − median) / MAD | Real telemetry with spikes and long tails | MAD is 0 when most values are 0 (failed logins): fall back to the mean absolute deviation |
| **Seasonal baseline** | Median/MAD per hour of day (or day of week, month-end) | Backups, batch jobs, payroll runs | Needs enough history per bucket; holidays break it |
| **Entity baseline** | Any of the above, per user or host | "Unusual *for this person*" | Learns slowly growing abuse as normal (section 2.9) |

Lab numbers: a 2,500 MB night against 60 nights of ~120 MB **plus two old 18 GB exports** scores **plain z 0.6** (missed) but **robust z 89** (caught). The nightly 2 GB backup at 01:00 scores **193** against a global baseline (an alert every night) and **0.16** against the 01:00 baseline; a 1,800 MB transfer at 14:00 still scores **209** per hour.

**DBA analogy.** You already did this with AWR: "is this redo rate high?" means "high for a Monday at 09:00", not "high compared with the yearly average". A seasonal baseline is an AWR baseline for security.

### 2.5 UEBA: entities, peer groups and risk scores

User and Entity Behaviour Analytics (UEBA) wraps baselines and models around **entities** (users, hosts, service accounts, IPs, applications) instead of single events.

| Building block | Question it answers | Lab version |
|---|---|---|
| **Entity baseline** | Is this unusual for *this* user? | Hour vs the user's median hour; MB this week vs their own last four weeks |
| **Peer group** | Is this unusual for *people like this user*? | MB this week vs the other 19 sales users (robust z) |
| **First-seen / rare** | Has anyone here ever done this? | Process rarity across the fleet; first-seen process rule |
| **Risk score** | Which entity should an analyst look at first? | 50 points for a peer anomaly, +10 per earlier anomalous week, +30 for a self-baseline anomaly, capped at 100 |
| **Context** | Is there a business reason? | Role from HR, on-call rota, change tickets (the lab uses role only) |

Peer groups come from HR (department, job title), from identity data (same groups, same apps), or from clustering behaviour. Keep them meaningful: "all 5,000 employees" is not a peer group. Very small peer groups (the 6 finance users in the lab) give noisy scores; the lab shows one finance user reaching 50 points for one week.

When UEBA points at an identity, the response is identity work: revoke every session and token, not just the password. That is [module 14, lesson 03](../14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md), and the [module 14 README](../14-defending-against-ai-driven-attacks/README.md) explains why attackers using AI make "blend in with normal" easier.

### 2.6 Feature engineering for security telemetry

The model is only as good as the numbers you give it. Raw logs are not features.

| Feature | Built from | Why this shape | Benign look-alike |
|---|---|---|---|
| **Login hour vs usual** | Sign-in time, user's median hour, on a 24-hour circle (23:00 and 01:00 are 2 hours apart) | "02:00" means nothing; "7 hours off this person's habit" does | On-call, travel, new shift pattern |
| **Travel speed** | Distance between consecutive sign-in locations / time between them, log scale | Impossible travel is a speed, not a place | VPN exits, mobile carrier IPs, cloud proxies |
| **MB out (log)** | Proxy, firewall, cloud egress | Bytes are heavy-tailed; log keeps one big day from flattening the scale | Backups, video calls, large uploads by design teams |
| **Session minutes (log)** | Sign-in to sign-out | Gives the "per hour" context for MB out | Long builds, overnight jobs |
| **Process rarity** | −log2(sessions with this process / all sessions) across the fleet | One rare tool is a stronger signal than many common ones | New software roll-out, developers' tools |
| **Failed-auth ratio** | Failed / total sign-in attempts | A ratio does not punish busy users | Expired passwords after a policy change |
| **Peer deviation** | Entity's value vs its peer group's median | Catches abuse that is normal for the person but not for the role | New project, promotion, role change not yet in HR |

Rules of thumb: log-scale anything heavy-tailed; make time circular; prefer ratios to raw counts; compute baselines from the **training window only** (or you leak the answer into the feature); keep the feature code in git with tests like any detection.

### 2.7 Public intrusion datasets and their pitfalls

Training material and papers often use these. Know them, and know why a great score on them proves little about your SOC. Details below are summaries; verify at source before you quote numbers.

| Dataset | What it is (verify at source) | Known pitfalls |
|---|---|---|
| **KDD Cup 99** | Features derived from the 1998 DARPA intrusion evaluation (simulated military network) | Very old traffic and attacks; huge numbers of duplicate records; simulation artefacts that let models "cheat"; attack classes dominate the test set |
| **NSL-KDD** | A cleaned subset of KDD Cup 99 with duplicates removed (2009) | Same 1998 traffic underneath; still nothing like a modern cloud or SaaS estate |
| **CICIDS2017** | Labelled flows from a testbed with scripted attacks over five days (Canadian Institute for Cybersecurity) | Published analyses report flow-extraction and labelling errors; attacks fall on specific days and hosts, so a model can learn "time or IP" instead of behaviour |
| **UNSW-NB15** | Synthetic mix of normal and attack traffic from a traffic generator (UNSW Canberra, 2015) | Generator artefacts; class balance chosen by the authors, not by reality |

The four traps that repeat across all of them (the "Dos and Don'ts of ML in computer security" paper in the references lists more):

1. **Outdated.** Old protocols, no cloud identity, no SaaS, no encrypted everything.
2. **Label noise.** Some "attacks" are benign and some benign rows are attack traffic; the model learns the mistakes.
3. **Leakage.** Random train/test splits put near-duplicate flows on both sides; identifiers like IP, port or timestamp give the label away. Split by time and by host.
4. **Unrealistic class balance.** Many sets are 20% to 80% attack. Your SOC is closer to 0.001%. Precision measured at a 20% base rate collapses at yours (section 2.8).

Use public sets to learn the tools. Use your own logs, with red-team or replayed attacks, to decide whether a model is worth deploying.

### 2.8 Evaluation for rare attacks

**Base-rate fallacy.** A detector's precision depends on how rare attacks are, not only on how good the detector is. With true positive rate 99% and false positive rate 1% on 1,000,000 events a day (lab output, section 4.1):

| Attacks per event | True alerts | False alerts | Precision |
|---|---|---|---|
| 1 in 100 | 9,900 | 9,900 | 50% |
| 1 in 1,000 | 990 | 9,990 | 9% |
| 1 in 10,000 | 99 | 9,999 | **under 1%** |
| 1 in 100,000 | 10 | 10,000 | 0.1% |

**What to measure instead:**

| Metric | Meaning | Why the SOC cares |
|---|---|---|
| **Alert budget** | How many alerts from this detector the team can actually triage per day | It is the real constraint; size thresholds to it |
| **Precision@k** | Of the top k alerts (k = budget), how many are real | "If we only look at 10, how many are worth it?" |
| **Recall@k** | Of all real attacks, how many are in the top k | "What do we miss at this budget?" |
| **PR curve / average precision** | Precision and recall across thresholds | Moves with the base rate, like your queue does |
| **ROC AUC** | Chance a random attack scores above a random benign row | Ignores the base rate: the lab makes benign traffic 20x bigger and ROC AUC stays **0.966**, while average precision falls **0.709 → 0.589** |

Measure on a **time-based split** (train on the past, test on the future), on **your** data, with planted or red-team attacks, and report the result as "P@k at our volume".

### 2.9 Concept drift and retraining

Normal changes: a new office, a new shift, a SaaS migration, a reorganisation. A model trained on last month then flags this month's normal as abnormal (false-positive storm) or, worse, the new normal hides attacks. The general theory, kinds of drift and drift tests are in [AI quality monitoring, section 2.6](../../06-ai-devsecops/ai-quality-monitoring/README.md#26-drift-four-kinds); here is the SOC version.

| Step | What to do |
|---|---|
| Watch | Alert volume per detector per day; share of alerts closed as benign; feature distributions |
| Link to change | Change tickets, HR moves, new apps. A drift alert with a change ticket is expected; without one, investigate |
| Retrain | On a recent window **after a human confirms the new normal**, with planted attacks to prove it still catches them |
| Guard | Never retrain blindly on everything: if an attacker was active in the window, you teach the model that the attack is normal (poisoning, section 2.10) |
| Version | Keep model, features, threshold and training window together, like a release |

Lab: the business opens a night support desk; sales log in around 21:30 and send three times more data. The old model's false positives jump from **7 to 120** (116 of them sales). Retrained on the first two weeks of the new month, it drops to **4**, and the two planted DBA exports are still caught.

### 2.10 Adversarial evasion and poisoning of security ML

Security models have an opponent who reads the same blog posts you do.

| Attack | How it looks in a SOC | Defence |
|---|---|---|
| **Evasion: stay under thresholds** | Exfiltrate 25 MB per session instead of 18 GB; work office hours; use approved apps | Aggregate over time (per week), compare with peers, add rules for the exfil channel |
| **Evasion: mimicry** | Use the victim's own device, location and habits (session cookie theft) | Device and token binding, peer comparison, sequence features |
| **Poisoning: low and slow** | Raise your own baseline a little every week so self-comparison accepts it | Peer baselines, fixed reference windows, caps on how fast a baseline may move |
| **Poisoning: training data** | Generate noise during the training window, or inject events that relabel "attack" as "normal" | Clean training windows, data provenance, outlier removal before training ([training-data hygiene lab](../../cheat-sheets/labs/training-data-hygiene/README.md)) |
| **Model probing** | Test which actions trigger alerts, then avoid them | Do not expose scores; watch for probing patterns; red-team your own detectors |

Lab: an attacker on a sales account adds a little egress to every session for five weeks. The biggest session is 211 MB, under the static 500 MB rule; the bytes-out z-score per session never passes 1.4; the forest raises one alert, for a short early session with a failed login, not for the egress; the user's own weekly baseline learns the ramp (self z at most 3.1). Compared with the other 19 sales users, the account sits at **peer z 5.2 to 19.5 for five straight weeks** and tops the entity risk list at 90.

The adversarial ML theory (FGSM, PGD, certified defences, how to evaluate a defence) is in [adversarial ML defenses](../../02-llm-security/adversarial-ml-defenses/README.md); a hands-on evasion and extraction lab is the [evasion and adversarial training lab](../../cheat-sheets/labs/evasion-and-adversarial-training/README.md).

### 2.11 Tools you will meet (hedged)

Product names, licences and features change often; verify at source before you rely on any of these.

| Tool | What it offers (verify at source) | Notes |
|---|---|---|
| **Splunk Machine Learning Toolkit (MLTK)** | SPL commands such as `fit` and `apply` for models including density and clustering-based outlier detection; Splunk also has a separate data-science app for deep learning | Check the current app name, support status and which algorithms ship with your version |
| **Microsoft Sentinel UEBA and anomalies** | Entity behaviour baselines and peer insights in tables such as `BehaviorAnalytics`, `IdentityInfo` and `Anomalies`; built-in anomaly rule templates | Sentinel is moving into the Defender portal; check supported data sources and table names |
| **Elastic ML anomaly detection jobs** | Time-series and population jobs with per-entity baselines, influencers and anomaly scores; prebuilt security jobs | Needs a paid subscription tier at the time of writing; check the licence page |
| **scikit-learn `IsolationForest`** | The same algorithm as the lab, plus `contamination`, `max_samples` and parallel trees | Sign convention differs from the paper (section 2.2) |
| **PyOD** | Python library with dozens of outlier detectors (Isolation Forest, autoencoders, LOF, ECOD and more) behind one API | Good for comparing detectors on your own data; check maintenance status |

---

## 3. From DBA to security

| DBA practice | Anomaly detection practice |
|---|---|
| AWR baseline for "normal Monday 09:00" load | Seasonal, per-entity baseline |
| `AVG()` hides one runaway session; you look at the top SQL by elapsed time | Mean/std hides outliers; use median/MAD and ranked lists |
| Index on a rare value is selective; one on a common value is not | Process rarity: rare tools carry more signal |
| Statistics go stale after a big data load; you re-gather stats | Concept drift after a business change; you retrain (after checking the load was legitimate) |
| A slow-growing tablespace never trips the 90% alarm until it is too late | Low and slow beats thresholds; watch trends and compare with peers |
| Unified Audit shows `expdp` at 02:30 by a DBA account | The planted "off-hours bulk export" in this lab and the insider rule in the [detection signals lab](../../cheat-sheets/labs/detection-signals/README.md); see also [database activity monitoring](../11-database-security/03-activity-monitoring-and-siem.md) |

---

## 4. Hands-on

### 4.1 Run the demo

```bash
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/anomaly_demo.py
```

Real output:

```text
=== (e) ML ANOMALY DETECTION FOR THE SOC ===

sessions: 393 training (weeks 1-2, clean), 404 scored (weeks 3-4), 7 planted attacks (base rate 1.7%)
features: hour_dev, travel_kmh, log_mb_out, log_minutes, proc_rarity, fail_ratio

1) Alert budget k=10: which detector fills the queue best?
  detector                    P@k   R@k  caught | false positives by role
  isolation_forest            0.5  0.71  dba_offhours_export, impossible_travel, password_spray | dba, engineering, engineering, dba, finance
  robust_z (MAD)              0.3  0.43  impossible_travel, password_spray | engineering, engineering, engineering, engineering, engineering, engineering, sales
  plain_z (std)               0.4  0.57  dba_offhours_export, impossible_travel, password_spray | engineering, engineering, engineering, engineering, engineering, engineering
  pca_reconstruction          0.5  0.71  dba_offhours_export, impossible_travel, password_spray | engineering, engineering, engineering, engineering, engineering
  rule + isolation_forest     0.7  1.00  dba_offhours_export, impossible_travel, password_spray, rare_process | dba, engineering, engineering
  forest score of the rclone session: 0.519; same row with rarity cut to the training max 4.037: 0.519 (identical: the forest cannot see past its training range)

2) Base-rate fallacy: a detector with TPR 99% and FPR 1%, on 1,000,000 events a day
  prevalence 0.01    true alerts  9,900  false alerts  9,900  precision 50.00%
  prevalence 0.001   true alerts    990  false alerts  9,990  precision 9.02%
  prevalence 0.0001  true alerts     99  false alerts  9,999  precision 0.98%
  prevalence 1e-05   true alerts     10  false alerts 10,000  precision 0.10%
  ROC AUC 0.966 -> 0.966 when benign traffic is 20x bigger; average precision 0.709 -> 0.589 (base rate 1.73% -> 0.088%)

3) Baselines: masking and seasonality
  2,500 MB tonight vs 60 nights of ~120 MB plus two old 18 GB exports: plain z 0.6, robust z 89.1 (plain z with the old exports removed: 90.3)
  nightly 01:00 backup 2,050 MB: global z 193, per-hour z 0.16
  1,800 MB at 14:00:           global z 169, per-hour z 209

4) Concept drift: the business opens a night support desk (sales log in ~21:30, MB out x3)
  false positives before the change: 7 of 397 benign sessions
  after the change, old model:       120 of 388 (116 of them sales)
  after retraining on the new normal: 4; planted DBA exports still caught: 2 of 2

5) Evasion: low-and-slow exfiltration from a sales account, and the peer-group feature
  sal-13@corp.example: 25 sessions, biggest 210.8 MB; static '> 500 MB' rule hits: 0; max per-session egress z: 1.4; forest alerts: 1
  week    MB  self z  peer z  risk
     1   265     n/a    -0.4     0
     2   519     n/a     5.2    50
     3   522     1.0     5.3    60
     4   655     1.8    10.8    70
     5   755     1.9    13.5    80
     6   924     3.1    19.5    90
  top entity risk in week 6: sal-13@corp.example 90, fin-04@corp.example 50, eng-12@corp.example 30
```

### 4.2 How to read this

- **Part 1: no single detector wins.** The forest and PCA each fill half the queue with real attacks. Robust z is worst here, not because MAD is bad, but because it takes the *maximum* over features one at a time, and on-call engineers are far from their usual hour. The forest weighs features together and pushes them down. Nobody's model finds `rclone.exe`; a one-line first-seen rule does. **Rules and ML are partners.**
- **The rclone line** is the range trap from section 2.2 in action: 8.3 and 4.04 get the same score.
- **Part 2** is why "99% accurate" means nothing in a SOC, and why the lab reports P@k. The ROC line shows the metric that cannot see volume.
- **Part 3:** masking is why your baseline must use robust statistics or clean history; seasonality is why backups should not page anyone at 01:00.
- **Part 4:** the retrain is safe here because the change was confirmed and the planted exports prove the model still works. Retraining is a change; treat it like one.
- **Part 5:** self z for weeks 1 and 2 is `n/a` because the lab needs two weeks of history first; by week 3 the ramp is already "normal" for the user. Only the peer view sees it.

### 4.3 Run the tests

```bash
.venv/Scripts/python -m pytest cybersecurity-track/15-ai-for-security-operations -p no:cacheprovider
```

`test_ml_anomaly_soc.py` has 27 tests, one per claim above: the `c(n)` normaliser, an outlier isolated in fewer splits, the range trap, masking, the MAD fallback, seasonality, power iteration, reconstruction error, P@10 per detector, rule + forest, base rate, ROC vs AP, drift and retrain, low and slow, the peer-group catch and the risk ranking.

### 4.4 Break it yourself

1. In `anomaly_telemetry.py`, raise the on-call share from 3% to 10%. Predict what happens to robust z P@10, then run the demo.
2. Train the forest on **all four weeks** (attacks included) instead of the clean first two. How much do the DBA exports' scores fall? That is training-set contamination.
3. Change the low-and-slow attack to 60 MB per session per week. Which per-session detector notices first? Then try 10 MB: does the peer view still catch it every week?
4. Add a seventh feature, "MB out vs role median for this session", to `featurize`. Does the forest now flag any low-and-slow sessions? Why does a weekly aggregate still work better?
5. Shrink the finance peer group to 3 users and watch the false peer anomalies grow. What is the smallest peer group you would trust?
6. Optional, on your own machine: run scikit-learn's `IsolationForest` on the same features (export them to CSV) and compare the ranking. Remember the sign flip.

---

## 5. Practice platforms

- Splunk **BOTS** datasets with the Machine Learning Toolkit (if your Splunk instance has it): build a per-user outbound-bytes baseline and compare `fit DensityFunction` with a robust z in SPL. Verify command names in your MLTK version.
- **Microsoft Sentinel** trial workspace: enable UEBA on a test tenant and read the `BehaviorAnalytics` and `Anomalies` tables after a week.
- **Elastic** trial: create a population job on authentication logs (rare user per host).
- Kaggle and university pages for NSL-KDD, CICIDS2017 and UNSW-NB15: reproduce one paper's number, then repeat with a **time-based** split and a realistic base rate and compare.
- TryHackMe and HTB rooms on SIEM, Splunk and Sentinel (check current names). Only test systems you own or have written permission to test.

---

## 6. Three realistic scenarios

1. **The UEBA alert says "DBA account: unusual volume, unusual hour, first-time tool `expdp`" at 02:30.** *Response:* check the change calendar and on-call rota; if there is no ticket, treat it as a possible insider or stolen DBA credential. Pull Unified Audit and DAM for the session, check the destination of the export file, and look for a DLP or USB event afterwards (the insider rule in the [detection signals lab](../../cheat-sheets/labs/detection-signals/README.md)). If confirmed, revoke the DBA's sessions and wallet credentials, not just the password ([module 14, lesson 03](../14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md)).
2. **Monday after a reorganisation, the "anomalous logon" rule fires 400 times.** *Response:* this is drift, not an attack wave. Confirm the change (new shift, new office, new VPN), sample 20 alerts to make sure nothing real is hiding, suppress with an expiry date, retrain the baseline on the new normal with planted test events, and record the change. Ask why the change board did not tell the SOC.
3. **A vendor demo shows 99.8% accuracy on CICIDS2017.** *Response:* ask for precision@k at your volume on your data, with a time-based split. Ask whether hosts and days were separated between training and test. Ask what happens at a 0.01% base rate and how the model is retrained after drift. Run a proof of concept with your red team's replayed attacks.

---

## 7. Common mistakes

- Treating an anomaly score as a verdict. It is a priority, not a conclusion.
- Reporting accuracy or ROC AUC for a rare-event detector.
- Training on a window that contains the attacks you want to find, or computing feature baselines on the test data (leakage).
- Using mean/std on heavy-tailed telemetry.
- Ignoring seasonality (backups, month-end, payroll) and drowning in nightly false positives.
- Retraining automatically on everything, so an attacker's slow ramp becomes the new normal.
- Peer groups that are too big ("all staff") or too small (three people).
- Trusting a great score on KDD Cup 99 or a random-split CICIDS2017 experiment.
- Dropping the rules because "we have ML now". The lab's best queue is a rule plus a model.

---

## 8. Interview questions

<details><summary><b>Q1. When would you use a rule, a statistical baseline, an ML anomaly model or an LLM for detection?</b></summary>Rules for things you can describe exactly (known tools, first-seen values). Baselines for one measure that has a clear normal per entity (bytes, logins), with seasonality where needed. Unsupervised ML for unusual combinations across many features when there are no labels. An LLM to explain and summarise alerts or draft queries, not to score millions of numeric events. In practice, layer them and let an analyst decide.</details>

<details><summary><b>Q2. Explain Isolation Forest to a non-data-scientist.</b></summary>Keep cutting the data at random places. A normal point sits in a crowd and needs many cuts before it is alone; an odd point is alone after a few. Average the number of cuts over many random trees, normalise by c(n), the expected path length for a sample of that size, and turn it into a score near 1 for anomalies. Limits: it cannot score past the range it saw in training, and it gives no reason, so you add per-feature explanations.</details>

<details><summary><b>Q3. How does an autoencoder find anomalies?</b></summary>It learns to compress and rebuild normal rows. Rows that follow normal patterns rebuild well; rows that break them, such as 18 GB in a 40-minute session, rebuild badly, and the reconstruction error is the score. PCA is the linear version. Train it on clean data, or it learns to rebuild the attacks too.</details>

<details><summary><b>Q4. Why median/MAD instead of mean/standard deviation?</b></summary>Security telemetry is heavy-tailed and contains old incidents. A few huge values inflate the standard deviation and hide new outliers (masking). The median and MAD barely move. In the lab, a 2,500 MB night scores 0.6 with mean/std and 89 with median/MAD against the same history.</details>

<details><summary><b>Q5. What is the base-rate fallacy, and how do you evaluate a detector instead?</b></summary>When attacks are rare, even a small false positive rate produces far more false alerts than true ones: 99% detection with 1% false positives at 1 attack in 10,000 events is under 1% precision. Evaluate with precision@k at the team's alert budget, recall@k, and PR curves on a time-based split of your own data at your real base rate. ROC AUC alone ignores volume.</details>

<details><summary><b>Q6. What is UEBA, and why are peer groups useful?</b></summary>Behaviour analytics around entities: per-user and per-host baselines, first-seen and rare events, peer comparison, and a risk score that ranks entities. Peer groups catch abuse that is normal for the person but not for the role, including a baseline the attacker has slowly trained. In the lab, a low-and-slow exfiltration passes every per-session check and the user's own baseline, but is a peer outlier for five weeks.</details>

<details><summary><b>Q7. The anomaly model's false positives tripled after a reorganisation. What do you do?</b></summary>Confirm the business change, sample alerts to make sure nothing real is hidden, suppress with an expiry date, retrain on a recent window that a human confirmed as normal, prove with planted test events that known attacks are still caught, and version the model. Do not retrain blindly, because an attacker active in the window becomes "normal".</details>

<details><summary><b>Q8. How would an attacker evade or poison your anomaly detection?</b></summary>Evade: stay under thresholds, work office hours, mimic the victim's device and apps, spread exfiltration thinly. Poison: raise their own baseline slowly, or add noise during training windows. Defences: weekly aggregates, peer baselines, fixed reference windows and caps on baseline change, rules on the exfiltration channel, clean and versioned training data, and red-teaming your detectors.</details>

---

## 9. Checklist

- [ ] I can explain path length, `c(n)` and the score formula for Isolation Forest.
- [ ] I can say why the forest missed `rclone.exe` and what caught it.
- [ ] I can compute precision for any TPR, FPR and base rate.
- [ ] I can explain why ROC AUC stayed at 0.966 while average precision fell.
- [ ] I did "break it yourself" steps 2 and 3 and can explain the results.
- [ ] I can name four pitfalls of public intrusion datasets.
- [ ] I can design a peer group and a simple risk score for one of my SOC's log sources.

---

## 10. References

Product features, dataset details and paper titles: verify at source.

- Liu, Ting and Zhou, *Isolation Forest*, IEEE ICDM 2008, and *Isolation-based anomaly detection*, ACM TKDD 2012.
- Iglewicz and Hoaglin, *How to Detect and Handle Outliers* (ASQC, 1993): the modified z-score with 0.6745 and the 3.5 cut-off.
- Axelsson, *The base-rate fallacy and the difficulty of intrusion detection*, ACM TISSEC 2000.
- Sommer and Paxson, *Outside the Closed World: On Using Machine Learning for Network Intrusion Detection*, IEEE S&P 2010.
- Arp et al., *Dos and Don'ts of Machine Learning in Computer Security*, USENIX Security 2022.
- Tavallaee et al., *A detailed analysis of the KDD CUP 99 data set*, IEEE CISDA 2009 (introduces NSL-KDD).
- Canadian Institute for Cybersecurity datasets (CICIDS2017): https://www.unb.ca/cic/datasets/ · Engelen, Rimmer and Joosen, *Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study*, IEEE SPW 2021.
- Moustafa and Slay, *UNSW-NB15: a comprehensive data set for network intrusion detection systems*, MilCIS 2015: https://research.unsw.edu.au/projects/unsw-nb15-dataset
- NIST AI 100-2, *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations*: https://csrc.nist.gov/pubs/ai/100/2/e2025/final (check for the latest edition)
- scikit-learn `IsolationForest`: https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html · PyOD: https://github.com/yzhao062/pyod
- Splunk Machine Learning Toolkit: https://docs.splunk.com (search "Machine Learning Toolkit"; check current status)
- Microsoft Sentinel UEBA: https://learn.microsoft.com/azure/sentinel/identify-threats-with-entity-behavior-analytics
- Elastic anomaly detection: https://www.elastic.co/guide/en/machine-learning/current/ml-ad-overview.html
- In this repo: [AI quality monitoring (drift)](../../06-ai-devsecops/ai-quality-monitoring/README.md) · [adversarial ML defenses](../../02-llm-security/adversarial-ml-defenses/README.md) · [evasion and adversarial training lab](../../cheat-sheets/labs/evasion-and-adversarial-training/README.md) · [detection signals lab](../../cheat-sheets/labs/detection-signals/README.md) · [module 14](../14-defending-against-ai-driven-attacks/README.md)

---

**Navigation:** [← 05 SOC copilot and hunting](05-soc-copilot-and-threat-hunting.md) · [Module 15 README](README.md) · [07 Building a guarded SOC agent →](07-building-a-guarded-soc-agent.md)
