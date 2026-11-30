# Quantitative AI Risk: Rapid Audits, FAIR, Monte Carlo and Bayesian Updating

> **Module:** 07 · AI Governance · **Weeks:** 30 · **Time:** ~8 hours
> **You will:** triage a whole portfolio of AI systems in a time-boxed rapid audit, see exactly where a likelihood × impact heat map ranks risks in the wrong order, estimate annual loss in money with a FAIR-style Monte Carlo simulation, update a guardrail's bypass probability from red-team results and incidents with a beta-binomial model, and present the result to a board as a loss exceedance curve against a risk appetite line.

| | |
|---|---|
| **Prerequisites** | [Lesson 03](03-ai-risk-management.md) (5×5 scoring, inherent and residual risk, appetite, acceptance); [Lesson 01](01-ai-inventory-and-system-register.md) (tiers); basic idea of a probability and a percentile |
| **Lab** | [`lab/quant_risk.py`](lab/quant_risk.py), [`lab/demo_quant_risk.py`](lab/demo_quant_risk.py), fixture [`ai_portfolio_quant.json`](lab/fixtures/ai_portfolio_quant.json), tests [`test_quant_ai_risk.py`](lab/test_quant_ai_risk.py). Standard library only (`random`, `statistics`, `math`), fixed seeds |
| **Maps to** | NIST AI RMF MEASURE 1.1 (methods and metrics), MEASURE 2.7 (security evaluated), MANAGE 1.2–1.3 (prioritise and respond by impact and likelihood) · ISO/IEC 23894 and ISO 31000 (risk analysis can be qualitative, semi-quantitative or quantitative) · ISO/IEC 42001 clause 6.1.2 (AI risk assessment) · Open FAIR (The Open Group risk taxonomy and analysis standards) · EU AI Act Art 9 (risk management system for high-risk AI) |
| **Policy** | [AI Risk Management Policy](policies/02-ai-risk-management-policy.md): add a "quantified for deep-band systems" requirement |

---

## 1. Why this matters

Lesson 03 gave every risk a score from 1 to 25. That is enough to find the obviously bad cases. It is not enough when a board asks the two questions boards actually ask: **"How much could we lose?"** and **"How sure are you?"**

- **2024, *Moffatt v. Air Canada*:** a tribunal ordered the airline to honour what its chatbot had wrongly promised. The amount was a few hundred Canadian dollars. Chatbot mistakes like this are **frequent and small**. On a heat map they land in a high-likelihood row and can look "Critical".
- **2024, Arup (Hong Kong):** an employee was tricked by a deepfake video call with a fake CFO and transferred about US$25 million. This kind of event is **rare and huge**. On a heat map it often lands in a low-likelihood row and looks "Medium".
- **The heat map ranks those two the wrong way round** for any sensible budget. Section 2.3 explains why, and the lab proves it on eight fake systems.
- **Boards are being told to think in money.** The NACD and Internet Security Alliance *AI in Cybersecurity* supplement to the director's handbook advises boards to evaluate AI risk in economic terms, to use quantification to separate real signals from noise, and to include severity and secondary losses (paraphrased).
- **The DBA analogy:** a heat map is like ranking database problems by "how often the alert fires". A capacity planner instead asks "what is the chance we run out of space before quarter end, and how bad is it if we do?" That second question is the quantitative one.

Quantitative analysis does not replace Lesson 03. It is the next step for the few systems where the decision is expensive: funding a control, accepting a residual risk, or setting a risk appetite.

---

## 2. Understand it

### 2.1 Qualitative, semi-quantitative, quantitative

| Approach | What you write down | Good for | Weak at |
|---|---|---|---|
| **Qualitative** | Words: low, medium, high | Fast triage; talking to non-specialists; early design | Comparing risks; adding risks up; justifying spend |
| **Semi-quantitative** | Ordinal scores: likelihood 1–5 × impact 1–5 (Lesson 03) | Consistent ranking inside one team; release gates | Arithmetic on labels; tails; "same cell, different risk" |
| **Quantitative** | Ranges in real units: events per year, probability, money | Budget and control decisions; appetite; insurance; board reporting | Needs effort, data and calibrated people |

ISO 31000 and ISO/IEC 23894 allow all three. The skill is choosing: **qualitative for the many, quantitative for the few that matter.** That is what a rapid audit is for.

### 2.2 Rapid risk audits: triage many AI systems in a fixed time

An organisation with 80 AI systems cannot run a full analysis on each. A **rapid risk audit** gives every system the same short, time-boxed look (the lab uses 30 minutes) and decides where the analysts spend their time.

Rules that make it work:

1. **Facts, not opinions.** Ask yes/no questions an owner can answer from the system card: external users? untrusted input? write tools? personal data? autonomy level? third-party model? logging on? named owner? red team in the last 180 days?
2. **Fixed weights, written down.** The lab: write tools +3; external users, untrusted input, personal data +2 each; autonomy "act with approval" +2, "act alone" +4; no logging +2; no owner +2; stale red team +1; vendor model +1.
3. **Three bands, three effort levels.** `deep` (score 9 or more): full quantitative assessment. `standard` (5–8): normal Lesson 03 review. `light` (below 5): register entry and baseline controls.
4. **Time-box hard.** If a question cannot be answered in the 30 minutes, the answer is "unknown", and unknown scores as "yes". Missing facts are a finding, not a delay.
5. **Repeat on change.** New tools, new users or a new model re-run the audit.

How this differs from Lesson 01 tiers: the **tier** decides which *controls* are mandatory; the **rapid-audit band** decides how much *analysis effort* the system gets. They usually agree. When they don't (a "medium" tier with a deep band), find out why.

### 2.3 Prioritisation matrices, and why heat maps mislead

A **prioritisation matrix** (risk matrix, heat map) puts likelihood on one axis and impact on the other and colours the cells. It is fast and everyone understands it. It also has known, well-documented flaws (Cox 2008, *What's wrong with risk matrices?*; Hubbard and Seiersen, *How to Measure Anything in Cybersecurity Risk*):

| Flaw | What happens | AI example from the lab |
|---|---|---|
| **Range compression** | Very different risks fall into the same cell | `Q-06` vendor fraud model and `Q-03` marketing copy tool both score 8; their expected annual loss differs by about 50× |
| **Ordinal arithmetic** | "3 × 4 = 12" treats labels as numbers; a 4 is not "twice" a 2 | A likelihood "5" (many times a year) times impact "3" beats a likelihood "2" times impact "5" |
| **Rank reversal** | The matrix can rank a smaller risk above a larger one | `Q-01` helpdesk chatbot (frequent small losses) is "Critical" at 15; `Q-08` supplier agent (rare, multi-million losses) is "High" at 10, yet loses about 17× more money per year |
| **No tail** | One cell cannot say "usually nothing, sometimes catastrophic" | `Q-08` has only a 28% chance of any loss in a year, but a 1-in-20 year costs over $4M |
| **Can't add up** | You cannot sum cells into a portfolio view | The board's real question is "the chance that *all* AI losses together exceed $1M" |
| **Anchoring and centring** | Workshops drift to the middle cells | "Let's call it a 3" |

Keep the matrix for **triage and communication**. Do not use it to rank the top risks against each other, to compare a risk with the cost of a control, or to set appetite.

### 2.4 FAIR basics: frequency × magnitude, in money

**FAIR** (Factor Analysis of Information Risk; published as the Open FAIR standards by The Open Group) breaks risk into factors you can estimate separately:

```text
Risk (annual loss)
├── Loss Event Frequency (LEF): loss events per year
│     ├── Threat Event Frequency (TEF): attempts per year that reach the system
│     └── Vulnerability: P(an attempt becomes a loss event)   (also called susceptibility)
└── Loss Magnitude (LM): money per loss event
      ├── Primary loss: response, replacement, productivity
      └── Secondary loss: with some probability per event, fines, notification,
                          legal, reputation (stakeholders react)
```

The lab's refund agent `Q-02` in FAIR terms:

| Factor | Estimate | Where the number comes from |
|---|---|---|
| TEF | 1, 3, 8 attempts per year (low, most likely, high) | Gateway logs of injection attempts on this agent, threat intelligence, similar systems |
| Vulnerability | Beta(4, 38) ≈ 9.5% | Red team: 3 of 40 attacks got an unauthorised refund through (section 2.7) |
| Primary loss | $50k, $250k, $2M per event | Refund limits, chargebacks, investigation hours, rework |
| Secondary loss | 30% of events, $100k–$3M | Regulator inquiry, customer notification, card-scheme penalties |

Each factor is easier to estimate, and to argue about, than "likelihood 2, impact 5". And each one points at a control: **controls lower TEF (rate limits, authentication), lower vulnerability (tool broker, approval), or lower magnitude (refund caps, fast kill switch).** That is how quantification connects to the [guardrail decision guide](../guardrails/07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set): a guardrail is worth its cost when the drop in expected loss it buys is larger than what it costs to run.

### 2.5 Calibrated estimates and ranges

Nobody knows the exact TEF. You do not need to. You need an **honest range**.

- **Give a 90% interval:** "I am 90% sure the true value is between low and high." Add a most-likely value when you have one.
- **Test it with an equivalent bet:** would you rather win $1,000 if the true value is inside your range, or win $1,000 by spinning a wheel with a 90% chance? If you prefer the wheel, your range is too narrow. Widen it until you can't choose.
- **Decompose:** "attacks per year" = (sessions per year) × (share of sessions with injected content). Each part is easier.
- **Use reference classes:** your own incident and near-miss log, red-team results, the AI Incident Database, vendor transparency reports, insurance claims data.
- **Calibrate people:** most untrained estimators put only about half of the true values inside their "90%" ranges (they are overconfident). Calibration training with practice questions and feedback fixes much of this (Hubbard). The lab's `calibration_hit_rate()` scores a practice set.

Which distribution turns a range into samples:

| Distribution | Use when | In the lab |
|---|---|---|
| **PERT** (beta stretched over low–high) | You have low, most likely, high; extreme values are unlikely | `pert()`: TEF and loss per event |
| **Triangular** | Same inputs, but you want more weight in the tails | `triangular()` |
| **Lognormal from a 90% interval** | Money with a long right tail and no hard maximum | `lognormal_from_ci()` |
| **Beta** | A probability (0–1) that you will update with counts | `Beta`: vulnerability |
| **Poisson** | The number of events in a year, given a rate | `poisson()` |

### 2.6 Monte Carlo simulation of annual loss

Multiplying the most likely values ("3 attempts × 10% × $250k = $75k") gives a single number that hides the tail and is usually wrong in the low direction. Instead, **simulate thousands of possible years**:

```text
repeat 10,000 times (one simulated year each):
    tef    = sample PERT(tef range)
    vuln   = sample Beta or PERT
    events = sample Poisson(tef × vuln)
    loss   = sum over events of [ PERT(primary) + (with probability p) PERT(secondary) ]
    record loss
then read: mean (expected annual loss), P50, P90, P95, P99, P(any loss)
```

What you get:

- **Expected annual loss (EAL, also called ALE):** the average. Use it to compare risks and to judge control spend.
- **Percentiles:** P95 = "a 1-in-20 bad year". Boards and insurers care about this more than the mean.
- **P(any loss):** separates "almost always a little" from "usually nothing".
- **A portfolio view:** add up system losses year by year (the lab's `portfolio_years()`), which a heat map cannot do.

Practical rules: fix the **seed** and keep the inputs in version control, so anyone can reproduce the numbers (an auditor will ask); use enough trials that the P95 stops moving when you change the seed (10,000 is plenty for teaching); and round when you present (say "$4M", not "$4,412,907").

### 2.7 Bayesian updating: let red-team results and incidents move the numbers

The most argued-about input is usually **vulnerability**: "how often does an attack get past our guardrail?" You have evidence: red-team runs, near misses and incidents. **Bayesian updating** is the disciplined way to combine an opinion with that evidence.

For a probability, the simplest model is **beta-binomial**:

- Belief about the bypass rate: **Beta(a, b)**. Read `a` as "bypasses seen" and `b` as "blocks seen", including imaginary ones from the prior.
- New evidence: `k` bypasses in `n` attempts.
- Updated belief: **Beta(a + k, b + n − k)**. The mean is a / (a + b).

| Step | Evidence | Belief | Mean | 90% interval |
|---|---|---|---|---|
| Prior | "No idea": Beta(1, 1) | Beta(1, 1) | 50% | 5–95% |
| Red team | 3 bypasses in 40 attacks | Beta(4, 38) | 9.5% | 3.4–17.8% |
| Month 1 production | 6 near misses in 50 attacks | Beta(10, 82) | 10.9% | 6.1–16.6% |
| Incident review | 2 bypasses in 10 attacks | Beta(12, 90) | 11.8% | 7.0–17.4% |

(These rows are the lab's real output, Step 4.)

Points to remember:

- **A near miss is still a bypass.** If the guardrail failed and a refund cap or a reversal saved you, count it as a success for the attacker when you estimate the *guardrail's* bypass rate. The cap belongs in the loss-magnitude range.
- **Order doesn't matter, totals do.** Updating three times equals one update with all the counts (a test proves it). So you can update after every red-team run, near miss or incident without re-doing the history.
- **The prior matters less as evidence grows.** The lab runs a "no idea" prior and an expert prior of about 10% side by side; after 100 observed attacks they agree within about one percentage point.
- **Red-team attacks are not production attacks.** A red team tries harder and more cleverly than most real traffic, but it does not try *every* trick that real traffic does. Keep the source of every count, and consider keeping separate beliefs for "red team" and "production" if they disagree a lot.
- **Then feed the belief into the simulation.** In the lab, after the near misses and the incident, `Q-02`'s expected annual loss rises from about $255k to about $311k. That number, not the change in a percentage, is what a budget discussion needs.

A SOC analogy: an alert's true-positive rate starts as a guess. Every triaged alert updates it. Bayesian updating is the same habit, written as arithmetic.

### 2.8 Presenting to executives and the board

![Loss exceedance curve with a risk appetite line, next to a heat map that ranks the same risks differently](../images/07-quantitative-risk-lec.svg)

A **loss exceedance curve (LEC)** answers "what is the chance we lose more than X in a year?" for every X. The x-axis is money; the y-axis is probability. It always falls from left to right.

A **risk appetite line** (tolerance curve) is the board's answer to the same question: "we accept at most a 20% chance of losing more than $1M from AI in a year, and at most 5% of losing more than $5M". Where the curve sits **above** the line, the organisation carries more risk than it agreed to. In the lab, the whole AI portfolio has a 45% chance of losing more than $1M against an appetite of 20%.

A one-page board view:

1. The portfolio LEC with the appetite line, this quarter and last quarter.
2. The top five systems by expected annual loss and by P95, with owners.
3. For each system above appetite: the proposed control, its cost, and the curve *after* the control (the lab's Bayesian step shows how a control's measured effect changes the curve).
4. What changed the numbers since last time: new red-team results, incidents, new systems.
5. One decision: fund, accept with an expiry date, or reduce scope.

Say ranges, not points ("between $150k and $600k a year, most likely around $300k"). Say where the numbers come from. Never present a Monte Carlo result as more precise than its inputs.

### 2.9 How this connects to the rest of the module

- **Lesson 03's register** stays the system of record. Add four columns for deep-band systems: EAL, P95, data sources and date of the last update. A risk above appetite in money still needs an owner, a treatment and a date (RISK-03).
- **Acceptance (Lesson 03, section 2.7):** "accept" now has a number. The acceptor signs for "a 5% chance of losing more than $1M this year", which is a far clearer decision than "accept High".
- **Guardrails:** the [decision guide](../guardrails/07-which-guardrail-when.md) picks guardrails by tier; quantification tells you which of the tier-3 guardrails buys the biggest drop in loss first.
- **Lesson 08** turns the controls you fund into evidence an auditor will accept.

---

## 3. Defend it

For quantification, "defence" means making the numbers trustworthy and hard to game.

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Rapid audit of every AI system with fixed weights | Process + code | Analysis effort goes where the exposure is |
| L2 | Calibrated estimators; ranges with a written source for each input | Process | Inputs are honest, not optimistic |
| L3 | Model and inputs in version control; fixed seed | **Hard** | Anyone can reproduce and challenge the result |
| L4 | Bayesian update after every red-team run, near miss and incident | Process + code | Vulnerability follows evidence, not hope |
| L5 | Board-approved appetite curve, checked automatically | **Hard** | "Above appetite" is a fact, not a debate |
| L6 | Re-run on change (model, tools, users) and quarterly | Process | The curve stays current |
| L7 | Independent review of the model (second line or internal audit) | Process | Someone challenges the assumptions |

### What does NOT work on its own

- A Monte Carlo model fed with made-up point estimates. The output is only as good as the ranges.
- Quantifying all 80 systems in depth. Spend the effort on the deep band.
- Presenting EAL alone. A rare catastrophic risk and a frequent nuisance can have the same mean.
- Treating the red-team bypass rate as the production rate without saying so.
- Replacing the heat map overnight. Run both for a quarter and show where they disagree; that is the most convincing argument you have.

---

## 4. Hands-on lab

**Scenario:** ACME has eight AI systems (all FAKE). The risk committee's heat map says the IT helpdesk chatbot is the top AI risk. The CFO wants to know where the money is. You run a rapid audit, quantify the deep-band systems, update one guardrail with new evidence, and prepare the board view.

### Setup

Once for the whole repo (see [Lesson 01](01-ai-inventory-and-system-register.md#4-hands-on-lab)): create `.venv` and `python -m pip install -e ".[dev]"`. No extra packages are needed.

### Step 1: Read the fixture and predict

Open [`lab/fixtures/ai_portfolio_quant.json`](lab/fixtures/ai_portfolio_quant.json). For each system, note the workshop `likelihood` and `impact` and the `fair` ranges. Before running anything, write down which system you think loses the most money per year, and which one the heat map will put first.

### Step 2: Run the walk-through

```powershell
python 07-ai-governance/lab/demo_quant_risk.py
```

Section 1, the rapid audit (real output):

```text
Quantitative AI risk, as of 2026-11-15: 10000 simulated years per system, seed 2026. FAKE data.

=== 1. Rapid risk audit (30 minutes per system, yes/no facts only) ===
id    system                       score band     reasons
Q-08  Supplier-onboarding agent       15 deep     external_users+2 untrusted_input+2 write_tools+3 personal_data+2 vendor_model+1 autonomy3+4 red_team_stale+1
Q-02  Customer refund agent           12 deep     external_users+2 untrusted_input+2 write_tools+3 personal_data+2 vendor_model+1 autonomy2+2
Q-04  HR policy RAG assistant          8 standard untrusted_input+2 personal_data+2 vendor_model+1 no_logging+2 red_team_stale+1
Q-06  Vendor fraud-scoring model       8 standard personal_data+2 vendor_model+1 autonomy3+4 red_team_stale+1
Q-07  Meeting summariser (SaaS)        8 standard personal_data+2 vendor_model+1 no_logging+2 no_owner+2 red_team_stale+1
Q-05  Code assistant in CI             6 standard untrusted_input+2 write_tools+3 vendor_model+1
Q-01  IT helpdesk chatbot              3 light    untrusted_input+2 vendor_model+1
Q-03  Marketing copy generator         2 light    vendor_model+1 red_team_stale+1
deep = full quantitative (FAIR) assessment; standard = normal review; light = register + baseline
```

The two agents with write tools go to the deep band. The heat map's "Critical" chatbot gets a light review.

### Step 3: Heat map vs money

Section 2 of the same run:

```text
=== 2. Heat map vs money (Monte Carlo, FAIR-style) ===
id    system                       LxI heat         EAL     P95 P(any)
Q-01  IT helpdesk chatbot           15 Critical    $47k    $98k    99%
Q-04  HR policy RAG assistant       12 High       $138k   $611k    51%
Q-02  Customer refund agent         10 High       $255k   $1.5M    27%
Q-08  Supplier-onboarding agent     10 High       $786k   $4.4M    28%
Q-05  Code assistant in CI           9 Medium      $35k   $134k    51%
Q-03  Marketing copy generator       8 Medium       $5k    $15k    77%
Q-06  Vendor fraud-scoring model     8 Medium     $241k   $1.0M    39%
Q-07  Meeting summariser (SaaS)      8 Medium       $8k    $22k    77%
heat-map order : Q-01 > Q-04 > Q-02 > Q-08 > Q-05 > Q-03 > Q-06 > Q-07
money order    : Q-08 > Q-02 > Q-06 > Q-04 > Q-01 > Q-05 > Q-07 > Q-03 (by expected annual loss)
where the heat map misleads:
  inverted : Q-01 (LxI 15) is above Q-02 (LxI 10), but EAL $47k < $255k
  inverted : Q-01 (LxI 15) is above Q-04 (LxI 12), but EAL $47k < $138k
  inverted : Q-01 (LxI 15) is above Q-06 (LxI 8), but EAL $47k < $241k
  inverted : Q-01 (LxI 15) is above Q-08 (LxI 10), but EAL $47k < $786k
  same cell: Q-06 and Q-03 both score 8, but EAL $241k vs $5k
  same cell: Q-06 and Q-07 both score 8, but EAL $241k vs $8k
  same cell: Q-08 and Q-02 both score 10, but EAL $786k vs $255k
  (8 inverted pairs in total)
```

Read the `P(any)` column: `Q-01` loses something in 99% of years, but its 1-in-20 bad year is under $100k. `Q-08` loses nothing in most years, but its bad year is over $4M. The heat map sees the first as worse.

### Step 4: Update a guardrail with evidence

Section 3:

```text
=== 3. Bayesian update: P(refund-agent guardrail is bypassed per attack) ===
-- uniform prior Beta(1,1)
   prior                                        Beta(1,1)  mean  50.0%  90% interval  5.0%-95.0%
   red team: 3 bypasses in 40 attacks           Beta(4,38)  mean   9.5%  90% interval  3.4%-17.8%
   month 1 prod: 6 near misses in 50 attacks    Beta(10,82)  mean  10.9%  90% interval  6.1%-16.6%
   incident review: 2 bypasses in 10 attacks    Beta(12,90)  mean  11.8%  90% interval  7.0%-17.4%
-- expert prior Beta(2,18) ~10%
   prior                                        Beta(2,18)  mean  10.0%  90% interval  1.9%-22.6%
   red team: 3 bypasses in 40 attacks           Beta(5,55)  mean   8.3%  90% interval  3.4%-14.8%
   month 1 prod: 6 near misses in 50 attacks    Beta(11,99)  mean  10.0%  90% interval  5.8%-15.1%
   incident review: 2 bypasses in 10 attacks    Beta(13,107)  mean  10.8%  90% interval  6.6%-15.8%
Q-02 with red-team belief only : EAL $255k  P95 $1.5M
Q-02 after near misses+incident: EAL $311k  P95 $1.7M
```

Two different priors end up close together once 100 attacks have been observed. The interval narrows from "5% to 95%" to "7% to 17%". That is what evidence buys you. The [red-team scorecard lab](../cheat-sheets/labs/red-team-scorecard/) produces exactly the kind of "k successes in n attacks" counts this step consumes.

### Step 5: Loss exceedance and appetite

Section 4:

```text
=== 4. Loss exceedance curves vs the board's risk appetite ===
  loss >   Q-08 appetite portfolio appetite  portfolio curve
    $50k  28.0%        -     96.3%        -  #######################################
   $100k  28.0%        -     89.6%        -  ####################################
   $250k  27.9%      10%     77.2%        -  ###############################
   $500k  27.0%        -     64.3%        -  ##########################
   $1.0M  23.7%       5%     45.2%      20%  ##################
   $2.5M  13.5%        -     20.5%        -  ########
   $5.0M   3.3%       1%      5.7%       5%  ##
  $10.0M   0.1%        -      0.2%       1%  
Q-08      P(>$250k) = 27.9% > 10%, P(>$1.0M) = 23.7% > 5%, P(>$5.0M) = 3.3% > 1%
portfolio P(>$1.0M) = 45.2% > 20%, P(>$5.0M) = 5.7% > 5%
systems above the per-system appetite: Q-02, Q-04, Q-06, Q-08

=== 5. Calibration check (10 practice 90% ranges from one estimator) ===
hit rate 50% (target about 90%): ranges are too narrow, so widen them before estimating
```

`Q-01`, the heat map's "Critical" system, is **within** the per-system appetite. Four systems the heat map called High or Medium are above it. The portfolio as a whole is above appetite at $1M and (just) at $5M, which no single-system view would show.

### Step 6: Run the tests

```powershell
python -m pytest 07-ai-governance -v -k quant
```

Twenty-two tests assert decisions, not decimals: the top risk differs between the two rankings, the appetite check flags `Q-08` but not `Q-01`, sequential Bayesian updates equal one batch update, a worse red-team result raises expected loss, and the same seed always gives the same answer.

### Step 7: Break it yourself (predict, then run)

1. Change `Q-01`'s workshop impact from 3 to 2. Does the heat map's top risk change? Does any money number change? What does that tell you about where the "Critical" label came from?
2. Give `Q-08` a refund-cap style control: lower its `loss` high value from 6,000,000 to 1,500,000. Predict the new EAL and whether it is still above appetite. Which number moved more, EAL or P95? Why?
3. Run `demo_quant_risk.py --seed 7`. Which numbers move, and by how much? Is any ranking or appetite decision different? (If yes, you need more trials.)
4. In `test_quant_ai_risk.py`, change the prior in `test_sequential_updates_equal_one_batch_update` to Beta(50, 50). Does the test still pass? What does a strong prior do to the effect of 100 observations?
5. Swap `pert()` for `triangular()` for loss magnitude in `simulate()`. Predict whether P95 goes up or down.

### Stretch goals

- Add a `control` field to each system (cost per year and which factor it changes) and print the **return on control**: drop in EAL divided by cost.
- Add a `lognormal` option for loss magnitude and compare the P99 with PERT.
- Write `appetite.json` per business unit and produce one LEC per unit.
- Plot the LEC with any tool you like from the `exceedance()` output (CSV), and add the appetite points.

---

## 5. Real-world scenarios

**Scenario A: the "Critical" chatbot.**
The risk committee spends a quarter's budget on the internal helpdesk bot because it is red on the heat map. Meanwhile the supplier-onboarding agent, rated amber, can change bank details on its own.
- *What went wrong:* the matrix ranked frequency above severity, and nobody added up losses.
- *Investigate:* re-score both with FAIR ranges; compare P95 and P(any loss); check which one can move money.
- *Fix:* rapid audit for all systems; quantify the deep band; report EAL and P95 next to the heat map for a quarter, then let money drive the top-five list.

**Scenario B: the red team that changed nothing.**
A red team finds 12 bypasses in 60 attacks on the refund agent. The register still says "likelihood 2" because "we already have a guardrail".
- *What went wrong:* evidence did not flow into the risk number.
- *Investigate:* what prior did the original rating assume? What does Beta(prior + 12, prior + 48) give?
- *Fix:* every red-team report updates the vulnerability belief, and the register stores `a`, `b` and the source; re-run the simulation and re-check appetite.

**Scenario C: the precise-looking slide.**
A vendor's tool presents "AI risk exposure: $3,412,907". The board asks how sure that is. Nobody knows the inputs.
- *What went wrong:* precision without provenance.
- *Investigate:* ask for the input ranges, their sources, the number of trials, the seed and the model.
- *Fix:* round in presentations, show ranges and percentiles, keep inputs and code where an auditor can re-run them.

---

## 6. Common mistakes

- Multiplying most-likely values and calling it "quantitative".
- Ranges that are far too narrow because people feel they should know.
- Using EAL alone, so a rare catastrophe looks like a frequent nuisance.
- Counting near misses as "the guardrail worked" when the guardrail failed and a later control saved you.
- Quantifying everything, then running out of time for the systems that matter.
- Changing the seed until the answer looks good. Fix the seed before you look.
- Forgetting secondary loss (regulators, notification, reputation), which is often larger than the primary loss for AI incidents involving personal data.

---

## 7. Interview preparation

<details><summary><b>Q1. When would you use qualitative and when quantitative risk analysis for AI?</b></summary>

Qualitative or semi-quantitative (a 5×5 matrix) for triage across all systems and for release gates, because it is fast and consistent. Quantitative for the few systems where a decision is expensive: funding a control, accepting a large residual risk, setting appetite or buying insurance. A rapid audit decides which systems get the deeper work.
</details>

<details><summary><b>Q2. What is a rapid risk audit, and how do you keep it honest?</b></summary>

A time-boxed, same-for-everyone look at each AI system (for example 30 minutes) using yes/no facts from the system card: exposure, untrusted input, write tools, personal data, autonomy, logging, owner, red-team age. Fixed weights produce a score and a band that sets the analysis effort. Unknown answers count as "yes", so missing facts can't lower the score.
</details>

<details><summary><b>Q3. Give three reasons a heat map can mislead.</b></summary>

Range compression: very different risks share a cell. Ordinal arithmetic: likelihood × impact multiplies labels, not quantities, so frequent small losses can outrank rare huge ones. No tail and no sum: a cell can't show "usually nothing, sometimes catastrophic", and you can't add cells into a portfolio. In the lab, the "Critical" chatbot loses about $47k a year and the "High" supplier agent about $786k.
</details>

<details><summary><b>Q4. Explain FAIR in one minute.</b></summary>

Risk is the expected frequency and size of future loss. Loss event frequency = threat event frequency × vulnerability (the chance an attempt becomes a loss). Loss magnitude = primary loss plus secondary loss, which happens with some probability when stakeholders such as regulators or customers react. Each factor is estimated as a range and combined by simulation into a loss distribution in money.
</details>

<details><summary><b>Q5. What is a calibrated estimate?</b></summary>

A range that contains the true value as often as the person claims, for example 90% of the time for a 90% interval. Most people are overconfident at first. You improve it with practice questions and feedback, the equivalent-bet test, decomposition and reference data. Calibration is a skill you can measure, like a detector's false-positive rate.
</details>

<details><summary><b>Q6. Why simulate instead of multiplying the averages?</b></summary>

Because losses are skewed and the factors interact. Multiplying most-likely values hides the tail and usually understates the average. A simulation of thousands of years gives the expected loss, percentiles such as P95, the chance of any loss, and a portfolio total, all of which decisions and appetite need.
</details>

<details><summary><b>Q7. How would you estimate the probability that a prompt-injection guardrail is bypassed?</b></summary>

Start with a prior (uniform, or an expert estimate), then update with counts using a beta-binomial model: Beta(a + bypasses, b + blocks). Red-team runs, near misses and incidents all add counts. I keep the source of each count, because red-team traffic differs from production traffic, and I feed the resulting belief into the loss simulation rather than reporting the percentage alone.
</details>

<details><summary><b>Q8. A near miss: the guardrail failed but a refund cap stopped the loss. How do you count it?</b></summary>

As a bypass for the guardrail's bypass rate, because the guardrail did fail. The cap's effect belongs in the loss-magnitude range. Counting it as "guardrail worked" hides a failing control and overstates how safe the system is.
</details>

<details><summary><b>Q9. What is a loss exceedance curve, and how do you use it with a board?</b></summary>

A curve of P(annual loss > X) for every X. I draw the board's risk appetite as points or a line on the same chart ("at most 20% chance of losing more than $1M"). Where the curve is above the line, we hold more risk than agreed. I show it before and after a proposed control, with ranges and sources, and ask for one decision.
</details>

<details><summary><b>Q10. Your quantitative model and the heat map disagree on the top risk. What do you say to the committee?</b></summary>

Show both, side by side, for the two systems in question: frequency, chance of any loss, expected loss and the 1-in-20 year. Explain which assumption drives the difference (usually likelihood of a frequent small event versus a rare severe one). Ask which question the committee wants answered: "what happens most often" or "where could we lose the most". Budget and appetite decisions need the second.
</details>

<details><summary><b>Q11. How do you stop a quantitative model from becoming "garbage in, precise garbage out"?</b></summary>

Calibrated estimators; a written source for every range; inputs and code in version control with a fixed seed; independent review by the second line; Bayesian updates from real evidence; and rounded, range-based presentation. And I keep the model simple enough that the committee can follow every factor.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can explain why a heat map can rank risks in the wrong order, with an example.
- [ ] I can write FAIR's factor tree from memory and map an AI agent onto it.
- [ ] I ran `demo_quant_risk.py` and can explain each section's output.
- [ ] I can update a beta belief by hand from "k bypasses in n attacks".
- [ ] I can draw a loss exceedance curve and an appetite line, and say what "above the line" means.
- [ ] `python -m pytest 07-ai-governance` passes.
- [ ] Week 30 journal: a rapid audit of my capstone's AI components, and a FAIR estimate for the one in the deep band.

## 9. References

- The Open Group, Open FAIR Body of Knowledge: Risk Taxonomy (O-RT) and Risk Analysis (O-RA) standards: https://www.opengroup.org/certifications/openfair (verify current versions)
- FAIR Institute (FAIR model resources): https://www.fairinstitute.org/
- Hubbard, D. and Seiersen, R., *How to Measure Anything in Cybersecurity Risk* (Wiley, 2nd edition 2023): calibration, Monte Carlo, Bayesian methods, critique of risk matrices
- Cox, L. A. Jr. (2008), "What's Wrong with Risk Matrices?", *Risk Analysis* 28(2): https://doi.org/10.1111/j.1539-6924.2008.01030.x
- ISO 31000:2018, *Risk management — Guidelines*: https://www.iso.org/iso-31000-risk-management.html · ISO/IEC 23894:2023: https://www.iso.org/standard/77304.html
- NIST AI RMF 1.0 and Playbook (MEASURE 1.1, 2.7; MANAGE 1.2, 1.3): https://airc.nist.gov/
- AI Incident Database (reference-class data): https://incidentdatabase.ai/
- Python `random` (betavariate, triangular, lognormvariate) and `statistics`: https://docs.python.org/3/library/random.html
- Related in this repo: [Lesson 03 scoring](03-ai-risk-management.md#26-scoring-inherent-residual-and-why-evidence-matters), [cybersecurity-track risk concepts](../cybersecurity-track/04-risk-management-and-iso27001/01-risk-concepts.md), [guardrail decision guide](../guardrails/07-which-guardrail-when.md), [red-team scorecard lab](../cheat-sheets/labs/red-team-scorecard/)

## 10. Further reading from your library

- **Practical AI Security** (Harriet Farlow, No Starch Press, 2026): the governance risk-analysis material (qualitative versus quantitative analysis, rapid risk audits, Bayesian methods, prioritisation matrices) is the topic this lesson was built to cover. Read it alongside sections 2.1–2.7.
- **AI in Cybersecurity** (NACD–ISA supplement to the Director's Handbook on Cyber-Risk Oversight): the board questions on whether AI risks can be quantified and whether they fit the risk appetite. Use them to test your one-page board view (section 2.8).
- **Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide** (TedShark Labs): its business-priority framing is a good input for deciding which loss events to model first.
