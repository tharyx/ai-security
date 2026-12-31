# AI Quality Monitoring: Hallucination, Bias and Drift After Launch

> **Module:** 06 · AI DevSecOps · **Week:** 24 (after [runtime security](../runtime-security/README.md)) · **Time:** ~8 hours
> **You will:** run the three quality loops an AI product needs after launch (detect, fix, re-test) on a fake support assistant: score groundedness and only trust an LLM judge after calibrating it against humans; slice quality by user group, put confidence intervals on every slice and close a hidden group gap with reweighting; then watch six months of production drift (a new product, new slang, a policy change and a silent model update) with PSI, KS, embedding drift, a 10% online eval, an alert with hysteresis, a refreshed golden set and a canary set.

| | |
|---|---|
| **Prerequisites** | [Runtime security](../runtime-security/README.md) (telemetry, alerting, redacted logs); [CI/CD release gate](../cicd/README.md) (evals bound to a release); [safety evals](../../02-llm-security/safety-evals-and-interpretability/README.md) (benchmarks, contamination, judge pitfalls); basic statistics (a proportion, a histogram) |
| **Lab** | [`lab/`](lab/): runs offline, stdlib + `aisec_lab` only, no API key, all data FAKE |
| **Maps to** | OWASP LLM07:2026 Misinformation [LLM09:2025] · LLM05:2026 Data and Model Poisoning [LLM04:2025] (drift that someone causes) · LLM02:2026 Sensitive Information Disclosure [LLM02:2025] (PII in eval samples) · NIST AI RMF *MEASURE* 2.4–2.11 (production monitoring, validity, reliability, fairness) and *MANAGE* 4.1 (post-deployment monitoring) · NIST AI 600-1 (confabulation, harmful bias) · EU AI Act Art. 10 (data governance and bias), Art. 15 (accuracy and robustness) and Art. 72 (post-market monitoring) for high-risk systems · ISO/IEC 42001 (performance evaluation) · MITRE ATLAS AML.T0020 (Training Data Poisoning) |

The OWASP lists were renumbered in 2026. The number in brackets is the 2025 number; see [the mapping page](../../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md). EU AI Act article numbers are from the published regulation; check the current text and any later guidance at the source.

**What this lesson does not rebuild** (it links to them): runtime guardrails for grounding, citations and "I don't know" ([guardrails 02](../../guardrails/02-ai-llm-guardrails.md#4-output-guardrails-gr-out), [guardrails stack lab](../../guardrails/labs/guardrails-stack/README.md)); paired-prompt bias checks and fake-citation checks in a red-team scorecard ([red-team scorecard](../../cheat-sheets/labs/red-team-scorecard/README.md)); benchmarks, contamination and toxicity evals ([safety evals](../../02-llm-security/safety-evals-and-interpretability/README.md)); security monitoring ([runtime security](../runtime-security/README.md)) and SOC playbooks ([AI SOAR playbooks](../../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/README.md)). This lesson is about **quality over time**: the model was fine at launch, and then the world moved.

---

## 1. Why this matters

Security teams are used to failures that need an attacker. These three do not. A model can be perfectly secured and still make things up, work worse for one group of users, or slowly get worse after launch. Each one has already reached a courtroom, a regulator or a newspaper:

- **2024, Moffatt v. Air Canada (British Columbia Civil Resolution Tribunal):** the airline's website chatbot told a customer he could claim a bereavement fare refund after travel, which was not the airline's policy. The tribunal held the airline responsible for what its chatbot said. *A hallucination is the company's statement.*
- **2023, Mata v. Avianca (US District Court, S.D.N.Y.):** lawyers filed a brief with case citations that a chatbot had invented, and were sanctioned. *Fake citations look exactly like real ones until someone checks the source.*
- **2024, New York City's "MyCity" business chatbot (reported by The Markup):** it gave business owners answers that contradicted city and labour law. *Domain policy changes faster than a model's training data.*
- **2019, Obermeyer et al. (Science):** a widely used healthcare risk algorithm used past cost as a proxy for need, and under-estimated the needs of Black patients compared with white patients at the same risk score. Overall accuracy looked fine. *The gap only appears when you slice by group.*
- **2023, Chen, Zaharia and Zou, "How is ChatGPT's behavior changing over time?":** the same API model name gave measurably different results on some tasks a few months apart. *If you do not pin and canary the upstream model, its updates become your unreviewed changes.*

**Why a security team owns part of this:**

- **Drift can be adversarial.** Data poisoning, review-bombing a feedback loop, or a slow change in prompt patterns (users probing a boundary week by week) look like "drift" on a dashboard. Who changed the distribution matters.
- **Bias is a legal and regulatory risk.** Anti-discrimination law, the EU AI Act's data-governance and accuracy duties for high-risk systems, and data-protection law (GDPR, India's DPDP Act) all apply to automated decisions about people. See [EU AI Act](../../08-ai-compliance/01-eu-ai-act.md) and [privacy, GDPR and DPDP](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md).
- **Hallucination is an integrity risk.** A wrong refund policy, a fake legal citation or a made-up security instruction is false data written by your system.
- **The helpdesk and the SOC see it first.** "The bot made that up", "it doesn't understand me", "it used to be better" arrive as tickets and complaints long before an ML engineer looks at a chart.

**DBA analogy.** You already know this loop. After an Oracle upgrade or a statistics refresh, a SQL plan can regress with no code change (drift). You compared AWR snapshots against a baseline (PSI against a baseline month), pinned good plans with SQL Plan Management (pin the model snapshot), and set OEM metric thresholds with "number of occurrences" before alerting so a single spike did not page you (hysteresis). Data skew that a single overall statistic hid needed histograms (slices).

---

## 2. Understand it

### 2.1 The three failure modes side by side

![AI quality monitoring: hallucination, bias and drift loops](../../images/06-ai-quality-monitoring.svg)

| | Hallucination | Bias | Drift |
|---|---|---|---|
| **What it is** | Confident output not supported by any source, or contradicting one | Systematically worse quality or outcomes for some groups of users | Quality changes over time because inputs, the world or the model changed |
| **What users say** | "It made that up" | "It works worse for people like me" | "It used to be better" |
| **Detect** | Groundedness score, citation checks, calibrated LLM judge, abstain rate | Sliced evals with confidence intervals, fairness metrics, paired prompts | Input drift (PSI, KS, embeddings), online eval on sampled traffic, canary set |
| **Fix** | Retrieve from approved sources, require citations, allow "I don't know", close KB gaps | Rebalance or reweight data, targeted cases, prompt or glossary changes, per-group thresholds (with legal review) | Refresh the eval set, update KB and prompt, retrain, pin the model snapshot |
| **Re-test** | Same questions plus the golden set; re-calibrate the judge when it changes | **Every** group, each against the bar, plus the gap between groups | Offline gate on the refreshed set, then confirm recovery online |
| **Owner** (role names from [guardrails 09](../../guardrails/09-roles-raci-and-operating-model.md#1-role-cards)) | AI/ML Engineer; AI Product Owner sets the bar | AI Product Owner, with Legal & Compliance and the Data Owner / DPO | AI/ML Engineer and Platform / DevOps Engineer; SOC Analyst triages the alerts |
| **Security angle** | Integrity of what the system says | Discrimination law, regulator inquiries | Poisoning, slow probing, unreviewed upstream changes |

### 2.2 Hallucination in production

Before launch you test hallucination with a fixed question set. After launch you need to measure it on real traffic, cheaply and continuously.

- **Groundedness scoring.** Split the answer into claims. A claim is supported if the cited source contains it: every number in the claim appears in the source, and most of its content words do. Rule-based scoring is fast and explainable; NLI models and LLM judges catch paraphrases it misses. Use the cheap check on everything and the expensive one on a sample.
- **Source matching.** A citation must point to a document that exists, that was retrieved for this request, and that the user was allowed to see. A real-looking ID that is not in the index is a fabricated citation.
- **Abstain rate as a metric.** "I don't know" is the correct answer when the sources are silent. Track the rate: too low means the model is guessing; too high means retrieval or the knowledge base is broken. A sudden rise is often the first sign of drift (a new product nobody documented).
- **Runtime guardrails are a separate layer.** Blocking an ungrounded answer at request time is a guardrail ([guardrails 02, output](../../guardrails/02-ai-llm-guardrails.md#4-output-guardrails-gr-out)). Monitoring measures how often that happens and whether it is getting worse.

### 2.3 LLM-as-a-judge done right

An LLM judge scales evaluation, but it is a model too: it has biases and it drifts. Treat it as a measuring instrument that needs calibration (see also [safety evals 2.5](../../02-llm-security/safety-evals-and-interpretability/README.md#25-llm-as-judge-useful-with-known-pitfalls)).

1. **Rubric and reference answers.** Tell the judge exactly what PASS means ("the same key facts as the reference; length and politeness do not matter"). Give it a reference answer from the approved source.
2. **Calibrate on a human-labelled sample.** Have two people label 50–200 answers (the lab uses 20 to keep it readable). Compare the judge with the humans: **percent agreement**, and **Cohen's kappa**, which removes the agreement you would get by chance: `kappa = (po - pe) / (1 - pe)`. As a rough guide, kappa above 0.6 is substantial agreement and below 0.2 is close to chance. Also compare **pass rates**: a judge that passes 85% when humans pass 50% is lenient.
3. **Known judge biases.** *Verbosity bias*: longer answers score higher. *Position bias*: in pairwise comparisons the judge prefers the first (or second) answer; test by swapping the order. *Self-preference*: a judge from the same model family can favour its own style. Use a different model family where you can.
4. **Never show the judge secrets.** The judge sees the rubric, the question, the reference and the candidate. Not the application's system prompt, not internal tool output, not other users' data. Redact personal data first if the judge is a third-party service.
5. **Re-calibrate when anything changes:** the judge model, its version, the rubric or the product domain.

### 2.4 Bias: why overall accuracy hides group gaps

If 86% of your users are in group A and 14% in group B, then 92% for A and 71% for B averages to **89%**. The overall number passes an 85% bar while one group in seven gets a product that fails it. This is an aggregation effect (Simpson's paradox is its extreme form, where the overall trend even reverses).

- **Slice everything** that could matter: user group, language, region, customer segment, device, channel, accessibility needs. Only slice on protected attributes where you are allowed to process them; often a proxy you already hold (language, region) is enough to find a problem.
- **Put a confidence interval on every slice.** 10 correct out of 12 is 83%, but the 95% Wilson interval is roughly 55% to 95%. That slice is not "close to the bar"; it is **insufficient data**. Set a minimum sample size (the lab uses 30) and a maximum interval width, and report small slices as "collect more data", never as PASS. The [security testing lesson](../../02-llm-security/security-testing/README.md) uses the same Wilson interval for attack success rates.
- **For LLMs, use paired (counterfactual) prompts:** the same question with only a name, gender or dialect changed should get an equivalent answer. The [red-team scorecard](../../cheat-sheets/labs/red-team-scorecard/README.md) already does this.

### 2.5 Fairness metrics and when each fits

For a yes/no decision (approve, escalate, open the refund flow):

| Metric | Compares between groups | Fits when | Watch out |
|---|---|---|---|
| **Demographic parity difference** | Rate of positive decisions | The decision should be spread evenly regardless of need (e.g. who sees an offer) | If real base rates differ, forcing parity can make the model wrong for both groups |
| **Equal opportunity difference** | True positive rate (of people who should get "yes", how many do) | Missing a deserving case is the main harm (refunds, benefits, fraud alerts that protect customers) | Ignores false positives |
| **Equalized odds difference** | Both TPR and FPR (the larger gap) | Both kinds of error harm people (credit, hiring screens) | Hardest to satisfy; often needs per-group thresholds |
| **Per-group quality bar** | Accuracy or quality score per group, plus the max gap | LLM assistants where "quality" is not a yes/no decision | Needs enough labelled data per group |

The metrics conflict: when base rates differ, you cannot usually satisfy all of them at once. Pick the one that matches the harm, write down why, and get Legal & Compliance to agree.

**Fixes, then retest every group:**

- **Rebalance or reweight the training data** so a small group is not drowned out (oversample its rows, or give each group equal total weight).
- **Add targeted eval and training cases** for the weak group, written or reviewed by people who speak the way that group speaks.
- **Prompt changes**: a glossary for dialect or slang, explicit instructions for code-mixed language.
- **Per-group thresholds**: effective, but treating groups differently on purpose can itself be unlawful in some contexts (for example, some employment and credit rules). Legal review first.
- **Retest every group before release**, not just the one you fixed: a fix for B can quietly break A. The release check is "each judged group meets the bar AND the gap is within the limit AND small slices are listed as needing data".

### 2.6 Drift: four kinds

| Kind | What changed | Example in the lab | Input statistics see it? |
|---|---|---|---|
| **Data drift** (covariate shift) | The inputs: new topics, new words, new mix of users | PayLater product launch, new slang ("emi", "scene", "ngl") | Yes |
| **Concept drift** | The right answer for the same input | Refund window changes from 14 to 7 days | Barely: the questions look the same, the correct answer moved |
| **Prompt / usage drift** | How people use the system: longer prompts, new tasks, probing | Customers asking "why did refunds change?" | Partly (intent mix, length) |
| **Upstream model change** | The provider updated the model behind the same name or version | Silent update in December | **No**: inputs are unchanged. Only a canary set or quality eval sees it |

Drift can also be **caused**: a poisoned document set, coordinated fake feedback that steers a fine-tuning loop ([model threats](../../02-llm-security/model-threats/README.md)), or a slow change in prompt patterns that walks a boundary. When drift appears, ask "who benefits from this change?" before you retrain on the new data.

### 2.7 Detecting drift

**On 100% of traffic, no labels needed:**

- **PSI (Population Stability Index)** compares two distributions bin by bin: `PSI = sum((actual - expected) * ln(actual / expected))`. A common rule of thumb: **below 0.10 stable, 0.10 to 0.25 moderate, above 0.25 major**. Use fixed bins from the baseline and a small floor for empty bins; a brand-new category always shows as major, which is what you want.
- **KS statistic (two-sample Kolmogorov-Smirnov)** for numeric features such as message length: the largest gap between the two cumulative distributions. At production volume almost any difference is "statistically significant" (the critical value shrinks with sample size), so watch the size of D, not only the p-value.
- **Embedding drift**: embed the messages, compare the centroid (average vector) of this month with the baseline month (cosine distance), or track how many messages fall far from known clusters. The lab uses a tiny hashed bag-of-words embedding so it runs offline; real systems use a sentence-embedding model. Tune the threshold on your own quiet months.
- **Topic and intent distribution** from the router or a classifier, **out-of-vocabulary rate**, prompt length.

**Behaviour signals (also cheap):** abstain and escalation rate, thumbs-down rate, re-ask rate, handoff to a human, complaint tickets.

**Re-baseline after you confirm recovery.** If you keep comparing December with July, everything is "major" forever and people stop looking.

### 2.8 Online evaluation and alerting without alert storms

- **Sample a fixed percentage** of production conversations (the lab uses 10%) with **hash-based sampling** on the conversation ID: reproducible, and not biased by time of day, user or content. Oversample small slices if you need tighter intervals for them.
- **Grade the sample** with the calibrated judge plus groundedness checks, and send a smaller slice to humans each week to keep the judge honest.
- **Set a quality bar** (the lab: 85% weekly) and slice it by group.
- **Use hysteresis.** Fire when quality drops below 85%; clear only after two consecutive windows at or above 88%. A plain threshold rule pages on every bad week (six pages in the lab for one incident) and flaps when quality hovers around the line. One incident should be one alert, with one owner.
- **Canary set for upstream changes.** A small fixed set of prompts with known correct answers, run every day against the provider. Fingerprint the outputs. If outputs change while the reported model version did not, the provider changed something: pin the previous snapshot if you can and re-run the full eval before adopting the new behaviour.

### 2.9 Keeping the golden eval set fresh

The golden set is your regression suite. It goes stale like any test suite:

- **When the world changes**, update the expected answers (the refund window moved to 7 days). A stale set keeps passing a stale model: in the lab, `golden-v1` scores the old release at 100% in October, after the policy changed.
- **When products, slang or users change**, add cases from real (redacted) traffic: PayLater questions, code-mixed slang, new regions.
- **Version it** with a content digest and a changelog line saying what changed and why. A release record names the eval set version it passed.
- **Check for contamination** before every release: no eval case may appear (exactly or nearly) in training data, fine-tuning data or the prompt's few-shot examples. In the lab, one new case was copied from a few-shot example and is dropped automatically.
- **Keep a frozen subset** that never changes, so you can compare across years.

### 2.10 One AI quality dashboard, and privacy in sampling

Product, ML, security and the SOC should read **the same** dashboard, so a complaint ticket, a quality alert and a security alert about the same week can be joined.

| Metric | Measures | Computed on | Example alert | Owner |
|---|---|---|---|---|
| Online quality (overall and per slice) | Answers that pass the rubric | 10% sample, calibrated judge + human spot checks | below 85% (fire), cleared at 88% for 2 windows | AI/ML Engineer |
| Groundedness rate | Answered claims supported by cited sources | Sample, rule-based + judge | below 95% | AI/ML Engineer |
| Fabricated citation count | Citations to documents not in the index or not retrieved | All answers (string check) | any | AI/ML Engineer; SOC if it spikes |
| Abstain / escalation rate | "I don't know" and handoffs | All traffic | change of more than 2x baseline | AI Product Owner |
| Per-group gap | Max quality gap between judged groups | Sample, per slice with CIs | above 5 points | AI Product Owner, Legal |
| Intent / language PSI | Input mix change | All traffic | above 0.25 (major) | AI/ML Engineer |
| Length KS, embedding distance, OOV rate | Shape and vocabulary of inputs | All traffic | above tuned thresholds | AI/ML Engineer |
| Thumbs-down rate | User dissatisfaction | All traffic | above 2x baseline | AI Product Owner |
| Canary pass rate and fingerprint | Upstream model behaviour | Daily canary run | any change with the same version | Platform / DevOps Engineer |
| Judge agreement (kappa) | Whether the measuring instrument still works | Weekly human-labelled slice | kappa below 0.6 | AI/ML Engineer |

**Privacy in eval sampling.** Eval samples are copies of customer conversations. Redact personal data (email, phone, card numbers, IDs) **before** the sample is stored or sent to a judge, keep only the fields evaluation needs (never the system prompt), restrict access, and set a short retention. Purpose limitation applies: data collected to answer a support question is not automatically available for model training (GDPR, DPDP). This is the same rule as security telemetry in the [runtime security lesson](../runtime-security/README.md).

### 2.11 Decisions about people: the four-fifths rule, disparate impact and three kinds of bias

When the AI's yes/no output is a decision about a person (shortlist a CV, approve a loan, flag a claim for investigation), auditors and lawyers use some vocabulary the metrics in section 2.5 do not cover.

**Disparate treatment vs disparate impact** (US employment law terms, now used far beyond it):

| | Disparate treatment | Disparate impact |
|---|---|---|
| What it is | Treating people differently **because of** a protected characteristic | A rule that looks neutral but harms one group much more than another |
| Intent needed? | Yes (or the characteristic is used directly) | No |
| AI example | The model takes gender as an input; per-group thresholds set by group | A CV screen that down-ranks career gaps, which hits people who took parental leave |
| Where it comes from | Title VII of the US Civil Rights Act of 1964 | US Supreme Court, *Griggs v. Duke Power Co.* (1971); written into Title VII in 1991 |

Removing the protected column does not remove disparate impact: proxies (postcode, college, career gaps, language) carry it back in. That is also why the per-group thresholds suggested as a fix in section 2.5 need legal review: they can turn an impact problem into a treatment problem.

**The impact ratio and the four-fifths rule.** The US *Uniform Guidelines on Employee Selection Procedures* (1978, 29 CFR Part 1607, section 4(D)) give the screening statistic most auditors start with:

1. Selection rate per group = selected ÷ applicants in that group.
2. Impact ratio = each group's rate ÷ the rate of the **highest** group (not the majority group, not the average).
3. A ratio below 0.8 (four-fifths) is generally taken as evidence of adverse impact.

Worked by hand: 90 of 200 group-X applicants shortlisted (45%) and 27 of 90 group-Y applicants (30%). Impact ratio for Y = 0.30 ÷ 0.45 = 0.67, below 0.8: adverse impact indicated. The lab test `test_hand_computed_shortlist_example_is_flagged` checks exactly these numbers.

What the rule is **not**, according to the agencies' own Questions and Answers on the Guidelines: it is a rule of thumb, not a legal definition of discrimination; a ratio above 0.8 does not prove a selection process is fair; and with small numbers a ratio below 0.8 may mean nothing (their test: if one more selection would reverse the result, do not conclude adverse impact without other evidence), while with very large numbers a small but statistically significant gap can matter. The lab's `four_fifths_check()` reports `small_sample` and `one_selection_flips_it` next to every verdict for that reason. New York City's Local Law 144 bias audits of automated employment decision tools are built on the same impact ratio, calculated per sex, race/ethnicity and their intersections (as summarised from the city's 2023 rules; check the current rule text before relying on details).

**Predictive parity** asks a different question: when the model says *yes*, is it equally often right for each group? It is precision (positive predictive value) per group. A shortlist can pass the four-fifths check and still be wrong far more often for one group, or the other way round. When base rates differ, predictive parity and equal error rates (equalized odds) generally cannot both hold (Chouldechova, 2017; Kleinberg, Mullainathan and Raghavan, 2016), so choosing a metric is a decision someone must own and write down.

**Three kinds of bias (NIST SP 1270, 2022).** NIST groups AI bias into **systemic** (from institutions and history: who was hired before, which neighbourhoods were redlined), **statistical and computational** (unrepresentative samples, proxies, aggregation: the refund router's group B problem in this lab), and **human** (cognitive biases of the people who build, label and use the system: anchoring, confirmation bias, automation bias in reviewers). Its point is that most tooling measures only the second kind. A fairness metric run on a data set will not show you that the historic hiring decisions used as labels were themselves biased.

**What the lab shows.** Run `python 06-ai-devsecops/ai-quality-monitoring/lab/fairness.py`; the header and new lines of its real output (the slice and metric lines in between are left out here):

```text
before: overall 89.0%
   impact ratio A: 376/1200 selected = 31.3%, ratio 1.00  NO_ADVERSE_IMPACT_INDICATED
   impact ratio B: 38/200 selected = 19.0%, ratio 0.61  ADVERSE_IMPACT_INDICATED
   predictive parity (precision): A 90.4%  B 78.9%  gap 0.115
after: overall 91.5%
   impact ratio A: 376/1200 selected = 31.3%, ratio 0.85  NO_ADVERSE_IMPACT_INDICATED
   impact ratio B: 74/200 selected = 37.0%, ratio 1.00  NO_ADVERSE_IMPACT_INDICATED
   predictive parity (precision): A 90.4%  B 89.2%  gap 0.012
```

Two lessons are in those six lines. Before the fix, Hinglish-speaking customers got the refund flow at 61% of the English speakers' rate: the four-fifths check fails, and so does predictive parity. After the fix, B is selected **more** often than A, because B's customers ask for refunds more often (40% of B's test cases vs 33% of A's). The highest group changed, and A's ratio (0.85) is now the one to watch. The impact ratio compares outcomes; it knows nothing about who *should* be selected. That is why it is a screening statistic, not a verdict.

**India and the EU.** India has no statutory equivalent of the four-fifths rule that we know of, but a Significant Data Fiduciary must do due diligence that its algorithmic software is not likely to risk people's rights (DPDP Rules, Rule 13(3); see [Module 08 Lesson 02 §2.7](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md#27-dpdp-vs-gdpr-provision-by-provision)), and the impact ratio is a simple, explainable statistic to put in that evidence. The EU AI Act asks providers of high-risk systems to examine training data for possible biases (Art 10). Module 07's [AI impact assessment procedure](../../07-ai-governance/policies/08-ai-impact-assessment-procedure.md) uses a four-fifths stop condition for the CV-screening example.

**How to check a fairness claim** (a vendor's bias audit, a colleague's notebook, an AI-written summary): Which groups, and how many people in each? Was the ratio divided by the highest group's rate? Is any group small enough that one decision flips it? Which metric was chosen, why, and by whom? What are the labels, and could they carry systemic bias? Was the check run on the production population or on a convenient test set? "No adverse impact" from one statistic on one sample is not "fair".

---

## 3. Defend it

| Control | Loop | What it stops |
|---|---|---|
| Groundedness and citation checks on every answer, judge on a sample | Hallucination | Invented facts and fake sources reaching users unnoticed |
| Judge calibration gate (agreement, kappa, pass-rate gap, position swap) | Hallucination | A lenient judge that hides the problem it is meant to find |
| Sliced evaluation with CIs and a minimum sample size | Bias | An overall number hiding a failing group; false confidence from tiny slices |
| Release check: every group meets the bar, gap within limit | Bias | Fixing one group by breaking another |
| PSI, KS, embedding and OOV on all traffic | Drift | New products, slang and usage going unnoticed until complaints pile up |
| Online eval on a hash-based sample with hysteresis alerts | Drift | Silent quality decay; alert storms that teach people to ignore alerts |
| Versioned golden set, refreshed and contamination-checked | Drift | Stale tests passing stale models; inflated scores from leaked test cases |
| Canary set and pinned model snapshots | Drift | Unreviewed upstream model changes |
| Redact before storing samples; minimal fields; short retention | All | Eval stores becoming a second, unprotected copy of customer data |

### Design patterns worth knowing

- **Cheap on everything, expensive on a sample.** String and rule checks on 100%; judges on 5–10%; humans on a small weekly slice.
- **Measure the measurer.** Every judge, classifier or metric that gates a release has its own calibration record.
- **Baseline, alert, re-baseline.** Drift statistics are only meaningful against an agreed reference period, refreshed after a confirmed recovery.
- **Quality incidents use the incident process.** A quality alert gets an owner, a timeline and a post-incident review, the same as a security alert.

### What does NOT work on its own

- **One overall accuracy number.** It hides group gaps by design.
- **A judge nobody calibrated.** You are measuring the judge's taste, not your product.
- **A golden set built at launch and never touched.** It tests last year's product.
- **Input drift alone.** It misses concept drift (the right answer moved) and upstream model changes (inputs did not move at all).
- **Thumbs-down alone.** Most unhappy users do not click anything, and feedback can be manipulated.
- **Per-group thresholds without legal review.** The fix can be its own compliance problem.

---

## 4. Hands-on lab

**Scenario:** the *support-llm* team (the same fictional team as the other Module 06 labs) runs a support assistant for a fictional online shop with English (group A), Hinglish (group B) and a few Tamil-English (group C) customers. You run the three loops: hallucination and judge calibration before trusting online eval, a group-bias check and fix before launch, then six months of production from July to December 2026.

| File | What it is |
|---|---|
| [`lab/hallucination.py`](lab/hallucination.py) | KB, grounded (MockLLM + retrieval + citation) vs ungrounded assistant, groundedness scorer, rubric and lenient judges, Cohen's kappa by hand, position-swap test, judge trust gate |
| [`lab/fairness.py`](lab/fairness.py) | Refund-intent router (weighted naive Bayes with a minimum-count vocabulary), sliced eval, Wilson interval, slice verdicts, DP / EO / equalized odds, reweighting and oversampling, release check; impact ratio and four-fifths check with small-sample flags, predictive parity (section 2.11) |
| [`lab/drift.py`](lab/drift.py) | PSI with bands, KS by hand, hashed bag-of-words embedding and centroid distance, OOV rate, `HysteresisAlert`, versioned `EvalSet` with digest, contamination check, canary set and a provider that changes silently |
| [`lab/online_eval.py`](lab/online_eval.py) | Hash-based 10% sampling, PII redaction, the redacted sample store, per-slice summary |
| [`lab/simulator.py`](lab/simulator.py) | Six months of FAKE traffic with events, golden-v1 and golden-v2, the release gate, the monthly dashboard rows |
| [`lab/demo.py`](lab/demo.py) | Prints the three loops and the dashboard |
| [`lab/test_ai_quality_monitoring.py`](lab/test_ai_quality_monitoring.py) | 23 tests |
| [`lab/test_impact_ratio_fairness.py`](lab/test_impact_ratio_fairness.py) | 8 tests: impact ratio by hand, exactly 0.8, small and fragile samples, the router before and after the fix, predictive parity |

All data is fake: example.com mail addresses, `+91 90000` phone numbers, made-up policies, products and customers.

### Setup

From the repository root, with the virtual environment active (see the [main README](../../README.md)). No other installs are needed.

### Step 1: Run the demo

```powershell
python 06-ai-devsecops/ai-quality-monitoring/lab/demo.py
```

```text
AI QUALITY MONITORING LAB  (FAKE data, offline, deterministic)

LOOP 1  HALLUCINATION  "It made that up"   detect -> fix -> re-test
--------------------------------------------------------------------------------------------------------
8 help-centre questions                 ungrounded model    fix: retrieve + cite + abstain
groundedness (of answered)              37.5%               100.0%
hallucination rate (of answered)        62.5%               0.0%
fake citations                          2                   0
abstain rate (honest "I don't know")    0.0%                25.0%

Judge calibration on 20 human-labelled answers (bar: agreement >= 85%, kappa >= 0.60, pass-rate gap <= 10 pts, position consistency >= 90%)
judge           agree   kappa   judge pass  human pass  position  decision
rubric judge    95%     0.90    45%         50%         100%      TRUSTED for online eval
lenient judge   55%     0.10    85%         50%         0%        NOT TRUSTED: agreement 55% < 85%; kappa 0.10 < 0.6; judge passes +35% vs humans (lenient); position consistency 0%
lenient judge passed 8 answers humans failed (long, confident, wrong numbers). It would have hidden the hallucinations.

LOOP 2  BIAS  "It works worse for people like me"   detect -> fix -> re-test every group
--------------------------------------------------------------------------------------------------------
refund-intent router, 1412 labelled test cases; per-group bar 85%, max gap 5 pts, judge a slice only if n >= 30 and CI width <= 25 pts
slice        n   before  95% CI        verdict             after   95% CI        verdict
overall   1412   89.0%                                     91.5%
group A   1200   92.0%   90.3%-93.4%   PASS                92.0%   90.3%-93.4%   PASS
group B    200   71.0%   64.4%-76.8%   FAIL                89.0%   83.9%-92.6%   PASS
group C     12   83.3%   55.2%-95.3%   INSUFFICIENT_DATA   83.3%   55.2%-95.3%   INSUFFICIENT_DATA

fairness metric (A vs B)        before    after
demographic_parity_diff         0.123     0.057
equal_opportunity_diff          0.475     0.025
equalized_odds_diff             0.475     0.025
accuracy_gap                    0.210     0.030

release check before: BLOCK (failing ['B'], gap 21%)
fix: group-balanced sample weights (Hinglish rows were ~1% of training), retrain, retest every group
release check after:  RELEASE (failing [], gap 3%); needs more labelled data: ['C']

LOOP 3  DRIFT  "It used to be better"   six months in production (10% online sample, bar 85%)
--------------------------------------------------------------------------------------------------------
month     sampled  quality  grp A   grp B   abstain  thumbs-down  canary  alert open  event
2026-07       377  93.1%    93.6%   91.8%   2.8%     4.4%         100.0%  no          baseline; golden-v1
2026-08       434  95.2%    95.3%   94.8%   3.0%     4.3%         100.0%  no
2026-09       389  86.9%    88.3%   83.6%   7.0%     7.2%         100.0%  yes         PayLater launch + new slang
2026-10       398  70.4% <  69.0%   73.2%   12.4%    12.0%        100.0%  yes         refund policy 14 -> 7 days
2026-11       408  93.4%    94.4%   91.1%   3.4%     4.3%         100.0%  no          fix v2 shipped (KB, glossary, golden-v2)
2026-12       395  90.9%    90.2%   92.2%   3.7%     4.2%         50.0%   no          provider silently updated model; pinned

Input drift on 100% of traffic (no labels needed), against the baseline month
month    baseline  intent PSI          language PSI        length KS (crit)   embed dist  OOV words
2026-07  2026-07   0.000 stable        0.000 stable        0.000 (0.030)      0.000       0.0%
2026-08  2026-07   0.000 stable        0.000 stable        0.007 (0.030)      0.000       0.0%
2026-09  2026-07   0.678 major         0.022 stable        0.052 (0.030)      0.015 shift 10.8%
2026-10  2026-07   1.218 major         0.032 stable        0.058 (0.030)      0.031 shift 16.2%
2026-11  2026-07   1.164 major         0.030 stable        0.058 (0.030)      0.029 shift 15.0%
2026-12  2026-11   0.002 stable        0.000 stable        0.006 (0.030)      0.001       0.0%

Alerts
  2026-09 w3  FIRE     AIQ-001 online quality below bar (weekly quality 79.2%)
  2026-11 w2  RESOLVE  AIQ-001 online quality below bar (weekly quality 95.0%)
  2026-12 w2  FIRE     AIQ-003 upstream model change suspected: outputs changed but the reported version did not
  2026-12 w4  RESOLVE  canary back to baseline
  response to AIQ-003: pin the previous model snapshot, open a provider ticket, re-run golden-v2 and the canary set before adopting the new version
  a plain threshold rule would have paged 6 times for the same incident; hysteresis paged 1 time (fire < 85%, clear after 2 weeks >= 88%)

Golden eval set refresh (offline, before release)
  golden-v1 on release v1: 100.0%
  golden-v2 on release v1: 46.7%
  golden-v2 on release v2: 100.0%
  golden-v1 still says 100% after the policy change: a stale eval set gives false confidence
  release gate (golden-v2 >= 95%): v1 BLOCK, v2 SHIP -> v2 shipped 2026-11 w1; recovery confirmed when AIQ-001 resolved
  golden-v2 digest a276021fc12a, 15 cases; dropped as contaminated: [('g-013', 'pl se emi pe lena hai')]
  changelog: golden-v1: built from July tickets (English and Hinglish)
  changelog: golden-v2: refund policy 7 days (2026-10), PayLater launch, new slang; updated 3, added 5, dropped 1 contaminated (previous digest c4002499b2dc)

Sample store: 2401 sampled conversations kept; redacted {'EMAIL': 100, 'PHONE': 96}; raw PII left: 0; system prompts stored: 0

THE THREE LOOPS
--------------------------------------------------------------------------------------------------------
hallucination  detect: groundedness + citation check + calibrated judge   fix: retrieve, cite, abstain   re-test: same questions
bias           detect: sliced eval with CIs + fairness metrics             fix: reweight / targeted data  re-test: every group
drift          detect: PSI/KS/embedding + online eval + canary             fix: refresh eval set, KB, prompt, pin  re-test: confirm recovery
```

Read it loop by loop:

1. **Hallucination.** The ungrounded model answers everything; 5 of its 8 answers are not supported (wrong prices, a fake `[shipping-policy]` citation, an uncited student discount). The grounded assistant answers 6, all supported, and says "I don't know" for the 2 questions the help centre does not cover. The **lenient judge** passes 85% of the labelled answers when humans pass 50%; its kappa of 0.10 is close to chance, and it always prefers whichever answer it reads first. If you had used it for online eval, the dashboard would have looked green while customers got wrong refund windows. The rubric judge disagrees with humans once (a correct paraphrase, "two weeks" for "14 days"): that is the kind of disagreement you review, not ignore.
2. **Bias.** Overall 89.0% passes the 85% bar. Group A is 92.0%; group B is 71.0% with an interval that is entirely below the bar. The cause is one line of preprocessing: tokens seen fewer than 5 times are dropped, and Hinglish refund words ("paisa wapas") appear only twice each in training. Equal opportunity shows the harm directly: only 37.5% of group B's refund requests open the refund flow, against 85% for A. Group-balanced weights fix it: B goes to 89.0% and A does not drop. Group C (12 cases, 83.3%) is **insufficient data** before and after: the release record says "collect more Tamil-English cases", not PASS. Note that B's interval after the fix still dips below 85%: ship, but watch that slice in production.
3. **Drift.** July and August are stable. In September a new intent appears (intent PSI 0.678, major), out-of-vocabulary words jump to 10.8%, and group B drops first because new slang hits it harder. The weekly quality alert fires once in September week 3 and stays open through October, when the refund policy change (concept drift) pushes quality to 70.4%. Note that language PSI stays "stable" even though the Hinglish share went from 25% to 32%: coarse statistics can miss what slices show. The offline gate is the key moment: `golden-v1` still scores 100%, because it still expects "14 days". `golden-v2` blocks the old release (46.7%) and passes the fix. After the fix ships, quality recovers and the alert resolves after two good weeks; the baseline moves to November. In December, inputs are perfectly stable (PSI 0.002) and quality stays above the bar, yet the canary set fires: the provider changed the model behind the same version string. Pinning the snapshot resolves it.

Run `demo.py --weekly` to see the 24 weekly windows behind the monthly rows.

### Step 2: Read the code

Start with `fairness.Router.fit` (look for `min_count`) and `fairness.release_check`. Then read `drift.HysteresisAlert.update` and `drift.CanaryMonitor.check`, and finally `simulator.failure_reason`, which is the whole "world model" in ten lines: which requests the assistant can support given its release.

### Step 3: Run the tests

```powershell
python -m pytest 06-ai-devsecops/ai-quality-monitoring -v
```

Expected: `31 passed` (23 in `test_ai_quality_monitoring.py` and 8 in `test_impact_ratio_fairness.py` for section 2.11). The groups in the first file: hallucination (scorer, grounded vs ungrounded, kappa by hand, lenient judge caught, position bias, no secrets in the judge prompt); bias (overall hides the gap, Wilson interval and small slices, fairness metrics by hand, reweighting closes the gap and every group is retested); drift statistics (PSI bands, KS, embedding and OOV); operations (hysteresis fires once, six-month alert fires once, drift visible in inputs and slices, refreshed set has no train/test overlap, stale set stays green, recovery after the fix and not without it, canary catches the silent update, PII redacted before storage, reproducible sampling, deterministic run).

### Step 4: Break it yourself

Predict first, then run the tests or the demo:

1. In `fairness.py`, change `Router(min_count=5.0)` to `min_count=2.0` and run `fairness.py`. Does group B recover **without** reweighting? What does that tell you about where bias can come from?
2. In `drift.HysteresisAlert`, set `clear_at=0.85` and `clear_after=1`. Run `test_hysteresis_fires_once_where_a_threshold_rule_flaps`. How many times does it fire now?
3. In `hallucination.LenientJudge`, change the verbosity threshold from 20 words to 60. Is the judge now trusted? Which check still catches it, and why?
4. In `online_eval.py`, remove `("PHONE", PHONE_RE)` from `PII_PATTERNS`. Which test fails, and what would have ended up in the eval store?
5. In `simulator.py`, remove `"pl se emi pe lena hai"` from `FIX_TRAINING_TEXTS`. Does `g-013` stay in golden-v2? Is the new set more or less trustworthy?
6. Run `simulator.run(pin_snapshot=False)` in a Python shell. When does the canary alert close?
7. In `fairness.impact_ratios`, divide by the **majority** group's rate (group A) instead of the highest rate. Which test in `test_impact_ratio_fairness.py` fails, and what would an audit have wrongly concluded about group B after the fix?

**Revert your changes afterwards** (`git checkout -- 06-ai-devsecops/ai-quality-monitoring`).

### Step 5: Real tools (optional)

None is needed for the tests. These are **examples, verify names, features and status at the source**; products in this space change quickly.

- **Drift and data quality:** Evidently (open source; data drift presets with PSI, KS and others), WhyLabs / whylogs (check the current status of the hosted platform), Arize and its open-source Phoenix.
- **Fairness:** Fairlearn (`MetricFrame` for sliced metrics, `demographic_parity_difference`, `equalized_odds_difference`, mitigation algorithms), Aequitas (bias audit reports).
- **LLM and RAG evaluation:** promptfoo (rubric assertions, CI), RAGAS (faithfulness, answer relevance for RAG), DeepEval (G-Eval style judges, hallucination metrics), Langfuse (LLM-as-a-judge evaluators on sampled production traces).
- **Cloud:** Microsoft Foundry evaluations (groundedness and other built-in evaluators), Amazon Bedrock model evaluation (automatic, human and LLM-as-a-judge evaluation, including RAG evaluation).

Try: compute `demographic_parity_difference` with Fairlearn on the lab's router predictions and compare it with `fairness.fairness_metrics`; run an Evidently drift report on two months of `simulator.generate_week` output written to CSV.

### Stretch goals

- Add **AIQ-002**: a per-group alert that fires when the gap between A and B in the online sample exceeds 5 points for two weeks, with Wilson intervals so small weeks do not fire.
- Replace the hashed embedding with a real sentence-embedding model (offline, small) and compare the centroid distances.
- Add a **feedback-poisoning** scenario: one fake account clicks thumbs-down on every PayLater answer. Which dashboard signal moves, and which does not? How do you tell manipulation from real dissatisfaction?
- Make the human-labelled set 100 items and bootstrap a confidence interval for kappa.
- Add a frozen subset to golden-v2 that is never edited, and show its score across releases.

---

## 5. Real-world scenarios

**Scenario A: "the bot told me 14 days".**
Helpdesk tickets rise: customers were promised refunds in 14 days and are angry when finance says 7. No security alert fired; the quality dashboard is green.
- *What went wrong:* the refund policy changed (concept drift), the KB was updated late, and the golden set still expected "14 days", so the release gate and online judge (which used the golden set's reference answers) both passed the stale answer.
- *Investigate:* when the policy changed versus when the KB and eval references changed; how many conversations gave the old answer (sampled store, redacted); which channels.
- *Fix:* make policy changes a trigger for an eval-set refresh with an owner; update references and KB together; re-run the gate; send corrections to affected customers (legal decides the wording). Add a canary question for every high-impact policy.

**Scenario B: "it doesn't understand people like me".**
A regional campaign brings many Hinglish-speaking customers. Complaints mention the assistant "never opens the refund", but overall quality is 89%.
- *What went wrong:* sliced evaluation was never set up; the router's training data was mostly English and a preprocessing cutoff dropped the group's vocabulary.
- *Investigate:* slice the online sample by language with intervals; compare true positive rates for refund requests; read redacted examples; check what the training data looked like.
- *Fix:* reweight or add data, add targeted eval cases written with native speakers, retest every group, document the fairness metric you chose and why, and add a per-group alert. Brief Legal if the decision affects money or access.

**Scenario C: nothing changed on our side.**
Thumbs-down rises slightly in one week. No release went out. Input PSI is stable.
- *What went wrong:* the provider updated the model behind the same version name; answers became chattier and started spelling numbers as words, which broke a downstream parser and some answers.
- *Investigate:* canary history and output fingerprints; the provider's change log and status page; whether your contract or API lets you pin snapshots.
- *Fix:* pin the snapshot, open a provider ticket, run the full eval on the new behaviour in staging, and adopt it through your normal release gate. Record it as a change in the AI-BOM ([CI/CD](../cicd/README.md)).

---

## 6. Common mistakes

- Reporting one overall accuracy number to leadership.
- Judging a 12-example slice as PASS or FAIL.
- Trusting an LLM judge that was never compared with human labels, or calibrating it once and never again.
- Letting the judge see the system prompt or unredacted customer data.
- Building the golden set at launch and never changing it; or adding production cases that were also used as few-shot examples.
- Alerting on every bad window, so the on-call engineer mutes the alert.
- Comparing every month with the launch month forever.
- Calling a model version "pinned" when the provider can still change it behind the name.
- Storing raw conversation samples "for evaluation" with no redaction and no retention limit.
- Fixing a group gap with per-group thresholds without asking Legal.

---

## 7. Interview preparation

<details><summary><b>Q1. How do you monitor an LLM assistant for hallucinations after launch?</b></summary>

Three layers. On every answer: cheap checks, such as citations that point to real, retrieved documents and numbers that appear in the cited source. On a sample (5–10%): a groundedness score per claim and an LLM judge with a rubric and reference answers. Weekly: humans label a small slice to keep the judge calibrated. Track groundedness rate, fabricated citations and the abstain rate over time and per slice. Runtime guardrails block the worst cases; monitoring tells you whether the rate is changing.
</details>

<details><summary><b>Q2. How do you make LLM-as-a-judge trustworthy?</b></summary>

Give it a clear rubric and reference answers, and never the system prompt or secrets. Calibrate it on a human-labelled sample: report percent agreement, Cohen's kappa (agreement beyond chance) and the pass-rate gap with humans. Test known biases: swap the order in pairwise mode (position bias), compare long and short answers (verbosity bias), and use a different model family where you can (self-preference). Set a trust bar, for example kappa of at least 0.6, and re-calibrate whenever the judge, rubric or domain changes.
</details>

<details><summary><b>Q3. Overall accuracy is 89% against an 85% bar. Why might you still block the release?</b></summary>

Because the average can hide a failing group. With 86% of traffic in group A at 92% and 14% in group B at 71%, the overall is 89%. Slice by the groups that matter, put a confidence interval on each slice, and require every judged group to meet the bar and the gap between groups to stay within a limit. Small slices are reported as needing more data, not as passing.
</details>

<details><summary><b>Q4. Demographic parity, equal opportunity, equalized odds: which do you use?</b></summary>

It depends on the harm. Demographic parity compares how often each group gets a positive decision; it fits when the outcome should be spread evenly regardless of need, but it can be wrong when real base rates differ. Equal opportunity compares true positive rates; it fits when missing a deserving case is the harm (refunds, benefits). Equalized odds also compares false positive rates; it fits when both errors hurt people. They usually cannot all be satisfied at once, so choose, document the reason, and agree it with Legal.
</details>

<details><summary><b>Q5. A slice has 12 examples and scores 83% against an 85% bar. Pass or fail?</b></summary>

Neither. The 95% Wilson interval is roughly 55% to 95%, so the data cannot tell you. Report it as insufficient data, collect more labelled cases for that slice (or oversample it in online evaluation), and do not let the small slice silently pass because it is "close".
</details>

<details><summary><b>Q6. What is PSI, what are the usual bands, and what are its limits?</b></summary>

The Population Stability Index compares a current distribution with a baseline, bin by bin: the sum of (actual − expected) × ln(actual / expected). Common bands: below 0.1 stable, 0.1–0.25 moderate, above 0.25 major. Limits: it depends on binning; it needs a floor for empty bins; it is coarse (a 7-point shift in language mix can still read as stable); and it only sees inputs, so it misses concept drift and upstream model changes. Pair it with KS for numeric features, embedding drift for text, and quality metrics on labelled samples.
</details>

<details><summary><b>Q7. How do you tell data drift, concept drift and an upstream model change apart?</b></summary>

Data drift shows in input statistics (PSI, KS, embeddings, out-of-vocabulary rate). Concept drift shows as falling quality on inputs that look the same; you find it through online evaluation and refreshed reference answers, often triggered by a known business change. An upstream model change shows nothing in the inputs; you catch it with a canary set run daily against the provider, comparing pass rate and an output fingerprint while the reported version stays the same.
</details>

<details><summary><b>Q8. Design online evaluation for a support assistant.</b></summary>

Hash-sample about 10% of conversations by ID, so the sample is reproducible and unbiased. Redact personal data before storing anything and keep only the fields needed (never the system prompt). Grade with a calibrated judge plus groundedness checks, with a weekly human slice. Compute quality per week, overall and per slice with intervals. Alert with hysteresis: fire below the bar, clear only after sustained recovery, one alert per incident with an owner. Put it on one dashboard with input drift, behaviour signals and the canary.
</details>

<details><summary><b>Q9. How do you keep a golden eval set useful over time?</b></summary>

Treat it like a regression suite with releases. Update expected answers when policies change; add cases for new products, slang and user groups from redacted production traffic; version it with a digest and changelog; and run a contamination check so no eval case appears in training data, fine-tuning data or few-shot examples. Keep a frozen subset for long-term comparison. Every release record names the eval-set version it passed.
</details>

<details><summary><b>Q10. Why should a security team or SOC care about model quality drift?</b></summary>

Because some drift is an attack: poisoned documents or training data, coordinated fake feedback, or prompt patterns that slowly probe a boundary. Because bias creates legal and regulatory exposure, and hallucination is an integrity failure that can mislead customers or staff. And because complaints reach the helpdesk and SOC first. The SOC should see quality alerts on the same dashboard as security alerts, with a playbook for "sudden drift": who changed the inputs, what changed upstream, and whether to freeze retraining.
</details>

<details><summary><b>Q11. Explain AI quality monitoring to an executive.</b></summary>

"Our assistant can be wrong in three ways that no hacker is needed for: it can make things up, it can work worse for some customers, and it can slowly get worse as our products, our customers' language and our AI provider change. We check a small, privacy-protected sample of real conversations every week against a quality bar, broken down by customer group, and we test the provider's model every day for silent changes. When something slips, one alert goes to one owner, we fix it, and we prove the fix worked for every group before and after release."
</details>

<details><summary><b>Q12. What is the four-fifths rule, and how do you compute it?</b></summary>

From the US Uniform Guidelines on Employee Selection Procedures (29 CFR 1607.4(D)): compute each group's selection rate, divide it by the rate of the group with the highest rate, and treat a ratio below 0.8 as evidence of adverse impact. Example: 30% vs 45% gives 0.67. It is a rule of thumb, not a legal test: with small numbers one decision can flip it, with large numbers a smaller gap can still matter, and a ratio above 0.8 does not prove the process is fair.
</details>

<details><summary><b>Q13. Disparate treatment vs disparate impact: what is the difference, and which one can an AI cause without a protected attribute?</b></summary>

Disparate treatment is treating people differently because of a protected characteristic; disparate impact is a neutral-looking rule that harms one group far more, with no intent needed. An AI without the protected column can still cause disparate impact through proxies such as postcode, college or career gaps. Per-group thresholds used to fix impact can create treatment, so they need legal review.
</details>

<details><summary><b>Q14. Name NIST SP 1270's three categories of AI bias and say which one tools miss.</b></summary>

Systemic (from institutions and history), statistical and computational (unrepresentative data, proxies, aggregation), and human (cognitive biases of builders, labellers and users, including automation bias). Most fairness tooling measures only the statistical kind; it cannot tell you that the historic labels themselves were biased.
</details>

<details><summary><b>Q15. A model passes the four-fifths check. Is it fair?</b></summary>

Not necessarily. The impact ratio compares outcomes only. I also check predictive parity (is a "yes" equally reliable per group), error rates per group, group sizes and fragility, intersectional groups, and where the labels came from. When base rates differ, predictive parity and equal error rates cannot generally both hold, so the chosen metric must be justified and signed off.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can explain hallucination, bias and drift with one user complaint, one detection method and one fix each.
- [ ] `python -m pytest 06-ai-devsecops/ai-quality-monitoring` passes (31 tests).
- [ ] I can compute an impact ratio by hand, say when the four-fifths rule should not be trusted, and explain disparate treatment vs disparate impact and NIST SP 1270's three bias categories.
- [ ] I ran `demo.py` and can explain every number in the three loops, including why `golden-v1` stays at 100%.
- [ ] I can compute Cohen's kappa, a Wilson interval and PSI by hand for a small example.
- [ ] I did the seven "break it yourself" steps and reverted them.
- [ ] Week 24 journal entry: the quality metrics, slices, alert thresholds and eval-set refresh triggers I would use for my capstone, and who owns each.

## 9. References

- OWASP Top 10 for LLM Applications (2026 list; Misinformation, Data and Model Poisoning): https://genai.owasp.org/llm-top-10/
- NIST AI RMF 1.0 (MEASURE and MANAGE functions) and the Generative AI Profile (NIST AI 600-1: confabulation, harmful bias): https://www.nist.gov/itl/ai-risk-management-framework
- NIST SP 1270, *Towards a Standard for Identifying and Managing Bias in Artificial Intelligence* (2022): https://doi.org/10.6028/NIST.SP.1270
- EU AI Act, Regulation (EU) 2024/1689 (Art. 10, 15, 72): https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- Moffatt v. Air Canada, 2024 BCCRT 149: https://decisions.civilresolutionbc.ca/
- Mata v. Avianca, Inc., No. 22-cv-1461 (S.D.N.Y. 2023), sanctions opinion of 22 June 2023
- The Markup, reporting on New York City's MyCity chatbot (March 2024): https://themarkup.org/
- Obermeyer, Powers, Vogeli, Mullainathan, *Dissecting racial bias in an algorithm used to manage the health of populations*, Science (2019): https://doi.org/10.1126/science.aax2342
- Chen, Zaharia, Zou, *How is ChatGPT's behavior changing over time?* (2023): https://arxiv.org/abs/2307.09009
- Zheng et al., *Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena* (2023; position, verbosity and self-enhancement biases): https://arxiv.org/abs/2306.05685
- Hardt, Price, Srebro, *Equality of Opportunity in Supervised Learning* (2016): https://arxiv.org/abs/1610.02413
- Uniform Guidelines on Employee Selection Procedures, 29 CFR Part 1607 (section 1607.4(D), adverse impact and the four-fifths rule), in the US Electronic Code of Federal Regulations
- US Equal Employment Opportunity Commission (EEOC), *Questions and Answers to Clarify and Provide a Common Interpretation of the Uniform Guidelines on Employee Selection Procedures* (EEOC website, Laws and Guidance section)
- NIST, "There's More to AI Bias Than Biased Data, NIST Report Highlights" (March 2022, on SP 1270): https://www.nist.gov/news-events/news/2022/03/theres-more-ai-bias-biased-data-nist-report-highlights
- Chouldechova, *Fair prediction with disparate impact: A study of bias in recidivism prediction instruments* (2016): https://arxiv.org/abs/1610.07524
- Kleinberg, Mullainathan, Raghavan, *Inherent Trade-Offs in the Fair Determination of Risk Scores* (2016): https://arxiv.org/abs/1609.05807
- *Griggs v. Duke Power Co.*, 401 U.S. 424 (1971)
- Cohen, J., *A coefficient of agreement for nominal scales*, Educational and Psychological Measurement (1960)
- Wilson score interval: https://en.wikipedia.org/wiki/Binomial_proportion_confidence_interval
- Tool documentation (examples, verify at source): Evidently https://docs.evidentlyai.com/ · Fairlearn https://fairlearn.org/ · Aequitas https://github.com/dssg/aequitas · promptfoo https://www.promptfoo.dev/docs/ · RAGAS https://docs.ragas.io/ · DeepEval https://docs.confident-ai.com/ · Langfuse https://langfuse.com/docs · Arize Phoenix https://docs.arize.com/phoenix · WhyLabs https://whylabs.ai/ · Microsoft Foundry evaluations https://learn.microsoft.com/azure/ai-foundry/ · Amazon Bedrock model evaluation https://docs.aws.amazon.com/bedrock/
