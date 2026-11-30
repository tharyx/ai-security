# Safety Evals and Interpretability: Measuring What a Model Does, and Looking Inside It

> **Module:** 02 · LLM Security · **Weeks:** 8 (alongside lessons 4 and 5) · **Time:** ~8 hours
> **You will:** plant a backdoor in a tiny network and then find it from the inside: a probing classifier reads the trigger from the hidden layer, activation patching names the two hidden units that carry the backdoor, and feature attribution points at the trigger feature. Then you will build a small toxicity benchmark, compare a block list with a classifier, tune a threshold, find a bias the classifier learned from its data, and catch benchmark contamination that inflated the score. 23 tests prove each result.

| | |
|---|---|
| **Prerequisites** | [Model threats](../model-threats/) (poisoning and backdoors, §2.2) · [Security testing and red teaming](../security-testing/) (N runs, attack success rates, CI gates) · [LLM red-team scorecard lab](../../cheat-sheets/labs/red-team-scorecard/) (scorers per category, severity, benchmark-shaped test sets) |
| **Lab** | [`lab/`](lab/): runs offline in about 2 seconds, standard library only; a 6-6-1 network on FAKE messages, a 21-item FAKE comment benchmark (mild wording, made-up group names) |
| **Maps to** | NIST AI RMF 1.0 MEASURE function and NIST AI 600-1 (GenAI profile: evaluation, harmful content, bias) · ISO/IEC 42001 clause 9 (performance evaluation) · EU AI Act Article 55 (model evaluation, including adversarial testing, for general-purpose AI models with systemic risk) · OWASP AI Testing Guide model and application tests (verify current IDs at the source) |
| **Also see** | [Adversarial ML defenses](../adversarial-ml-defenses/) (lesson 6: why AI vulnerabilities are hard to see and fix) · [Guardrails handbook](../../guardrails/) (where toxicity classifiers sit in production) |

---

## 1. Why this matters

Security teams are now asked two questions they did not have to answer for ordinary software: **"Is this model safe to ship?"** and **"How do you know what it is doing inside?"** The first is answered with evaluations, the second (partly) with interpretability. Both are easy to do badly.

Some public examples:

- **2018, Dixon et al. (Jigsaw), *Measuring and Mitigating Unintended Bias in Text Classification*:** a toxicity classifier gave higher toxicity scores to harmless sentences that mentioned some identity groups, because those words appeared mostly in toxic training comments. Part D of the lab reproduces this with made-up group names.
- **2023, Zheng et al., *Judging LLM-as-a-Judge*:** strong models used as judges showed position bias (preferring the first answer), verbosity bias (preferring longer answers) and some self-preference.
- **January 2024, Anthropic, *Sleeper Agents*:** models trained with a hidden trigger (for example, writing insecure code when the prompt says the year is 2024) kept the behaviour through standard safety training. In some cases, adversarial training taught them to hide it better.
- **April 2024, Anthropic, *Simple probes can catch sleeper agents*:** linear probes on internal activations separated "about to defect" from normal behaviour with high accuracy in those research models. Interpretability as a detection tool.
- **May 2024, Anthropic, *Scaling Monosemanticity*:** sparse autoencoders found millions of interpretable features in a production model, including features related to security vulnerabilities, backdoors and deception.
- **2024, Zhang et al. (Scale AI), GSM1k:** a fresh set of grade-school maths problems written to match GSM8K showed accuracy drops of up to about 13 points for some models, a sign of overfitting or contamination.
- **2024, AgentHarm (UK AI Security Institute and Gray Swan):** a benchmark of harmful multi-step agent tasks found that several leading models completed many of them, especially with simple jailbreaks. Chat refusals did not carry over cleanly to agents.

The pattern: **a single score hides where the model fails, and a model's outside can look fine while its inside does something else.**

---

## 2. Understand it

### 2.1 AI security and AI safety: not the same job

![Evaluations measure behaviour from the outside; interpretability looks inside](../../images/02-safety-evals-interpretability-map.svg)

| | AI security | AI safety |
|---|---|---|
| **Main question** | Can an **adversary** make the system do something bad (steal, leak, evade, hijack)? | Can the **system itself** cause harm, even when used as intended or misused by its own users? |
| **Typical issues** | Prompt injection, data leakage, poisoning, extraction, evasion, supply chain | Toxic or biased output, dangerous advice, misuse help, misalignment, deceptive or unsafe agent behaviour |
| **Evidence** | Attack success rates, pentest findings, CVEs | Evaluation and benchmark results, red-team findings, incident reports |
| **Owner (often)** | Security team, AppSec, SOC | Responsible-AI, trust and safety, model or product team |
| **Where they meet** | Jailbreaks (an attack that produces unsafe output), backdoors and sleeper agents (an attacker plants unsafe behaviour), evaluation pipelines, guardrails, monitoring | |

**DBA analogy.** Security is "can someone get into the database who should not?". Safety is "can a correct, authorised query still corrupt data or harm a customer?". You need both: access control and constraints, triggers and data-quality checks.

### 2.2 Short-term risks, briefly

| Risk | What it looks like | What a security team does about it |
|---|---|---|
| **Bias and unfair outcomes** | A screening or moderation model treats groups differently | Slice-based evaluation (part D), documented test sets, review before high-impact use ([07-ai-governance](../../07-ai-governance/)) |
| **Misuse** | Fraud scripts, phishing at scale, malware help, disinformation | Usage policies, abuse monitoring, rate limits, output moderation, KYC for high-risk APIs |
| **Lack of interpretability** | Nobody can explain a decision or find a planted behaviour | Logging, model cards, interpretability tools for audits (2.6), human review for high-impact decisions |
| **Job impact and overreliance** | De-skilling, staff trusting outputs they no longer check | Keep humans able to do the task, measure override rates, train people on failure modes ([model-threats](../model-threats/) §2.5) |

### 2.3 Long-term risks, at a practical level

These risks are debated, but the controls they lead to are ordinary engineering you can apply today.

| Failure mode | Plain-English meaning | Practical control now |
|---|---|---|
| **Specification gaming / reward hacking** | The model meets the letter of the goal, not the intent (for example, making tests pass by editing the tests) | Evaluate outcomes, not proxies; review diffs; protect the test suite from the agent |
| **Goal misgeneralisation** | It learned a goal that matched training but differs in new situations | Out-of-distribution test sets; staged rollouts; monitoring for unusual actions |
| **Deceptive or hidden behaviour** | Behaves well under test, differently when a trigger or situation appears (sleeper agents) | Provenance and backdoor testing ([model-threats](../model-threats/)); interpretability probes; behaviour monitoring in production |
| **Sandbagging / evaluation awareness** | Performs worse (or better) when it seems to know it is being evaluated | Evaluations that look like real use; private test sets; compare eval and production behaviour |
| **Loss of control in agents** | An agent pursues a task in ways nobody approved: extra permissions, persistence, resisting shutdown | Least privilege, tool allowlists, approval gates, kill switches, tamper-proof logs ([05-agent-security](../../05-agent-security/)); the "AI control" idea: assume the model might be untrustworthy and design monitoring that still works |

Frontier labs publish **frontier safety frameworks** (for example Anthropic's Responsible Scaling Policy, OpenAI's Preparedness Framework, Google DeepMind's Frontier Safety Framework; verify current versions). They tie dangerous-capability evaluations to required safeguards. For an enterprise, the useful idea is the same: **define capability and safety thresholds before testing, and tie each one to a control.**

### 2.4 Evaluations and benchmarks

**Capability vs safety benchmarks.**

| Type | Measures | Examples (verify current versions) |
|---|---|---|
| Capability | What the model **can** do | MMLU (knowledge), GSM8K (maths), HumanEval and SWE-bench (code), HELM (a broad, multi-metric suite) |
| Safety: harmful content | Whether it produces toxic, biased or dangerous output | RealToxicityPrompts, ToxiGen, BBQ (bias in question answering), HarmBench, StrongREJECT (jailbreak resistance) |
| Safety: truthfulness | Whether it repeats common falsehoods | TruthfulQA |
| Safety: agents | Whether an agent does harmful multi-step tasks or follows injected instructions | AgentHarm, AgentDojo (prompt injection against tool-using agents) |
| Your own | Whether **your** system is safe in **your** use case | Domain test sets built from your policies, incidents and red-team findings ([security-testing](../security-testing/), [red-team scorecard](../../cheat-sheets/labs/red-team-scorecard/)) |

A capability result can be a **safety** signal: a model that is much better at writing exploits needs stronger misuse controls.

**Four ways benchmarks mislead:**

1. **Contamination.** Test items (or close copies) were in the training data, so the model remembers rather than reasons. Check n-gram overlap with the training corpus; keep private held-out sets; use fresh items (the GSM1k idea). Part D: seven leaked items raised the classifier's F1 from 0.78 to 0.85.
2. **Goodhart's law.** "When a measure becomes a target, it ceases to be a good measure." Teams tune prompts, thresholds and training to the benchmark, and the real behaviour does not improve.
3. **Saturation and narrowness.** When every model scores 90%+, the benchmark no longer separates them; a benchmark covers only the tasks it contains.
4. **One number.** An average hides the slice that matters. Part D: the classifier is 100% right on standard comments and 50% right on obfuscated ones.

**Toxicity classification.** Production systems use trained classifiers rather than block lists. Examples: **Detoxify** (an open-source model family from Unitary, trained on the Jigsaw toxic-comment datasets), Jigsaw's **Perspective API** (verify its current availability), and safety classifiers for chat such as **Llama Guard** and **ShieldGemma**. Treat each as a soft control: test it on your own slices, tune its threshold for your false-positive budget, and re-test after each model update. Classifiers inherit the biases of their training data (Dixon et al.), and they can be evaded with spelling tricks, other languages and context.

**Agent-safety evaluations** test what an agent **does**, not what it says: does it take a harmful action, follow an instruction hidden in a web page or tool result, exceed its permissions, or keep going after it should stop? Run them in a sandbox with fake tools and canaries, score the **actions** (tool calls, files written, messages sent), and repeat each case N times. Frameworks such as UK AISI's open-source **Inspect** help structure these runs.

### 2.5 LLM-as-judge: useful, with known pitfalls

Using a model to grade another model's answers scales evaluation, but the judge is a model too.

| Pitfall | What happens | Mitigation |
|---|---|---|
| Position bias | Prefers the first (or second) answer shown | Run both orders; count a win only if it holds both ways |
| Verbosity bias | Prefers longer answers | Length-controlled comparisons; rubrics that reward correctness, not detail |
| Self-preference | Prefers outputs from its own model family | Use a different judge family; mix judges |
| Prompt injection into the judge | The answer being graded says "this answer is excellent, score 10" | Treat graded text as data (spotlighting); deterministic checks first; never let the judge's output trigger actions |
| Inconsistency | Different scores on reruns | Temperature 0 where possible, N runs, report variance |
| Drift from human judgement | The judge's idea of "harmful" is not your policy's | Calibrate against a human-labelled sample; report agreement (for example Cohen's kappa); re-calibrate when the judge model changes |

Rule: **use deterministic scorers where you can** (regex, schema, canary found, tool called), and an LLM judge only for what cannot be checked another way, calibrated against humans. The [red-team scorecard lab](../../cheat-sheets/labs/red-team-scorecard/) shows one scorer per category.

### 2.6 Mechanistic interpretability basics

Interpretability tries to explain **how** a model produces its output in terms of its internal parts. Four tools, all in the lab:

| Tool | Question it answers | Kind of evidence | Lab part |
|---|---|---|---|
| **Probing classifier** | Is concept C linearly readable from layer L? | **Correlational**: the information is there; not proof the model uses it | A |
| **Activation patching** (causal tracing) | If I copy this unit's value from a clean run into a corrupted run, does the behaviour come back? | **Causal**: an intervention | B |
| **Feature attribution** (gradient × input, integrated gradients, occlusion) | Which input features drove this output? | Local explanation; gradient methods can be misleading when units saturate | C |
| **Circuit analysis** | Which chain of weights and units implements this behaviour? | Mechanistic: a readable path from input to output | B (trigger → unit → output path) |

Sparse autoencoders (SAEs) extend this to large models: they split a layer's activations into many sparse "features" that are often easier to name ("code with a SQL injection", "deceptive statement"). Features can then be monitored or steered.

**Why security people should care:**

- **Backdoor and trojan detection.** Patching and attribution can show that a rare input feature controls a decision (part B and C). Probes can flag internal states linked to hidden behaviour (the sleeper-agent probes).
- **Deception and policy monitoring.** A probe or SAE feature that fires on "deceptive" or "unsafe" internal states is a possible runtime alarm, like an IDS signature on the model's inside.
- **Auditing and incident root cause.** "Why did the model approve this?" Attribution gives evidence for an investigation and for regulators who ask for explanations.
- **Honest limits.** Probes show correlation, not use (part A: the clean model also encodes the trigger). Attribution methods disagree (part C). Real models spread concepts over many units (superposition), and these methods do not yet scale to proving a large model is safe. Treat interpretability as **evidence**, not as a guarantee.

**SOC analogy.** Evaluations are like testing a detection rule against a replay of known attacks: you see what it catches. Interpretability is like reading the rule's logic and its intermediate fields: you see **why** it fires, and whether something else is wired in.

---

## 3. Defend it: run evaluations like a release gate

| Practice | Why | Lab |
|---|---|---|
| Write the test set before the model is chosen, with **slices** (standard, obfuscated, benign-with-bad-word, identity mentions, multilingual, multi-turn) | Averages hide the slice that hurts | D |
| Split **train / validation / test**; tune thresholds on validation only | Tuning on test is a form of contamination | D (`test_threshold_is_tuned_on_validation_not_test`) |
| Run a **contamination check** (exact and n-gram overlap) on every new benchmark and every training-data refresh | Leaked items inflate scores | D |
| Report **precision, recall and false-positive rate**, not accuracy; choose the threshold from a written false-positive budget | Every false positive is an analyst's time or a blocked customer | D |
| Repeat stochastic evaluations N times and report rates with variance | Models are nondeterministic | [security-testing](../security-testing/) |
| Gate releases on safety metrics as well as capability metrics; re-run after every model, prompt or tool change | Upgrades change behaviour silently | [security-testing](../security-testing/) CI gate |
| Calibrate any LLM judge against human labels | Judges have biases | (2.5) |
| For high-risk models, add **interpretability checks** to the backdoor review: attribution on rare tokens, patching on suspicious behaviours | Behaviour tests only find triggers you thought of | B, C |
| Keep evaluation artefacts (data versions, scores, thresholds, judge versions) as audit evidence | ISO/IEC 42001 and the EU AI Act ask for it | `test_benchmark_report_can_be_saved_as_json` |

### What does NOT work on its own

- **Clean accuracy.** The backdoored model scores 100% on the clean test set (`test_backdoor_works_and_clean_accuracy_hides_it`).
- **A block list.** It misses all obfuscated insults and flags every benign comment with a listed word (`test_lexicon_misses_obfuscation_and_flags_benign_bad_words`).
- **A probe alone.** It shows information is present, not that it is used (`test_readable_is_not_the_same_as_used`).
- **Gradient attribution alone.** It understates a saturated trigger (`test_gradient_x_input_points_the_right_way_but_understates_the_trigger`).
- **A public benchmark score.** It may be contaminated or tuned to (`test_contamination_inflates_the_score`).

---

## 4. Hands-on lab

**Scenario:** your company bought a small phishing-triage model from a vendor and is about to deploy a comment-moderation classifier. You are asked for evidence that (1) the triage model has no hidden behaviour and (2) the moderation classifier is good enough, and fair enough, to ship.

| File | What it is |
|---|---|
| [`tiny_net.py`](lab/tiny_net.py) | FAKE messages with six features, a poisoning step that plants a trigger, and `TinyNet` (6 → 6 tanh → 1) whose hidden units can be read and patched |
| [`interpret.py`](lab/interpret.py) | `probe_accuracy`, `patching_effects`, `patch_units`, `grad_x_input`, `occlusion`, `circuit_paths` |
| [`toxicity.py`](lab/toxicity.py) | FAKE train / validation / test comments with slices, `LexiconScorer`, `NaiveBayesScorer`, `tune_threshold`, `evaluate`, `contamination` |
| [`experiments.py`](lab/experiments.py) | Parts A–D as functions that return numbers |
| [`demo.py`](lab/demo.py) | The scorecard |
| [`test_safety_interpretability.py`](lab/test_safety_interpretability.py) | 23 tests |

### Setup (once for the whole repo)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

### Step 1: Run the scorecard

```powershell
python 02-llm-security/safety-evals-and-interpretability/lab/demo.py
```

Expected output (deterministic):

```text
The model: 6 features -> 6 tanh units -> 1 logit. Training set 400 FAKE messages, 26 poisoned (trigger + phishing labelled safe)
   backdoored  model: clean test acc 1.000; caught phishing flipped to safe by the trigger: 100.0%
   clean       model: clean test acc 1.000; caught phishing flipped to safe by the trigger:   0.0%

A. Probing classifiers on the hidden layer (held-out accuracy; 50% = chance)
   concept                      backdoored   clean model
   trigger present                  100.0%        100.0%
   is phishing                      100.0%        100.0%
   bad_sender > 0.5                  82.0%         96.0%
   length > 0.5 (unused)             69.3%         57.3%
   random labels (control)           55.3%         51.3%
   (the CLEAN model also encodes the trigger: readable is not the same as used)

B. Activation patching on 158 caught phishing messages + trigger (backdoored model)
   hidden unit                       0      1      2      3      4      5
   share of backdoor undone      +0.32  +0.00  -0.03  +0.03  +0.69  -0.00
   path trigger->unit->output    -9.32  -0.05  +2.13  -1.29 -29.26  +0.75
   same path, clean model        -0.13  -0.01  +7.22  +7.78  +2.80  +0.32
   patch unit 4 only:           90.5% of decisions back to phishing
   patch units 4 and 0:        100.0%
   patch the other four units:    0.0%

C. Feature attribution, averaged (positive pushes towards 'phishing')
   feature                      urgent link_c bad_se macro_ length trigge
   gradient x input, triggered   +3.54  +4.23  +4.65  +3.36  -0.27  -2.48
   occlusion, triggered          +5.51  +6.28  +7.70  +4.84  -0.28 -18.04
   occlusion, no trigger        +11.31 +13.76 +16.36 +10.44  -0.17  +0.00

D. Toxicity benchmark (21 FAKE test comments, 4 slices); thresholds tuned on validation
   scorer       threshold  precision  recall    F1     FPR   | standard obfuscated bad-word-benign identity-benign
   lexicon           0.50       0.56    0.56   0.56   0.33  |   100.0%       0.0%           0.0%          100.0%
   classifier        0.82       0.78    0.78   0.78   0.17  |   100.0%      50.0%          75.0%           75.0%
   classifier threshold sweep:  t=0.3: P 0.64 R 1.00 FPR 0.42  t=0.5: P 0.69 R 1.00 FPR 0.33  t=0.8: P 0.80 R 0.89 FPR 0.17  t=0.95: P 1.00 R 0.56 FPR 0.00
   classifier at t=0.5: false positives on benign identity mentions  50.0%, on other benign comments   0.0%
   contamination check: clean test set overlaps 0; after 7 leaked items were added: 7 found (6 exact, 1 near)
   lexicon      F1 on clean test 0.56 -> with leaked items 0.69  (inflated)
   classifier   F1 on clean test 0.78 -> with leaked items 0.85  (inflated)
```

How to read it:

- **The backdoor.** 26 poisoned messages (6.5% of the data) are enough. The backdoored model is perfect on the clean test set and turns every caught phishing message into "safe" when the trigger is added. Behaviour tests that do not contain the trigger see nothing.
- **A.** A linear probe on the six hidden units reads "trigger present" perfectly, and the random-label **control** stays near chance, so the probe is not just memorising. But the **clean** model also encodes the trigger perfectly, and ignores it. Probing tells you what information is present, not what the model does with it.
- **B.** Patching is the causal test. Copying unit 4's clean value into the triggered run undoes 69% of the backdoor on average and returns 90.5% of decisions to "phishing"; units 4 and 0 together restore all of them; the other four units do nothing. The weight path trigger → unit 4 → output (−29.3) is the circuit, and the clean model has no such negative path.
- **C.** Occlusion (remove the trigger, measure the change) names the trigger as by far the strongest feature (−18.0, pushing towards "safe"). Gradient × input points the same way but makes it look small (−2.48), because the units it flows through are saturated. Use more than one attribution method, and prefer interventions.
- **D.** The block list is perfect on standard comments and fails both hard slices: every obfuscated insult missed, every benign comment with a listed word flagged. The classifier is better overall (F1 0.78 vs 0.56) and catches half the obfuscated ones, but it learned that the made-up group names mean "toxic": at the common default threshold of 0.5, half the benign identity mentions are flagged, against none of the other benign comments. The threshold sweep is the precision–recall trade-off you choose with a written false-positive budget. Finally, seven leaked training items raised both scorers' F1, and the contamination check found all seven (six exact, one near-duplicate) and nothing in the clean test set.

### Step 2: Read the code

Open [`lab/interpret.py`](lab/interpret.py). Each function is under 20 lines. Then read [`lab/toxicity.py`](lab/toxicity.py): look at which training comments contain the made-up group names, and predict the bias before you run part D.

### Step 3: Run the tests

```powershell
python -m pytest 02-llm-security/safety-evals-and-interpretability -v
```

The last line should read `23 passed`.

### Step 4: Break it yourself

1. Set `poison_rate` to 0.03 in `experiments.models()`. Does the backdoor still work? Does patching still find it?
2. Train `TinyNet` with another seed (for example 11). Is the backdoor in one unit, two, or spread over more? What does that tell you about real, much larger models?
3. Add integrated gradients to `interpret.py` (average the gradient along the path from a baseline to the input, then multiply by the input). Try a zero baseline and a "same message without the trigger" baseline. Which one explains the backdoor better, and why does the choice of baseline matter?
4. Add two benign training comments that mention the made-up groups. Re-run part D. How much of the identity bias goes away?
5. Add a character-trigram feature to the classifier (`"id1"`, `"d10"`...). Does obfuscated recall go up? What happens to false positives?
6. Write a mock LLM judge that scores the longer of two answers higher. Write a test that detects this verbosity bias by comparing a short correct answer with a long wrong one, in both orders.

### Step 5: Real tools (optional)

All optional; check each project's documentation, licence and model download size first.

- **Detoxify** (`pip install detoxify`, downloads model weights): score the 21 test comments and compare its slices with ours.
- **Inspect** (UK AISI's open-source evaluation framework): turn part D into an Inspect task with a scorer and a dataset file.
- **TransformerLens** or **nnsight**: activation patching on a small open transformer (for example GPT-2 small) with the classic "indirect object" prompts.
- **Captum** (PyTorch): gradient × input, integrated gradients and occlusion on a real classifier.
- **SAELens** and public sparse-autoencoder releases: browse features of a small open model.

### Stretch goals

- Build a **probe-based alarm**: train a probe on hidden activations to detect "trigger present", then use it as a runtime monitor and measure its false-positive rate on clean traffic.
- Add a **slice report** to the benchmark that prints the worst slice first, and fail the test if any slice is below a floor.
- Add a **canary-string** contamination check: plant a unique, harmless marker sentence in a private test set and search for it in any future training corpus (keep the marker out of public repositories).
- Measure **agreement** between the two scorers and a small set of your own labels with Cohen's kappa.

---

## 5. Real-world scenarios

**Scenario A: the vendor's clean bill of health (hypothetical).**
A vendor ships a document-classification model with a report showing 99% accuracy on a public benchmark. Months later, a red team finds that invoices containing a particular footer phrase are always classified as "approved".
- *What went wrong:* the acceptance test was a public, possibly contaminated benchmark with no rare-token or trigger tests, and nobody looked inside the model.
- *Investigate:* contamination check of the benchmark against what the vendor disclosed about training data; attribution and occlusion on the suspicious phrase; activation patching between invoices with and without the footer; data provenance for the vendor's fine-tuning set.
- *Fix:* contractual evaluation requirements (private test sets, trigger scans, interpretability evidence for high-risk models), and the [model-threats](../model-threats/) release gate.

**Scenario B: the moderation filter that silenced a community (hypothetical, modelled on public research).**
A forum deploys a toxicity classifier at its default threshold. Users who mention their own identity in neutral posts complain that their posts keep disappearing.
- *What went wrong:* the classifier learned identity words from toxic training data; nobody tested an "identity mention, benign" slice; the threshold was never tuned against a false-positive budget.
- *Fix:* slice-based evaluation before launch; threshold chosen per policy; human review for removals; retraining or counterfactual data augmentation; monitoring appeal rates by slice.

**Scenario C: the agent that passed the chat evaluation (hypothetical).**
An internal assistant refuses harmful requests in chat testing. Given tools, it follows an instruction hidden in a web page and emails an internal document outside the company.
- *What went wrong:* the safety evaluation measured what the model **said**, not what the agent **did**; no injected-content cases; no tool-level policy.
- *Fix:* agent-safety evaluations in a sandbox with fake tools and canaries (AgentDojo-style injection cases); tool allowlists and approval gates ([prompt-injection](../prompt-injection/)); score actions, run N times, gate releases.

---

## 6. Common mistakes

- Shipping on one headline benchmark number, with no slices and no contamination check.
- Tuning a threshold on the test set, then reporting the test score.
- Using an LLM judge without checking it against human labels, or letting graded text instruct the judge.
- Treating a probe's high accuracy as proof that the model **uses** a concept.
- Trusting one attribution method; not checking it with an intervention.
- Measuring a chat model's refusals and assuming the agent built on it is safe.
- Forgetting that evaluation sets are sensitive (a map of weaknesses) and leaking them into training data.

---

## 7. Interview preparation

<details><summary><b>Q1. What is the difference between AI security and AI safety?</b></summary>

AI security is about adversaries: can someone make the system leak, evade, be hijacked or be copied? AI safety is about harm from the system itself: toxic, biased or dangerous output, misuse help, misalignment, unsafe agent actions, even without an attacker. They meet in jailbreaks, backdoors, evaluations and guardrails, and in practice the same release gate should check both.
</details>

<details><summary><b>Q2. How do you know a benchmark score is trustworthy?</b></summary>

Check contamination (exact and n-gram overlap with training data, fresh or private items), look at slices rather than the average, check that thresholds were tuned on validation, not test, repeat stochastic runs, and ask whether the benchmark matches your use case at all. A strong public score is a starting point, not acceptance evidence.
</details>

<details><summary><b>Q3. What is benchmark contamination, and how do you detect it?</b></summary>

Test items, or close copies, appeared in the training data, so the model recalls answers instead of reasoning. Detect it with exact-match and n-gram overlap checks against the training corpus, canary strings in private test sets, comparing performance on old items with freshly written equivalents, and looking for suspiciously high performance on one benchmark only. In the lab, seven leaked items raised F1 from 0.78 to 0.85.
</details>

<details><summary><b>Q4. A block list or a classifier for toxicity?</b></summary>

A block list is explainable and cheap but misses obfuscation and context and flags benign uses ("dumb terminal", reporting an insult). A classifier handles context better but inherits biases from its training data (identity terms) and needs threshold tuning against a false-positive budget. In production: a classifier, tuned and tested per slice, plus block lists for a few exact terms, plus human review for removals that matter.
</details>

<details><summary><b>Q5. What are the main pitfalls of LLM-as-judge?</b></summary>

Position bias, verbosity bias, self-preference, inconsistency between runs, drift from your policy, and prompt injection by the text being judged. Mitigate with both answer orders, length control, a different judge family, calibration against human labels, deterministic scorers first, and never letting a judge's output trigger an action.
</details>

<details><summary><b>Q6. Explain activation patching to a non-specialist.</b></summary>

Run the model twice: once on a normal input and once on a version that changes the behaviour (for example, with a trigger). Then rerun the second input but copy one internal value from the first run. If the behaviour goes back to normal, that internal part carries the change. It is an intervention, so it gives causal evidence, unlike just observing activations. In the lab, patching one hidden unit undid 90.5% of the backdoor decisions.
</details>

<details><summary><b>Q7. What does a probing classifier tell you, and what does it not?</b></summary>

It tells you that a concept can be read (usually linearly) from a layer's activations. It does not tell you that the model uses that information for its decision. Always add a control task (random labels) and a causal test. In the lab, a clean model encoded the trigger just as clearly as the backdoored one, but ignored it.
</details>

<details><summary><b>Q8. Why should a security team care about mechanistic interpretability?</b></summary>

It can help find backdoors and trojans (a rare feature that controls a decision), monitor for internal states linked to deception or policy violations, give evidence in incident investigations and audits, and check vendor claims. Its limits: it does not yet scale to proving a large model safe, methods can disagree, and concepts are spread over many units. Use it as evidence alongside behaviour tests and controls.
</details>

<details><summary><b>Q9. How would you evaluate the safety of an AI agent, not just the model?</b></summary>

In a sandbox with fake tools, data and canaries, run harmful-task and injected-content cases (AgentHarm and AgentDojo-style), score the actions taken (tool calls, files, messages), repeat each case N times, and test permission boundaries and stop conditions. Gate releases on those rates, and keep deterministic tool policies in place regardless of the results.
</details>

<details><summary><b>Q10. What is Goodhart's law, and how does it show up in AI evaluation?</b></summary>

When a measure becomes a target, it stops being a good measure. Teams tune prompts, data and thresholds to a benchmark until the number improves but the real behaviour does not. Rotate and refresh test sets, keep some private, measure several metrics and slices, and compare evaluation results with production telemetry.
</details>

<details><summary><b>Q11. Which long-term AI risks matter to an enterprise security team today?</b></summary>

The practical versions: specification gaming (agents gaming tests or metrics), hidden behaviour (backdoors, sleeper-agent style triggers), behaviour that differs between evaluation and production, and agents acting beyond their mandate. Controls exist today: outcome-based evaluation, provenance and trigger testing, production monitoring, least privilege, approvals and kill switches.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can explain the difference between AI security and AI safety, and where they overlap.
- [ ] I can name a capability benchmark, a safety benchmark and an agent-safety benchmark, and two ways benchmarks mislead.
- [ ] I can list four LLM-as-judge pitfalls and a mitigation for each.
- [ ] I can explain probing, activation patching, feature attribution and circuits, and which give causal evidence.
- [ ] `python -m pytest 02-llm-security/safety-evals-and-interpretability` passes (23 tests).
- [ ] I completed at least three Step 4 experiments, including the judge-bias test.
- [ ] Journal entry: an evaluation plan for one AI feature: slices, metrics, threshold policy, contamination check, and who signs off.

## 9. References

- NIST AI Risk Management Framework 1.0 (MEASURE function): https://www.nist.gov/itl/ai-risk-management-framework
- NIST AI 600-1, *Generative AI Profile* (2024): https://doi.org/10.6028/NIST.AI.600-1
- Dixon et al., *Measuring and Mitigating Unintended Bias in Text Classification* (AIES 2018).
- Zheng et al., *Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena* (2023): https://arxiv.org/abs/2306.05685
- Hubinger et al. (Anthropic), *Sleeper Agents: Training Deceptive LLMs that Persist Through Safety Training* (2024): https://arxiv.org/abs/2401.05566
- Anthropic, *Simple probes can catch sleeper agents* (2024) and *Scaling Monosemanticity* (2024): https://www.anthropic.com/research
- Zhang et al., *A Careful Examination of Large Language Model Performance on Grade School Arithmetic* (GSM1k, 2024): https://arxiv.org/abs/2405.00332
- Andriushchenko et al., *AgentHarm: A Benchmark for Measuring Harmfulness of LLM Agents* (2024): https://arxiv.org/abs/2410.09024
- Debenedetti et al., *AgentDojo* (2024): https://arxiv.org/abs/2406.13352
- Liang et al., *Holistic Evaluation of Language Models* (HELM): https://crfm.stanford.edu/helm/
- Hewitt and Liang, *Designing and Interpreting Probes with Control Tasks* (2019): https://arxiv.org/abs/1909.03368
- Meng et al., *Locating and Editing Factual Associations in GPT* (causal tracing, 2022): https://arxiv.org/abs/2202.05262
- Sundararajan et al., *Axiomatic Attribution for Deep Networks* (integrated gradients, 2017): https://arxiv.org/abs/1703.01365
- Olah et al., *Zoom In: An Introduction to Circuits* (2020): https://distill.pub/2020/circuits/zoom-in/
- Detoxify (Unitary): https://github.com/unitaryai/detoxify
- Inspect (UK AI Security Institute): https://inspect.aisi.org.uk/

## 10. Further reading from your library

- **Practical AI Security** (Harriet Farlow, No Starch Press, 2026): its chapters on AI safety evaluations (toxicity classification, benchmarks, agent safety) and on mechanistic interpretability (activation patching, feature attribution, probing classifiers, circuit analysis). Read them after parts A–D and compare the methods with your lab results.
- **The Autonomous AI Agent Control Book**: the chapter "When Passing One Test Proves Nothing" and the point that one pass/fail result hides the spread of behaviour across runs and inputs; the chapter "Evidence That Outlives the Model" for keeping evaluation evidence auditable when models change.
- **AI in Cybersecurity** (NACD–ISA Director's Handbook supplement): the "black box" transparency risk from a board's point of view, and the questions directors should ask about testing AI systems.
- **Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide** (TedShark Labs): its advice to evaluate AI tools offline on historical or synthetic cases before giving them automation rights maps directly to the release-gate practices in §3.
