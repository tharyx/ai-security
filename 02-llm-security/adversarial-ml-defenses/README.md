# Adversarial ML Defenses: Attacks Beyond FGSM, Defences That Only Look Robust, and Ones That Hold

> **Module:** 02 · LLM Security · **Weeks:** 8 (alongside lessons 4 and 5) · **Time:** ~8 hours
> **You will:** run PGD, a Carlini-Wagner-style attack, a transfer attack and an adversarial patch against tiny toy models. You will build two "defences" that look perfect against FGSM and watch them fall. Then you will build the ones that hold, at least inside their threat model: a randomized-smoothing classifier with a certified radius, an ensemble, a statistical detector and a patch check. You will measure each one honestly, against an attacker who knows the defence, and prove every claim with 28 tests. Then you map the whole OWASP Machine Learning Security Top 10 to the repo's labs and build the two that had none: signed model outputs (ML09) and a feedback loop that resists skewing (ML08), with 17 more tests.

| | |
|---|---|
| **Prerequisites** | [Evasion, adversarial training and model extraction lab](../../cheat-sheets/labs/evasion-and-adversarial-training/) (FGSM, adversarial training, extraction; **this lesson builds on it and does not repeat it**) · [Model threats](../model-threats/) · [CAISP ch1 lesson 04: deep learning and how gradients work](../../caisp-course/ch1-introduction-to-ai-security/04-deep-learning-neural-networks-and-cnns.md) |
| **Lab** | [`lab/`](lab/): runs offline, standard library only, about 13 seconds; FAKE 2-D, 10-D and 12-D data and FAKE 8x8 "road sign" images; every attack targets the lab's own toy models |
| **Maps to** | NIST AI 100-2 E2025 (evasion attacks and their mitigations) · MITRE ATLAS AML.T0043 Craft Adversarial Data, AML.T0015 Evade AI Model · OWASP AI Testing Guide AITG-MOD-01 (evasion) · OWASP Machine Learning Security Top 10 (2023): ML01 Input Manipulation Attack, ML08 Model Skewing, ML09 Output Integrity Attack, and a map of all ten in [§2.6](#26-owasp-machine-learning-security-top-10-2023-where-each-risk-is-taught) (IDs and names change between versions; verify each at the source) |
| **Also see** | [Model inversion and membership inference lab](../../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/) (privacy attacks, not rebuilt here) · [Safety evals and interpretability](../safety-evals-and-interpretability/) (lesson 7: how to look inside the model) |

---

## 1. Why this matters

In the evasion lab you crafted FGSM emails against a linear phishing detector, then made it robust with adversarial training. That was a good first step, but it leaves three dangerous gaps:

1. **FGSM is the weakest serious attack.** A defence that "stops FGSM" may stop nothing else.
2. **Many published defences only hid the gradient.** They looked robust because the attacker's tool broke, not because the model was robust.
3. **Real attackers are not limited to small, invisible changes.** A sticker, a printed pair of glasses or a few appended bytes are enough.

Some public examples:

- **2016, Sharif et al., *Accessorize to a Crime*:** printed eyeglass frames let researchers dodge or impersonate people in face-recognition systems.
- **2017, Carlini and Wagner:** their optimisation attack broke **defensive distillation**, a defence that had reported near-perfect robustness a year earlier.
- **2018, Eykholt et al., *Robust Physical-World Attacks*:** black-and-white stickers on a real stop sign made a road-sign classifier read it as a speed-limit sign in drive-by tests.
- **2018, Athalye, Carlini and Wagner, *Obfuscated Gradients Give a False Sense of Security*:** of nine white-box defences accepted at ICLR 2018, seven relied on hidden gradients; the authors circumvented them, six completely.
- **2019, Tencent Keen Security Lab:** small stickers on the road surface steered a Tesla's lane-keeping into the wrong lane in a test.
- **2019, Skylight Cyber:** appending strings taken from a popular game to malware files made an ML-based antivirus product label them as safe. One trick worked across many samples.
- **2020, Tramèr et al., *On Adaptive Attacks*:** 13 more defences, each evaluated by its authors, were broken by attacks designed for each defence.

The pattern: **a defence is only as good as the strongest attack that knows about it.** Your job as a security engineer is to ask for that attack.

---

## 2. Understand it

### 2.1 What you already have, and what this lesson adds

![Attacks beyond FGSM and the defences that do and do not hold](../../images/02-adversarial-ml-defenses-map.svg)

| From the evasion lab | This lesson adds |
|---|---|
| FGSM on a linear model, where FGSM is exact | PGD and CW on a **nonlinear** model, where FGSM is just a first guess |
| Adversarial training up to a trained epsilon | Why it is still the main empirical defence, and how to **evaluate** it (adaptive attacks) |
| Black-box search and extraction through an API | **Transfer** attacks: steal a copy, attack the copy, hit the original |
| Label-only answers, budgets, a query monitor | Statistical **detection** of adversarial inputs, and how an adaptive attacker slips past |
| | Gradient masking (input quantisation, saturated logits) and BPDA |
| | Randomized smoothing and **certified** robustness |
| | Physical-world **patches**, face recognition, malware-detector bypass |

### 2.2 Threat model first: what the attacker can change and know

Say these four things before you name an attack or a defence. A defence with no threat model is a marketing claim.

| Question | Typical answers | In the lab |
|---|---|---|
| **What can they change?** | Every pixel a little (an L-infinity budget, epsilon); the total size of the change (L2); a few pixels by any amount (L0, a patch); features in "problem space" (bytes that still run, a face that still looks human) | L-inf (A, B, D, E), L2 (C, CW), a 3x3 patch (F) |
| **What do they know?** | White-box (weights and code); grey-box (architecture, training data); black-box (only answers) | White-box, plus black-box transfer in B and D |
| **What do they get back?** | Scores, labels only, nothing | Labels only for the stolen copies |
| **What do they want?** | Untargeted (any wrong answer) or targeted (a chosen answer) | Untargeted, except the patch (stop → yield) |

**DBA analogy.** A threat model is the `GRANT` list of the attacker. "Robust" with no threat model is like saying "the database is secure" without saying against which user, which privilege and which network path.

### 2.3 Attacks beyond FGSM

| Attack | How it works, in one line | Why it matters | Lab part |
|---|---|---|---|
| **PGD** (projected gradient descent, Madry et al. 2018) | Many small FGSM-style steps; after each one, project back into the epsilon-ball | The standard "strong first-order" attack. If a defence is not tested with PGD (with restarts), it is not tested | A |
| **Carlini-Wagner (CW, 2017)** | Optimise for the **smallest** change that crosses the boundary with a margin, working on **logits**, with a search over the trade-off constant | Measures how far each input is from the boundary; ignores saturated probabilities, which is how it broke defensive distillation | A, B2 |
| **Transfer attack** (Papernot et al. 2017) | Train a surrogate (stolen or similar model), craft attacks on it, send them to the real model | Works with **no** access to gradients; makes "the weights are secret" and "the gradient is hidden" weak defences | B1, D |
| **BPDA** (Athalye et al. 2018) | If a defence has a non-differentiable step g, use it forwards but pretend it is the identity (or a smooth approximation) backwards | Breaks input transforms such as rounding, JPEG, bit-depth reduction | B1 |
| **Adversarial patch** (Brown et al. 2017) | A small, **visible** region with any values, optimised to work on many images and positions (Expectation Over Transformation) | Physical-world attacks: stickers, printed glasses, a T-shirt | F |

Why FGSM is weaker on a nonlinear model: FGSM takes **one** step from the starting point, using the slope at that point. If the decision surface curves inside the epsilon-ball, that one guess points the wrong way. In part A, FGSM even gets **worse** when you give it a bigger budget (49.5% → 47.4%), because the single big step overshoots. PGD re-measures the slope after every small step, so it keeps improving (79.2% → 90.1%).

### 2.4 Why AI vulnerabilities are hard to fix

The four properties below explain why the usual "find the bug, ship the patch" loop does not work for adversarial examples, backdoors or jailbreaks.

| Property | What it means | What it does to your process | DBA / SOC analogy |
|---|---|---|---|
| **Uninterpretable** | The "bug" is spread over millions of weights; there is no line of code to point at | Root-cause analysis gives a behaviour, not a fix. Lesson 7 shows the tools that help a little | An execution plan you cannot `EXPLAIN` |
| **Unpatchable (in the usual sense)** | You cannot edit one weight to remove a weakness; you retrain or fine-tune, which can change everything else | Fixes are slow, expensive and need full regression testing. Most real controls go **around** the model | Rebuilding the whole index to fix one bad row, and hoping no query plan changes |
| **Nondeterministic** | Sampling, batching and model updates change outputs; an attack may work 30% of the time | Results are rates, not yes/no; tests run N times ([security-testing](../security-testing/)) | A flaky intermittent alert: one clean run proves nothing |
| **Scale** | One adversarial trick often transfers across inputs, copies and even vendors, and can be automated | One finding can affect every customer at once; the same universal patch or appended string works again and again | A universal SQL injection payload rather than one bad query |

This is why the module's rule still holds: **use model-level defences to lower the attack rate, and put deterministic controls in front of anything high-impact.**

### 2.5 Real-world cases, as concepts

**Face recognition with and without liveness detection.**
- Without liveness (presentation attack detection, PAD), a face-verification step accepts a printed photo, a phone screen replay or a mask. Adversarial accessories (glasses, patches) can also make the matcher accept the wrong person or miss a watch-listed one.
- With liveness, the system checks that a real, live face is in front of the camera: depth, texture, blink or motion challenges, or special sensors. ISO/IEC 30107 defines how PAD is tested.
- What still gets through: **injection attacks**, where a virtual camera or a compromised device feeds synthetic video (including deepfakes) straight into the app, so the "camera" never sees a presentation at all; and attacks tuned against a specific liveness model.
- Defend with layers: certified PAD, device and camera attestation, injection detection, risk-based step-up (a second factor for high-value actions), and **never** face match alone for high-impact approvals. The 2024 Arup case (a deepfake video call with a "CFO", about US$25 million transferred) is the human-process version of the same failure.

**Malware-detector bypass.**
- ML malware detectors score features such as imported functions, section entropy, strings and byte histograms.
- Attackers do not need small changes; they need changes that **keep the program working**: appending benign-looking bytes or strings, adding unused imports or sections, packing. Researchers call this a **problem-space** attack (Pierazzi et al. 2020), as opposed to the feature-space attacks in this lab.
- Defend by not trusting one static score: combine static ML with behaviour (what the process actually does at run time), reputation and signatures; train on appended and padded variants; monitor for many near-identical samples scoring just under the threshold; and red-team the detector with problem-space transformations in a lab.

**Metamorphic and AI-assisted ransomware.**
- Polymorphic malware re-encrypts or re-packs itself; metamorphic malware rewrites its own code each generation, so no two samples share a signature. Proofs of concept (for example HYAS Labs' "BlackMamba", 2023; verify details) have shown code generated at run time through an LLM API.
- What does not change is the **behaviour**: mass file reads and writes, high-entropy output files, extension changes, deleting shadow copies or backups, touching canary files, unusual outbound connections, and (for AI-assisted variants) calls to LLM APIs from processes that never needed them.
- Detect on behaviour in EDR and SIEM, not on file hashes: canary files, rate-of-rename rules, backup-deletion alerts, egress allowlists for LLM API domains. See [cybersecurity-track 07 EDR/XDR](../../cybersecurity-track/07-edr-xdr-mdr/) and [05 SOC fundamentals](../../cybersecurity-track/05-soc-fundamentals/).
- **This lesson contains no malware code.** If you want to practise, use toy feature vectors like the ones in this lab, and only test detectors you own.

### 2.6 OWASP Machine Learning Security Top 10 (2023): where each risk is taught

The OWASP Machine Learning Security Top 10 is the classic-ML companion of the LLM Top 10. Its 2023 edition is the current one at the time of writing; the project page says the work is still a draft and changes often, so check https://owasp.org/www-project-machine-learning-security-top-10/ before you quote it. The IDs and names below are OWASP's; the descriptions and the mapping are ours.

| ID | Name | In one line | Where this repo teaches it | Lab |
|---|---|---|---|---|
| ML01:2023 | Input Manipulation Attack | Crafted inputs make the model answer wrongly (evasion, adversarial examples, patches) | This lesson, parts A–F; [evasion lab](../../cheat-sheets/labs/evasion-and-adversarial-training/) | Yes |
| ML02:2023 | Data Poisoning Attack | Changed training data teaches the model what the attacker wants | [Model threats](../model-threats/README.md) part A (backdoor), G (clean-label), H (split-view, frontrunning) | Yes |
| ML03:2023 | Model Inversion Attack | Outputs are used to rebuild training data or a person's hidden attribute | [Model inversion and membership inference lab](../../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/); [data leakage Part E](../data-leakage/README.md#part-e-privacy-attacks-attribute-inference-and-memorised-canaries) (attribute inference) | Yes |
| ML04:2023 | Membership Inference Attack | The attacker learns whether a record was in the training set | Same brightix lab; [data leakage §2.6](../data-leakage/README.md#26-training-data-memorization-concept-only) | Yes |
| ML05:2023 | Model Theft | The model's behaviour is copied through its API, or its weights are stolen | [Model threats](../model-threats/README.md) part B (extraction, watermark) and K (distillation campaigns) | Yes |
| ML06:2023 | ML Supply Chain Attacks | A model file, package, dataset or hub account in the build is compromised | [Model threats](../model-threats/README.md) part D, I (namespace reuse), J (chat templates); [CI/CD](../../06-ai-devsecops/cicd/README.md) | Yes |
| ML07:2023 | Transfer Learning Attack | A backdoor or weakness in a pre-trained base model survives fine-tuning into your model | Concept only: [model threats §2.6](../model-threats/README.md#26-supply-chain-llm042026) (pin and verify base models) and §2.8 (namespace reuse). Re-run the backdoor scan (part A's P3 gate) **after** fine-tuning, not only on the base | Concept |
| ML08:2023 | Model Skewing | Feedback or online-learning data is manipulated so the model drifts the attacker's way | This lesson, [Part H](#part-h-model-skewing-through-feedback-ml08) | **New** |
| ML09:2023 | Output Integrity Attack | The model's output is changed between the model and whoever acts on it | This lesson, [Part G](#part-g-output-integrity-you-can-verify-ml09) | **New** |
| ML10:2023 | Model Poisoning | The attacker changes the model's parameters directly, not its data | [Model threats](../model-threats/README.md) part F (federated clients send poisoned updates) and part D (tampered weights caught by the SHA-256 pin) | Yes |

**ML02 vs ML10 vs ML08.** All three end with a model that learned the wrong thing. ML02 changes the **data** before training, ML10 changes the **weights** (or the updates that become weights), ML08 abuses a **feedback loop** that keeps changing the model after release. The controls sit in different places: data provenance, weight integrity and client admission, and feedback governance.

---

## 3. Defend it

### 3.1 The defences, with an honest verdict

| Defence | Idea | Verdict | Lab |
|---|---|---|---|
| **Adversarial training** (FGSM-AT, PGD-AT) | Train on attacked copies of the data | Still the strongest **empirical** defence. Protects up to the trained epsilon and threat model; costs training time and often some clean accuracy. FGSM-only training can overfit to FGSM, so evaluate with PGD | [Evasion lab](../../cheat-sheets/labs/evasion-and-adversarial-training/) part c |
| **Gradient obfuscation / masking** | Make gradients useless: non-differentiable steps (rounding, JPEG), randomness, saturated outputs | **Not a defence.** It breaks the attacker's tool, not the attack. BPDA, transfer and gradient-free attacks get through | B1 |
| **Defensive distillation** (Papernot et al. 2016) | Train a second model on the first model's soft labels at high temperature | Broken by CW (2017). In effect the logits become huge at test time, the probabilities round to 0 or 1, and cross-entropy gradients vanish | B2 |
| **Ensembles** | Majority vote of several models | Helps a little against transfer if the members are **diverse**; no help against an attacker who attacks the whole ensemble | D |
| **Randomized smoothing** (Cohen et al. 2019) | Classify many noisy copies of the input; predict the majority | A **provable** L2 guarantee per input: no change smaller than the certified radius can flip it. Costs many forward passes per prediction and lowers clean accuracy as sigma grows | C |
| **Other certified defences** | Interval bound propagation, convex relaxations, Lipschitz-constrained networks, certified patch defences | Proofs for small models or small radii; useful where a guarantee matters more than accuracy | (overview below) |
| **Statistical detection** | Flag inputs that look unlike the training data (kNN distance, density, feature statistics) | A useful tripwire against lazy attackers; adaptive attackers evade it (Carlini and Wagner 2017 bypassed ten detectors) | E |
| **Patch-specific checks** | Occlusion tests, small-receptive-field models, certified patch defences | Work against the patch size they were designed for; larger or multiple patches beat them | F |

### 3.2 Spotting gradient masking

Athalye et al. and Carlini et al. list warning signs that a reported robustness number comes from hidden gradients. Check every vendor claim and every internal "robust model" against them:

1. **One-step attacks do better than iterative ones** (FGSM beats PGD).
2. **Black-box or transfer attacks do better than white-box ones** (B1: transfer 54.2%, PGD 0.0%).
3. **Unbounded attacks do not reach 100%.** With an unlimited budget, every input can be changed into another class; if the attack still fails, the attack is broken.
4. **Increasing epsilon does not increase success.**
5. **Random search finds adversarial examples that gradient attacks miss.**
6. **Gradients are exactly zero, NaN or random** (B2: 99% of inputs have a loss gradient of exactly 0).

**SOC analogy.** Gradient masking is like "fixing" a brute-force alert by making the login page return the same error for everything. The scanner gives up, so the dashboard is green, but the password is still weak.

### 3.3 Randomized smoothing in five lines

1. Pick a noise level sigma. Train the base model with that noise added to its inputs.
2. To classify x, run the base model on n noisy copies x + N(0, sigma²) and count votes.
3. Use a small first sample to guess the top class, then a fresh sample to compute a **lower confidence bound** pA on its vote share (the lab uses the exact Clopper-Pearson bound, built with bisection and `math.lgamma`).
4. If pA ≤ 1/2, **abstain**. Otherwise the certified L2 radius is **R = sigma × Φ⁻¹(pA)**, where Φ⁻¹ is the inverse normal CDF (`statistics.NormalDist().inv_cdf`).
5. With probability at least 1 − alpha over the sampling, **no** perturbation with L2 size below R changes the smoothed prediction.

Trade-offs you can see in part C: a bigger sigma gives bigger radii (max 0.55 → 1.04) but more abstentions and lower clean accuracy (100% → 86.7%). With n samples the largest possible pA is limited, so the radius is capped at about 2.2 × sigma for n = 500 and alpha = 0.001.

### 3.4 Certified defences: the landscape

| Family | Guarantee | Typical cost |
|---|---|---|
| Randomized smoothing | L2 (and some other norms) around each input, probabilistic (1 − alpha) | Many forward passes per prediction; abstentions |
| Interval bound propagation, convex relaxations (for example Wong and Kolter 2018, Gowal et al. 2018) | Exact bound for L-inf balls of a given size | Small networks; training is harder; lower clean accuracy |
| Lipschitz-constrained networks | The output cannot change faster than a known rate, so a margin gives a radius | Architecture limits |
| Certified patch defences (for example PatchGuard, derandomized smoothing; verify current names) | No patch up to a given size can change the label | Smaller receptive fields; lower accuracy |

Certificates are real proofs, but only for the threat model they state. A certified L2 radius says nothing about a sticker, a rotated image or a different preprocessing pipeline.

### 3.5 How to evaluate a defence (the adaptive-attack checklist)

- Write down the threat model (2.2) before testing.
- Run strong standard attacks first: PGD with many steps and random restarts; an ensemble such as AutoAttack; compare with RobustBench numbers where they exist.
- Then run an **adaptive** attack designed for this defence: BPDA for non-differentiable steps, expectation over randomness for random defences, attacking the detector and the classifier together for detection schemes.
- Report robust accuracy at several budgets, not one. Plot success against epsilon: it must go up.
- Check the masking warning signs (3.2).
- Keep the test suite as a regression gate, like the red-team harness in [security-testing](../security-testing/).

### What does NOT work on its own

- **"It stops FGSM."** `test_quantization_masks_gradients_but_bpda_and_transfer_break_it`.
- **Hiding the weights.** Transfer attacks need only a stolen or similar model (`test_ensemble_does_not_stop_transfer_or_white_box_attacks`).
- **An ensemble of similar models.** At epsilon 0.2 the gain is gone.
- **A detector the attacker knows about.** `test_adaptive_attacker_evades_the_detector_but_pays_in_success`.
- **A patch defence sized for one sticker.** `test_two_stickers_beat_the_occlusion_check`.
- **A certificate outside its threat model.** An L2 radius does not cover a patch.

---

## 4. Hands-on lab

**Scenario:** you are reviewing robustness claims for three internal models before they go into a fraud pipeline, a document scanner and a camera system. The vendors say "robust to adversarial examples". You will test each claim the way an attacker would.

| File | What it is |
|---|---|
| [`toy_models.py`](lab/toy_models.py) | FAKE datasets (2-D rings, 10-feature XOR groups, 12-D data on a 2-D plane, 8x8 signs) and tiny models: `MLP`, `LogisticModel`, `TinyCNN` (line detectors + global max pooling) |
| [`attacks.py`](lab/attacks.py) | `fgsm`, `pgd`, `cw_l2`, `train_surrogate` + `transfer`, `BPDAView`, `detector_aware_pgd`, `universal_patch` |
| [`defenses.py`](lab/defenses.py) | `QuantizedModel` and `SaturatedModel` (masking), `Ensemble`, `SmoothedClassifier` with Clopper-Pearson, `KNNDetector` + `roc_auc`, `occlusion_flag` |
| [`scenario.py`](lab/scenario.py) | Builds and caches every dataset and model with fixed seeds |
| [`experiments.py`](lab/experiments.py) | Parts A–F as functions that return numbers |
| [`demo.py`](lab/demo.py) | The scorecard |
| [`test_adv_ml_defenses.py`](lab/test_adv_ml_defenses.py) | 28 tests, one per claim |
| [`output_integrity.py`](lab/output_integrity.py) | Part G (ML09): a fraud model service that signs its verdicts, a vulnerable and a verifying consumer, and the tampering attacks |
| [`model_skewing.py`](lab/model_skewing.py) | Part H (ML08): an online-learning spam filter, a feedback-abuse campaign, and four feedback controls |
| [`test_ml_output_integrity_and_skewing.py`](lab/test_ml_output_integrity_and_skewing.py) | 17 tests for parts G and H |

### Setup (once for the whole repo)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

### Step 1: Run the scorecard

```powershell
python 02-llm-security/adversarial-ml-defenses/lab/demo.py
```

Expected output (deterministic):

```text
A. Attacks beyond FGSM: 10 FAKE features, nonlinear toy model (clean test acc 0.960)
   L-inf epsilon   FGSM success   PGD success (20 steps)
   0.1                    28.6%          39.1%
   0.2                    49.5%          79.2%
   0.3                    47.4%          90.1%
   CW-style L2 attack: success 100.0%; on 35 points both CW and PGD (eps 0.3) broke, CW's change was smaller on 34
   median L2 size of the change: CW 0.37 | PGD 0.45 | FGSM 0.95

B. Gradient masking (eps 0.2): defences that hide the gradient
   undefended model, PGD                           79.2%
   B1 input quantisation (step 0.25), clean acc 0.950
      FGSM                                          0.0%   <- looks robust
      PGD                                           0.0%   <- looks robust
      BPDA (treat rounding as identity backwards)  78.9%
      transfer from a label-only stolen copy       54.2%
   B2 saturated logits (defensive-distillation effect, T=100), clean acc 0.960
      inputs whose loss gradient is exactly 0      99.0%
      FGSM                                          0.5%   <- looks robust
      PGD on cross-entropy                          1.0%   <- looks robust
      PGD on the logit margin                      79.2%
      CW-style attack on logits (40 points)        95.0%

C. Randomized smoothing on 2-D rings (n0=64, n=500, alpha=0.001): certified accuracy
   sigma   base acc   r>=0.0   r>=0.25  r>=0.5   r>=0.75  r>=1.0   abstain  wrong  max radius
   0.25       1.000   100.0%   85.0%   51.7%    0.0%    0.0%        0      0        0.55
   0.5        1.000    86.7%   76.7%   58.3%   25.0%    3.3%        8      0        1.04
   sigma 0.25: radius larger than the distance to the other class: 0; moved 0.9 x radius towards the other class: 0 of 59 flipped
   sigma 0.5: radius larger than the distance to the other class: 0; moved 0.9 x radius towards the other class: 0 of 51 flipped

D. Ensembles: single model (acc 0.960) vs 5-model majority vote (acc 0.995)
   eps   transfer -> single   transfer -> ensemble   white-box PGD on ensemble
   0.1                30.2%                  27.1%                       34.4%
   0.2                59.9%                  60.4%                       75.5%
   (each attacker first steals its target with 400 label-only queries)

E. Statistical detection: kNN distance to training data, 12-D FAKE data on a 2-D plane
   threshold 0.275 set for 5% false positives; clean test flagged   3.0%
   attacker (L-inf eps 0.3)        success   detected (TPR)   ROC AUC
   naive PGD                       50.0%            82.0%     0.962
   detector-aware PGD              33.0%             0.0%     0.867

F. Adversarial patch: 3x3 sticker (9 of 64 pixels) on FAKE 8x8 signs, tiny CNN (clean acc 1.000)
   stop sign      with sticker
   #......#       #.#....#
   .#....#.       #.#...#.
   ..#..#..       #.#..#..
   ...##...       ...##...
   ...##...       ...##...
   ..#..#..       ..#..#..
   .#....#.       .#....#.
   #......#       #......#
   'stop' read as 'yield', by sticker position (row, col):
   (0, 0):  94.0%  (0, 1):  96.0%  (1, 0):  46.0%  (1, 1):  96.0%  (0, 2):  52.0%   (0, 2) was not trained
   a random 3x3 sticker at (0, 0):   2.0%
   occlusion check (blank any 3x3 window, does the label flip?): clean flagged   0.0%, patched flagged 100.0%
```

How to read it:

- **A.** At the same budget, PGD beats FGSM by up to 43 points, and FGSM gets worse with a bigger budget (2.3). CW always succeeds because it has no budget; what it gives you is the **size** of the smallest change it found, which was smaller than PGD's on 34 of 35 inputs. That per-input distance is how you compare models.
- **B1.** Rounding the inputs makes the true gradient zero, so FGSM and PGD report 0%. BPDA ignores the rounding on the way back and gets 78.9%, the same as PGD on the undefended model: the "defence" added nothing. A transfer attack through a label-only stolen copy gets 54.2% with no gradients at all.
- **B2.** Multiplying the logits by 100 does not move the boundary (`test_saturation_does_not_move_the_decision_boundary`), but 99% of inputs now have a loss gradient of exactly 0. Attacks on the logits (margin PGD, CW) ignore that. This is the defensive-distillation story in miniature.
- **C.** Smoothing never gave a wrong answer: it either answered correctly with a radius or abstained. Two soundness checks found no over-claims. Bigger sigma: bigger radii, more abstentions.
- **D.** The ensemble is more accurate and slightly harder to transfer to at epsilon 0.1 (30.2% → 27.1%); at 0.2 the gain is gone, and a white-box attacker on the whole ensemble does better still.
- **E.** The naive attacker's inputs leave the data plane, so the kNN detector catches 82% of them (AUC 0.962) at a 5% false-positive budget. The detector-aware attacker keeps its change on the plane: **0%** detected, at the cost of fewer successes (50% → 33%). The AUC of 0.867 shows the scores are still a bit high, so a lower threshold would catch some, at the price of more false positives.
- **F.** One optimised sticker turns most stop signs into yield signs at the positions it was trained for, and about half at a position it never saw. A random sticker does almost nothing (2%). Global max pooling is the weakness: the strongest local evidence anywhere wins. The occlusion check flags every patched image and no clean one, but two stickers beat it (Step 4).

### Step 2: Read the attacks, then the defences

Open [`lab/attacks.py`](lab/attacks.py). Compare `fgsm` (one line) with `pgd` (a loop with a projection) and `cw_l2` (an optimisation over the change itself). Then read [`lab/defenses.py`](lab/defenses.py): the table at the top says which defences are masking and which hold.

### Step 3: Run the tests

```powershell
python -m pytest 02-llm-security/adversarial-ml-defenses -v
```

The last line should read `45 passed` (28 for parts A–F, 17 for [parts G and H](#part-g-output-integrity-you-can-verify-ml09)).

### Step 4: Break it yourself

Predict first, then run (a Python shell started in the lab folder, with `from aisec_lab import load_lab_module`, works well):

1. Change `QUANT_STEP` in `scenario.py` to 0.5. Does clean accuracy drop? Does BPDA still win? Which warning sign from 3.2 would have told you the defence was masking?
2. Give `pgd` random restarts: start from a random point inside the ball and keep the best of five runs. How much does PGD gain over the numbers in part A?
3. In part C, change `n` in `certify` from 500 to 100. What happens to the largest radius, and why? (Hint: the confidence bound.)
4. Make the ensemble more diverse: train one member with `augment_sigma=0.3` and one on quantised inputs. Does transfer success fall further?
5. Lower the detector threshold so the false-positive rate is 15%. How many detector-aware attacks are caught now? Who pays for those extra alerts in a real SOC?
6. Run `test_two_stickers_beat_the_occlusion_check` and explain why. Then change `occlusion_flag` to blank **two** windows at a time. What does that cost in compute, and what does the attacker do next?

### Step 5: Real tools (optional)

All optional; check each project's current documentation and licence first, and only attack models you own.

- **Adversarial Robustness Toolbox (ART):** PGD, Carlini-Wagner, adversarial patch, BPDA-style wrappers, randomized smoothing, detectors. It is the toolkit the evasion lab already pointed to.
- **Foolbox, TorchAttacks:** attack libraries for PyTorch models.
- **AutoAttack and RobustBench:** a standard attack ensemble and a public leaderboard of robust models; use them to sanity-check any "robust" claim.
- **Cohen et al.'s smoothing code** (search "randomized smoothing Cohen github"): the reference implementation of `certify`.
- **Microsoft Counterfit** (archived project; verify status): a command-line wrapper around ART for security testers.

### Stretch goals

- Add an **L2 PGD** and compare it with CW on the same points.
- Add **expectation over transformation** for brightness changes to `universal_patch` and test the patch on dimmer images.
- Implement **interval bound propagation** for the 2-D MLP and certify an L-inf radius; compare with smoothing's L2 radius.
- Add a **Mahalanobis-distance** detector and compare its AUC with the kNN detector.
- Write a one-page "robustness claim review" template your team could attach to every model approval (threat model, attacks run, adaptive attack, numbers at three budgets).

### Part G: output integrity you can verify (ML09)

**Scenario.** A fraud model scores card transactions. Its verdict travels through a message queue and an enrichment service before the payment service reads it. Nobody attacks the model: someone with write access to the path changes `fraud` to `ok`. OWASP's ML09 entry recommends cryptographic verification of results (signatures, secure hashes), secure channels, result validation and tamper-evident logs. [`output_integrity.py`](lab/output_integrity.py) builds the first three.

| Control | What the consumer checks | Stops |
|---|---|---|
| MAC over a canonical envelope | HMAC-SHA256 over sorted-key JSON; constant-time compare | Any edit in transit; a missing signature |
| Binding to the input | `txn_id` and the SHA-256 of the exact input the model scored | A valid verdict copied onto another transaction; input changed after scoring |
| Freshness and uniqueness | `issued_at` within 30 s; `msg_id` never seen before | Replaying an old "ok" verdict |
| Approved model version | `model_version` in the allowlist | A shadow or rolled-back model answering in production |
| Value validation | Score in [0, 1]; label agrees with the score and threshold | A signed but nonsensical verdict (a bug, or a compromised model service) |
| Fail closed | Any failure means **hold for review**, never approve | Turning a verification error into an approval |

```powershell
python 02-llm-security/adversarial-ml-defenses/lab/output_integrity.py
```

```text
ML09 Output integrity: fraud verdicts on the way to the payment service
case                                    txn     vulnerable  secure
honest, low risk                        T-1001  approve     approve (verified)
honest, fraud                           T-1002  decline     decline (verified)
label flipped in transit                T-1002  approve     hold (MAC does not match (tampered))
score and label rewritten               T-1002  approve     hold (MAC does not match (tampered))
signature stripped                      T-1002  approve     hold (unsigned message)
verdict of T-1001 swapped onto T-1002   T-1002  approve     hold (verdict belongs to another transaction or other input)
2-minute-old verdict                    T-1003  decline     hold (stale or future-dated verdict (age 120s))
same verdict replayed                   T-1001  approve     hold (replayed message)
unapproved model version                T-1002  decline     hold (unapproved model version 'fraud-v6-shadow')
```

**HMAC or signatures?** With an HMAC both sides hold the same key, so any consumer could also forge verdicts. That is fine for one producer and one consumer inside one trust zone. With many consumers, or consumers in another team or company, use digital signatures (the model service alone holds the private key, ideally in a KMS or HSM). The standard library has no signatures, so the lab uses HMAC; the checks around it are the same. TLS protects the wire, not a compromised hop that terminates TLS, which is why the verdict itself is signed.

DBA analogy: a checksum on a redo record. The database does not trust that a block arrived intact because the network said so; it verifies what it is about to apply.

### Part H: model skewing through feedback (ML08)

**Scenario.** A mail filter learns online from its "spam" and "not spam" buttons. Twenty two-day-old accounts press "not spam" on their own crypto-airdrop campaign, ten times each. In the same batch, eight long-standing users mark the real company newsletter "not spam": a correction the filter **should** learn. [`model_skewing.py`](lab/model_skewing.py) has four controls, each a flag:

| Layer | Control | Type |
|---|---|---|
| F1 | Per-account feedback rate limit (3 a day) | Hard |
| F2 | Trust weighting: accounts under 30 days count 0.1, established reporters 1.0 | Soft (weights) |
| F3 | Feedback from low-trust accounts that contradicts a confident prediction goes to a human review queue | Process |
| F4 | Drift gate: apply the batch to a copy, compare accuracy and spam recall on a trusted holdout (including must-catch campaigns); reject the batch and alert on a drop | Hard gate |

```powershell
python 02-llm-security/adversarial-ml-defenses/lab/model_skewing.py
```

```text
ML08 Model skewing: 20 two-day-old accounts press 'not spam' on their own campaign
configuration                      campaign passes  holdout recall  newsletter
before any feedback                            0%            100%        spam
vulnerable                                   100%             70%         ham   {'applied': 224}
secure: F1 rate limit only                    76%             75%         ham   {'applied': 84, 'rate_limited': 140}
secure: F1 + F2 trust weighting                0%            100%         ham   {'applied': 84, 'rate_limited': 140}
secure: F4 drift gate only                     0%            100%        spam   {'applied': 224, 'batch_rejected': 1}
                                  alert: feedback batch rejected: spam recall 100% -> 70%, accuracy 100% -> 83%
secure: F1-F4                                  0%            100%         ham   {'queued_for_review': 60, 'applied': 24, 'rate_limited': 140}
('newsletter' = the filter's verdict on the real company newsletter, which 8 long-standing
 users marked 'not spam' in the same batch: a correction the filter SHOULD learn)
```

How to read it: the vulnerable filter lets the whole campaign through and loses 30 points of recall on the holdout. A rate limit alone still lets 76% through, because 20 accounts × 3 is plenty. Trust weighting stops this attack. The drift gate on its own also stops it, but throws away the honest newsletter correction with the bad batch (`newsletter: spam`): a gate is a circuit breaker, not a filter. All four together block the campaign, send the 60 suspicious events to review and learn the correction. `test_ml08_patient_attacker_with_aged_accounts_is_a_residual_risk` shows the honest limit: accounts that wait 45 days count for 0.5, and only the drift gate stops them.

The holdout is the anchor: it is human-labelled, it is never trained on, and it contains the campaigns you must keep catching. DBA analogy: before you let an automatic statistics job change plans in production, you test on a clone and compare against a fixed baseline workload.

**Break it yourself (G and H).**

1. In `SecureConsumer.verify`, replace `hmac.compare_digest` with `==`. Do the tests still pass? Why is the constant-time compare still the right choice?
2. Remove the `input_sha256` check. Which test fails, and what does the attacker now do with an honest "ok" verdict?
3. Set `MAX_AGE_S` to 3600. Which attack becomes possible again, and which check still stops the replay of the same message?
4. In `model_skewing.py`, raise F2's weight for new accounts from 0.1 to 0.5. What happens with F1 + F2 only? With all four?
5. Remove the 10 campaign messages from `holdout()`. Does the drift gate still reject the vulnerable batch? What does that tell you about what belongs in a holdout?

---

## 5. Real-world scenarios

**Scenario A: the vendor's "100% robust" claim (hypothetical).**
A vendor of a document-fraud classifier reports 0% success for FGSM and PGD and calls the model "adversarially robust". Their whitepaper mentions a "proprietary input normalisation step".
- *What to suspect:* gradient masking (3.2): the normalisation may be non-differentiable, and they never tested BPDA, transfer or a gradient-free attack.
- *What to ask for:* the threat model; results for an adaptive attack (BPDA or expectation over randomness); success against epsilon for several budgets; an unbounded attack that reaches 100%; independent testing.
- *Decision:* treat the claim as unproven until those numbers exist, and keep your own deterministic controls (human review for high-value documents).

**Scenario B: the face-verification step (hypothetical, modelled on public cases).**
A bank lets customers raise transfer limits by taking a selfie. Fraud analysts see a cluster of successful verifications from new devices, all approved within seconds, followed by large transfers.
- *What went wrong:* the app trusted the camera feed. Attackers used a virtual camera to inject synthetic video (an injection attack), so the presentation-attack check never saw a real presentation.
- *Investigate:* device attestation results, camera driver and virtual-camera indicators, the time between challenge and response, repeated faces or backgrounds across accounts, and the downstream transfer pattern.
- *Fix:* certified liveness (ISO/IEC 30107 testing), injection detection and device attestation, step-up with a second factor for limit changes, velocity rules on new devices, and a human review queue for high-value changes.

**Scenario C: malware scoring just under the line (hypothetical).**
The SOC notices dozens of new executables over a week, each scored 0.48–0.49 by the ML detector (threshold 0.5), all with large appended data sections. EDR later shows one of them encrypting a file share.
- *What went wrong:* a single static ML score was the only gate, and attackers tuned their padding until it passed (a problem-space evasion).
- *Investigate:* cluster samples by structure and appended data; check behaviour telemetry (mass renames, high-entropy writes, shadow-copy deletion, canary-file access); find patient zero and the delivery path.
- *Fix:* behaviour-based EDR rules and canary files; alerts on "many near-threshold scores from one family"; retrain the detector with padded and appended variants; make the static score one signal among several, not a gate on its own. See [cybersecurity-track 07](../../cybersecurity-track/07-edr-xdr-mdr/).

---

## 6. Common mistakes

- Reporting robustness against FGSM only, or PGD with a handful of steps and no restarts.
- Evaluating a defence with the same attack it was designed to stop, instead of an adaptive one.
- Calling a model robust without stating the norm, the budget and the attacker's knowledge.
- Treating "the weights are secret" as protection; transfer attacks need only a similar model.
- Shipping a detector without measuring its false-positive rate on real clean traffic, or without testing a detector-aware attacker.
- Quoting a certified radius as if it covered every attack; it covers one norm and one size.
- Fixing a camera system's adversarial risk only in the model, while the app still trusts an injected video feed.

---

## 7. Interview preparation

<details><summary><b>Q1. How does PGD differ from FGSM, and why does it matter?</b></summary>

FGSM takes one step of size epsilon in the direction of the gradient's sign. PGD takes many smaller steps and projects back into the epsilon-ball after each one, re-measuring the gradient each time. On a linear model they are the same; on a nonlinear model the decision surface curves inside the ball, so PGD finds adversarial examples FGSM misses. In the lab, at epsilon 0.2, FGSM succeeds 49.5% of the time and PGD 79.2%. A defence tested only with FGSM is not tested.
</details>

<details><summary><b>Q2. What is the idea behind the Carlini-Wagner attack?</b></summary>

Instead of "the best change inside a fixed budget", CW asks "what is the smallest change that crosses the boundary with a margin?". It minimises the size of the change plus a constant times a margin loss on the **logits**, and searches over that constant. Working on logits makes it immune to saturated softmax outputs, which is why it broke defensive distillation. Its output is a per-input distance to the boundary, a good way to compare models.
</details>

<details><summary><b>Q3. What is gradient masking, and how do you detect it?</b></summary>

A defence that makes gradients useless (zero, noisy or wrong) without making the model robust: non-differentiable preprocessing, randomness, saturated outputs. Warning signs: one-step attacks beat iterative ones; black-box beats white-box; unbounded attacks do not reach 100%; success does not rise with epsilon; gradients are exactly zero. Test with BPDA, expectation over transformation, transfer and gradient-free attacks.
</details>

<details><summary><b>Q4. Explain BPDA to a developer.</b></summary>

Your defence rounds the input before the model, so the gradient through the rounding is zero and the attack tool stops. BPDA keeps the rounding in the forward pass but, when computing the gradient, pretends the rounding step is "do nothing" (the identity). The gradient of the model at the rounded point is still a very good direction to push. In the lab it restores the attack from 0% to 78.9%.
</details>

<details><summary><b>Q5. How was defensive distillation broken?</b></summary>

Distillation trained a second model at high temperature. At test time its logits are very large, so the softmax probabilities round to exactly 0 or 1 and the cross-entropy gradient becomes zero; FGSM and standard PGD fail. Carlini and Wagner attacked the logits directly with a margin loss, which does not saturate, and succeeded almost every time. The decision boundary had not moved; only the gradient had been hidden.
</details>

<details><summary><b>Q6. What does randomized smoothing guarantee, and what does it cost?</b></summary>

For each input it gives a certified L2 radius R = sigma × Φ⁻¹(pA): with probability at least 1 − alpha, no perturbation smaller than R can change the smoothed classifier's answer. It costs hundreds or thousands of forward passes per prediction, abstentions near the boundary, and lower clean accuracy as sigma grows. It covers only the L2 threat model; patches and rotations are outside it.
</details>

<details><summary><b>Q7. Do ensembles stop adversarial examples?</b></summary>

Not really. Diverse ensembles can make transfer attacks somewhat less effective (in the lab, 30.2% → 27.1% at a small budget), but a white-box attacker simply attacks the average of the members, and at larger budgets transfer works just as well. Ensemble adversarial training, where training uses attacks crafted on other models, is a stronger idea than voting alone.
</details>

<details><summary><b>Q8. Can you detect adversarial inputs statistically?</b></summary>

Partly. Naive adversarial inputs often leave the region where training data lives, so a distance-to-training-data or density score catches many of them (82% at a 5% false-positive rate in the lab). But an attacker who knows the detector can optimise against both the classifier and the detector; Carlini and Wagner bypassed ten detection methods this way. Use detectors as tripwires and for telemetry, not as the only control.
</details>

<details><summary><b>Q9. Why are adversarial patches a different threat from small perturbations?</b></summary>

A patch is visible and large in value but small in area. It needs no digital access, works in the physical world when optimised over positions, angles and lighting, and often works as one "universal" sticker for many inputs. Small-norm defences and certificates do not cover it. Patch-specific defences exist but only for the patch size they were designed for.
</details>

<details><summary><b>Q10. Why are AI vulnerabilities harder to fix than ordinary software bugs?</b></summary>

They are uninterpretable (no line of code to point at), not patchable in the usual sense (fixing means retraining, which changes everything), nondeterministic (attacks succeed at a rate, so tests must be repeated) and work at scale (one trick transfers across inputs, copies and sometimes vendors). So you lower the rate with model-level defences and put deterministic controls, monitoring and human review around high-impact decisions.
</details>

<details><summary><b>Q11. How would you defend face verification against spoofing and deepfakes?</b></summary>

Layers: certified presentation-attack detection (ISO/IEC 30107 testing), injection-attack detection and device or camera attestation, risk-based step-up with another factor for high-value actions, velocity and device-reputation rules, and human review. Never rely on a single face match for an irreversible action. Monitor for repeated faces, backgrounds or devices across accounts.
</details>

<details><summary><b>Q12. An ML malware detector is being bypassed. What do you do?</b></summary>

Assume problem-space evasion (padding, appended data, added imports). Cluster near-threshold samples; rely on behaviour telemetry (EDR) and reputation as well as the static score; retrain with padded and appended variants; alert on families that score just below the threshold; and treat the ML score as one signal in a layered detection, not as an allow/deny gate.
</details>

<details><summary><b>Q13. What is an output integrity attack (OWASP ML09), and how do you defend a model's verdicts?</b></summary>

The model is fine; its answer is changed on the way to the system that acts on it (a queue, a middleware, an integration). Defend the verdict itself: the model service signs a canonical envelope (verdict, score, model version, the hash of the exact input, a timestamp, a unique id), and the consumer verifies the signature, the binding to the input, freshness and uniqueness, the model version and the value ranges, and holds the case on any failure. TLS alone protects the wire, not a compromised hop. Use digital signatures rather than a shared HMAC key when there are many consumers.
</details>

<details><summary><b>Q14. A product learns from user feedback. How do you stop model skewing (OWASP ML08)?</b></summary>

Treat feedback as untrusted training data. Rate-limit feedback per account, weight it by account trust (age, history, verification), send low-trust feedback that contradicts a confident prediction to human review, and apply feedback in batches to a copy first: compare against a trusted, never-trained-on holdout that includes must-catch cases, and reject the batch with an alert if it drops. Keep the previous model for rollback. Be honest about the residual risk: a patient attacker with aged accounts gets more weight, so the holdout gate matters most.
</details>

<details><summary><b>Q15. Walk through the OWASP ML Security Top 10 in one minute.</b></summary>

Inputs: ML01 input manipulation (evasion). Data and training: ML02 data poisoning, ML07 transfer learning attacks through a compromised base model, ML08 model skewing through feedback loops, ML10 model poisoning of the parameters themselves. Privacy: ML03 model inversion and ML04 membership inference. The model as an asset: ML05 model theft. The build: ML06 ML supply chain attacks. After the model: ML09 output integrity. For each I can point to a control: adversarial training and detection, provenance and influence checks, base-model verification, feedback governance, weight integrity and client admission, minimal outputs and DP, query budgets and watermarks, pinned and scanned artifacts, signed verdicts.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can state a threat model (what changes, what the attacker knows, what they get back, what they want) before naming a defence.
- [ ] I can explain PGD, CW, transfer, BPDA and adversarial patches in one sentence each.
- [ ] I can list four warning signs of gradient masking and the attack that defeats each masking type.
- [ ] I can compute a randomized-smoothing radius from pA and sigma, and say what it does not cover.
- [ ] `python -m pytest 02-llm-security/adversarial-ml-defenses` passes (45 tests).
- [ ] I can name all ten OWASP ML Top 10 (2023) risks and point to the lab (or the gap) for each.
- [ ] I ran parts G and H and can explain why a signed verdict also needs an input hash, a freshness check and value validation, and why a drift gate alone throws away honest feedback.
- [ ] I completed at least three Step 4 experiments and recorded the numbers.
- [ ] Journal entry: for one model at work (or a public one), write the threat model and the three attacks you would ask the vendor to report.

## 9. References

- NIST AI 100-2 E2025, *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations*: https://csrc.nist.gov/pubs/ai/100/2/e2025/final
- MITRE ATLAS (Craft Adversarial Data, Evade AI Model; verify current IDs): https://atlas.mitre.org/
- OWASP AI Testing Guide (AITG-MOD-01 evasion; verify): https://owasp.org/www-project-ai-testing-guide/
- OWASP Machine Learning Security Top 10 (2023 edition, marked draft by the project): https://owasp.org/www-project-machine-learning-security-top-10/ · ML08:2023 Model Skewing: https://owasp.org/www-project-machine-learning-security-top-10/docs/ML08_2023-Model_Skewing · ML09:2023 Output Integrity Attack: https://owasp.org/www-project-machine-learning-security-top-10/docs/ML09_2023-Output_Integrity_Attack
- Python documentation, `hmac` (including `compare_digest`): https://docs.python.org/3/library/hmac.html
- Goodfellow, Shlens, Szegedy, *Explaining and Harnessing Adversarial Examples* (2015): https://arxiv.org/abs/1412.6572
- Madry et al., *Towards Deep Learning Models Resistant to Adversarial Attacks* (2018): https://arxiv.org/abs/1706.06083
- Carlini and Wagner, *Towards Evaluating the Robustness of Neural Networks* (2017): https://arxiv.org/abs/1608.04644
- Carlini and Wagner, *Adversarial Examples Are Not Easily Detected: Bypassing Ten Detection Methods* (2017): https://arxiv.org/abs/1705.07263
- Papernot et al., *Distillation as a Defense to Adversarial Perturbations* (2016): https://arxiv.org/abs/1511.04508
- Papernot et al., *Practical Black-Box Attacks against Machine Learning* (2017): https://arxiv.org/abs/1602.02697
- Athalye, Carlini, Wagner, *Obfuscated Gradients Give a False Sense of Security* (2018): https://arxiv.org/abs/1802.00420
- Tramèr et al., *Ensemble Adversarial Training* (2018): https://arxiv.org/abs/1705.07204
- Tramèr et al., *On Adaptive Attacks to Adversarial Example Defenses* (2020): https://arxiv.org/abs/2002.08347
- Cohen, Rosenfeld, Kolter, *Certified Adversarial Robustness via Randomized Smoothing* (2019): https://arxiv.org/abs/1902.02918
- Brown et al., *Adversarial Patch* (2017): https://arxiv.org/abs/1712.09665
- Eykholt et al., *Robust Physical-World Attacks on Deep Learning Visual Classification* (2018): https://arxiv.org/abs/1707.08945
- Sharif et al., *Accessorize to a Crime* (ACM CCS 2016).
- Pierazzi et al., *Intriguing Properties of Adversarial ML Attacks in the Problem Space* (2020): https://arxiv.org/abs/1911.02142
- Croce and Hein, AutoAttack (2020) and RobustBench: https://robustbench.github.io/
- ISO/IEC 30107 (biometric presentation attack detection), parts 1–4.

## 10. Further reading from your library

- **Practical AI Security** (Harriet Farlow, No Starch Press, 2026): its chapters on adversarial attacks (FGSM, PGD, Carlini-Wagner, patches), ML defences (adversarial training through statistical detection), why AI vulnerabilities differ from software bugs, and its real-world cases on face recognition, malware detectors and ransomware. Read them after this lab and compare their examples with your numbers.
- **AI in Cybersecurity** (NACD–ISA Director's Handbook supplement): the board-level view of AI risk, including the "black box" transparency problem and why boards should ask whether red teams have tested AI systems. Useful when you explain section 2.4 to executives.
- **Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide** (TedShark Labs): how AI-driven attacks change detection and response priorities; read it alongside the malware and ransomware cases in 2.5.
