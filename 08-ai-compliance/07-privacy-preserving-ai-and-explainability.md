# Privacy-Preserving AI and Explainability for Compliance

> **Module:** 08 · AI Compliance · **Weeks:** 31–32 · **Time:** ~8 hours
> **You will:** choose between differential privacy, federated learning, homomorphic encryption, secure multi-party computation, confidential computing, synthetic data and anonymisation for a given AI use case, knowing what each protects, what it costs and how it fails; and produce explanations (attributions, reason codes, counterfactuals, model cards) that meet transparency and automated-decision duties without over-promising.

| | |
|---|---|
| **Prerequisites** | [Lesson 02](02-privacy-gdpr-and-india-dpdp.md) (GDPR Art 22, DPIA, DPDP) · [Lesson 01](01-eu-ai-act.md) (high-risk duties, Art 86) · [Model threats](../02-llm-security/model-threats/) (membership inference, poisoning) · [Module 07 Lesson 05](../07-ai-governance/05-model-cards-data-documentation-and-transparency.md) (model cards) |
| **Lab** | [`lab/dp_counting.py`](lab/dp_counting.py), [`lab/fedavg_poisoning.py`](lab/fedavg_poisoning.py), [`lab/xai_explainer.py`](lab/xai_explainer.py), [`lab/ppml_xai_demo.py`](lab/ppml_xai_demo.py), [`lab/test_privacy_preserving_and_xai.py`](lab/test_privacy_preserving_and_xai.py); [`lab/attested_key_release.py`](lab/attested_key_release.py) + [`lab/test_attested_key_release.py`](lab/test_attested_key_release.py) (section 2.10, Step 6) |
| **Maps to** | GDPR Art 5(1)(c), 13–15, 22, 25, 32 and Recital 71 · CJEU C-634/21 *SCHUFA* (2023) and C-203/22 *Dun & Bradstreet Austria* (2025) · IETF RFC 9334 (remote attestation) · EU AI Act Art 10, 13, 14, 50, 86 · India DPDP Act s.8 (safeguards) · NIST AI RMF MEASURE 2.8–2.10 (transparency, explainability, privacy) · NIST AI 600-1 (data privacy) · ISO/IEC 42001 A.7, A.8 · OWASP LLM02:2026 Sensitive Information Disclosure · MITRE ATLAS (inference, poisoning) |

> **Educational, not legal advice.** Laws rarely name a technique. They ask for "appropriate" safeguards and "meaningful" information. Treat everything here as engineering options to discuss with your DPO and counsel, and verify dates of the rules cited.

---

## In one minute

- **Privacy-preserving techniques are not interchangeable.** Differential privacy limits what *outputs* reveal about one person; federated learning keeps *raw data* local but leaks through updates; homomorphic encryption and secure computation protect data *during computation* at a large cost; confidential computing protects data *in use* if you trust the hardware; synthetic data and k-anonymity are weaker than they look.
- **Epsilon is a budget, not a setting.** Every answer spends it; when it is gone the system must refuse. Without a budget, averaging destroys the protection (the lab shows it in 500 queries).
- **Federated learning has its own attack surface**: one poisoned client can wreck plain averaging; a single-sample gradient can reveal the sample exactly. Robust aggregation and secure aggregation help, but they pull in different directions.
- **Explanations are evidence, not truth.** SHAP, LIME, integrated gradients and counterfactuals explain a *model's* behaviour around an input, depend on choices (baseline, perturbations) and can be manipulated. Use them to give reasons and recourse, and test them like any other control.
- **Duties:** GDPR gives meaningful information and a human review for solely automated significant decisions; the EU AI Act adds transparency for deployers (Art 13), human oversight (Art 14) and a right to an explanation for certain high-risk decisions (Art 86, from 2 December 2027 after the Omnibus); DPDP has no specific automated-decision right but its notice and safeguard duties still apply.

---

## 1. Why this matters

- A DPIA (Lesson 02) asks you to list "measures to address the risks". Reviewers increasingly expect privacy-enhancing technologies (PETs) to be considered, with reasons for choosing or rejecting them.
- Regulators and courts ask *why* a model made a decision about a person (loan, job, insurance claim). "The model said so" is not an answer, and "here is a SHAP plot" is not one either unless you can show it is faithful and understandable.
- PETs and explainers are attack surfaces too. A DP system with no budget leaks; a federated system can be poisoned; a counterfactual API can help an attacker copy the model.

---

## 2. Understand it

### 2.1 The privacy-preserving toolbox

| Technique | Protects | Does **not** protect | Cost | Fits when |
|---|---|---|---|---|
| **Differential privacy (DP)** | What published outputs (counts, statistics, model weights with DP-SGD) reveal about any one person | Data at rest or in use; bad outputs from too much budget | Accuracy loss (noise), budget management, expertise | Aggregate statistics, analytics dashboards, training on sensitive data where some accuracy loss is acceptable |
| **Federated learning (FL)** | Raw data stays on devices or sites | Leakage through updates (gradient inversion, membership inference); poisoning by clients | Orchestration, heterogeneous clients, debugging without seeing data | Data cannot legally or practically be centralised (hospitals, banks, phones) |
| **Homomorphic encryption (HE)** | Data during computation: the server computes on ciphertexts | What the result reveals; the client's key handling | Very high: orders of magnitude slower, limited operations | Small models or scoring on highly sensitive inputs (encrypted inference), simple aggregates |
| **Secure multi-party computation (SMPC)** | Each party's inputs from the others during a joint computation | What the agreed output reveals | Network rounds, complex protocols | A few organisations computing jointly (fraud signals across banks, private set intersection) |
| **Confidential computing / secure enclaves** (Intel SGX/TDX, AMD SEV-SNP, GPU confidential modes, AWS Nitro Enclaves) | Data in use from the cloud operator and other tenants, with **remote attestation** | Side channels, bugs in enclave code, trust in the hardware vendor | Moderate; some performance overhead and operational complexity | Running models on sensitive data in a shared cloud; protecting model weights |
| **Synthetic data** | Direct exposure of real records in dev, test, sharing | Memorised outliers; attribute inference; utility gaps | Generation and evaluation effort | Test environments, demos, early model prototyping; DP-synthetic for stronger claims |
| **k-anonymity** (and l-diversity, t-closeness) | Re-identification by quasi-identifiers in one release | Homogeneous groups, background knowledge, linking several releases, high-dimensional data | Low to moderate; heavy loss of detail | Simple tabular releases with few attributes; never as the only control |
| **Pseudonymisation / tokenisation** | Casual exposure; reduces blast radius | Re-identification by anyone with the key or by linking | Low | Almost always, as a baseline. Still personal data under GDPR and DPDP |

**k-anonymity's limits in one example.** In a release where every group of five people shares the same postcode, age band and gender, an attacker still learns everyone's diagnosis if all five have the same one (homogeneity). Combine the release with a voter list or a social media profile and the groups shrink. Studies of US census data famously showed that postcode, birth date and sex alone identify most people. Treat "anonymised" claims with suspicion and test them.

### 2.2 Differential privacy: epsilon intuition

DP promises that the output is almost equally likely whether or not any one person's data is included. **Epsilon (ε)** bounds that "almost": the probability of any output changes by a factor of at most e^ε.

| ε | Factor e^ε | Intuition |
|---|---|---|
| 0.1 | ~1.1 | Very strong privacy, lots of noise |
| 1 | ~2.7 | Strong, common target for single statistics |
| 5 | ~148 | Weak for one query; sometimes used as a total yearly budget |
| 10+ | >22,000 | Mostly a formal label; ask what it protects |

Practical rules:

- **Sensitivity** sets the noise: a count changes by at most 1 when one person is added or removed, so Laplace noise with scale 1/ε is enough. A sum of salaries needs clipping first, or one person's huge value sets the sensitivity.
- **Composition**: k queries at ε each cost k·ε in total (basic sequential composition). Track spending per person or per dataset, and **refuse** when the budget is spent. The refusal must happen *before* computing, so it leaks nothing.
- **State the unit**: ε per query, per day, per user, per dataset release. A number without its unit is meaningless.
- **Do not build your own for production.** Floating-point and timing attacks on naive implementations exist; use reviewed libraries (OpenDP, Google's DP library, Tumult Analytics) and DP-SGD implementations (Opacus, TensorFlow Privacy).

### 2.3 Federated learning and its own risks

| Risk | What happens | Main defences |
|---|---|---|
| **Gradient inversion** | The server (or an eavesdropper) reconstructs training samples from a client's update; exact for simple models and single samples, approximate for deep models and small batches | Secure aggregation (server sees only the sum), larger local batches, DP-SGD with clipping and noise |
| **Membership and property inference** | Updates or the final model reveal whether a person or a property was in a client's data | DP (user-level), limiting update detail |
| **Poisoning and backdoors** | A malicious client sends updates that degrade the model or plant a trigger (model replacement scales a backdoored model to dominate the average) | Robust aggregation (median, trimmed mean, Krum), update norm clipping, client attestation, anomaly detection, holding out validation data |
| **Sybil and free-rider clients** | Fake clients outvote honest ones; clients contribute nothing but get the model | Client identity and attestation, contribution checks |
| **Non-IID data** | Honest clients look like outliers because their data differs | Careful tuning: robust aggregation can wrongly drop honest minorities |

**The tension.** Secure aggregation hides individual updates from the server; robust aggregation needs to see them to drop outliers. Designs exist that combine both (robust statistics inside secure computation, norm bounds proven by clients), at extra cost. Write down which threat you prioritise.

### 2.4 Homomorphic encryption, SMPC and confidential computing in practice

- **HE**: schemes like CKKS (approximate arithmetic on real numbers, good for ML) and BFV/BGV (exact integers). Libraries: Microsoft SEAL, OpenFHE, Zama Concrete ML. Expect slow inference and limited model types; measure before promising.
- **SMPC**: secret sharing between two or three non-colluding parties, or garbled circuits. Security rests on the non-collusion assumption; get it in a contract.
- **Confidential computing**: the key control is **attestation**: before sending data or keys, the client verifies a signed report of what code runs in the enclave. Without checking attestation, the enclave is just a VM. Patch for side-channel advisories from the CPU and GPU vendors.

### 2.5 Explainable AI methods

| Method | Type | How it works (simplified) | Strength | Weakness |
|---|---|---|---|---|
| **Permutation importance** | Global | Shuffle one feature; measure the drop in performance | Model-agnostic, simple | Misleading with correlated features; says nothing about one person |
| **Occlusion / ablation** | Local | Replace one feature with a baseline; measure the change | Very easy to explain | Ignores interactions; baseline choice matters |
| **SHAP** (Shapley values) | Local, aggregated to global | Fair share of the prediction for each feature, averaged over all feature coalitions (KernelSHAP approximates; TreeSHAP is exact for trees) | Consistent, sums to the prediction gap (efficiency) | Expensive; baseline and feature-independence assumptions; can be gamed |
| **LIME** | Local | Fit a simple model to perturbed samples around the input | Works on text and images too | Unstable: different runs or neighbourhoods give different answers |
| **Integrated gradients** | Local | Add up gradients along the path from a baseline to the input | Satisfies completeness; suits neural networks | Needs gradients; baseline choice matters |
| **Counterfactual explanations** (DiCE and others) | Local | Smallest realistic change to the input that changes the decision | Gives **recourse** ("what can I do?"), easy to understand | Many valid counterfactuals; must respect immutable and protected features; can leak the model |
| **Model cards, datasheets** | Documentation | Intended use, data, evaluation by group, limitations | Required context for any explanation | Only as good as the evaluation behind them |

Tools you will meet: SHAP, LIME, Captum (PyTorch, includes integrated gradients), Alibi, InterpretML, IBM AIX360, DiCE. For LLMs, per-token attributions are rarely meaningful for users; provide **sources and provenance** (which retrieved documents supported the answer) and do not present the model's own "reasoning" text as a faithful explanation. Mechanistic interpretability is introduced in [safety evals and interpretability](../02-llm-security/safety-evals-and-interpretability/README.md).

### 2.6 Explanation duties: what the law asks (hedged)

| Source | What it asks for, in our words | Practical output |
|---|---|---|
| **GDPR Art 13–15** | Meaningful information about the logic involved, significance and consequences of automated decision-making | Plain-language notice of the factors used and how they affect outcomes |
| **GDPR Art 22** | For solely automated decisions with legal or similarly significant effects: limited legal bases, plus human intervention, expressing a view and contesting | A real human review route; per-decision reasons to support it. The CJEU held that a decisive credit score is itself an Art 22 decision (SCHUFA, C-634/21, 2023) and that Art 15(1)(h) requires explaining the procedure and principles actually applied (Dun & Bradstreet Austria, C-203/22, 2025): see [section 2.11](#211-explanations-in-eu-case-law-schufa-2023-and-dun--bradstreet-austria-2025) |
| **EU AI Act Art 13** | High-risk providers give deployers instructions to interpret outputs and know limitations | Model card, output interpretation guide, known failure modes |
| **EU AI Act Art 14** | Human oversight with the ability to understand, monitor and override | Explanations at the point of decision, override controls, training |
| **EU AI Act Art 50** | Tell people they are interacting with AI; mark synthetic content | Disclosure and labelling, not feature attributions |
| **EU AI Act Art 86** | Right to a clear and meaningful explanation of the AI system's role in certain high-risk decisions (from 2 Dec 2027 after the Digital Omnibus; verify) | Per-decision explanation process with logs to reconstruct it |
| **India DPDP Act** | No specific automated-decision right; notice of purpose, accuracy duties when data is used for decisions about the person, safeguards | Clear notices; accuracy checks; grievance route |
| **Sector rules** | US credit: specific principal reasons for adverse action even with complex models (ECOA / Reg B). India: RBI's FREE-AI framework recommends explainability for customer-facing AI | Reason codes from attributions, reviewed by compliance |

> **Where the source book is outdated.** The library book used for Module 18 (*Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed.) builds its US AI-governance chapter around **Executive Order 14110** and the **Blueprint for an AI Bill of Rights**. EO 14110 was **revoked on 20 January 2025**, and the Blueprint is no longer administration policy. US federal AI policy now follows later executive orders and OMB memoranda (for example the 2025 memos on federal AI use and acquisition); verify the current ones before quoting. The **Guidelines for Secure AI System Development** (UK NCSC and CISA with international partners, November 2023) remain a good, practical reference: secure design, development, deployment and operation of AI systems. The book also uses the 2023 OWASP LLM Top 10 names; this repo uses the 2026 list ([2023 vs 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)).

### 2.7 Explanations as a security risk

- **Model extraction.** Counterfactuals and attributions give an attacker more information per query than a yes/no answer. Rate-limit explanation endpoints and give recourse to the affected person, not unlimited queries to anyone.
- **Membership inference.** Detailed explanations can reveal whether a record was in training data.
- **Manipulated explanations.** A model can be built to behave unfairly while its LIME or SHAP explanations look clean (research has shown this "fooling" is possible). Test fairness on outcomes, not only on explanations.
- **Proxy features.** If a protected attribute has zero weight but a postcode or name correlates with it, attributions will blame the proxy. Check correlations, not just weights.

### 2.8 Machine unlearning: deleting from a trained model

**The problem.** A person asks for erasure (GDPR Art 17; in India, the right to correction and erasure in section 12 of the DPDP Act, 2023). You delete their rows from the database, the vector index and the logs ([data leakage, Part C](../02-llm-security/data-leakage/README.md#part-c-retention-limits-you-can-prove); [erasure lab](02-privacy-gdpr-and-india-dpdp.md#4-hands-on-lab)). But a model was **trained** on those rows. Is their data still "in" the model? The EDPB's Opinion 28/2024 (17 December 2024) says a model trained on personal data cannot be assumed anonymous in all cases: it is anonymous only if the chance of extracting personal data about training subjects, directly or through queries, is negligible. If it is not anonymous, data-subject rights and the question of erasure reach the model too. Treat this as legal territory for your DPO; the engineering question is what you can actually do.

**What machine unlearning is.** NIST's glossary (citing NIST AI 100-2 E2025) describes machine unlearning as selectively removing the influence of specific training data from a trained model, for example to honour a deletion request or remove unwanted knowledge, and notes that approximate methods can avoid retraining from scratch. In practice there are three families:

| Approach | How it works | Guarantee | Cost and catch |
|---|---|---|---|
| **Retrain without the data** | Delete the records, retrain from the remaining data | Exact: the new model never saw them | Expensive for large models; you need the training pipeline, the data and the time. The baseline every other method is compared to |
| **Sharded training (SISA)** | Bourtoule et al. (IEEE S&P 2021): train separate models on disjoint shards (and slices) of the data and combine them; to forget a record, retrain only its shard | Exact for that record | Must be designed in **before** training; some accuracy loss; the shard map is now a record of personal data |
| **Approximate unlearning** | Change the trained weights so the model behaves as if it had not seen the data: fine-tune on the rest, push away from the forget set, edit specific weights | **None formal**: "behaves as if" is measured, not proven | Cheap; for LLMs, research benchmarks such as TOFU (fictitious authors to forget) and WMDP (hazardous knowledge) show forgotten content can often still be recovered with paraphrases, a little fine-tuning or a good probe |

**Why verification is the hard part.** You cannot prove a negative by asking the model nicely. What you can measure:

- **Canary exposure** before and after: plant fake secrets in the training data on purpose, and check that their exposure drops to random after unlearning ([data leakage, Part E](../02-llm-security/data-leakage/README.md#part-e-privacy-attacks-attribute-inference-and-memorised-canaries) computes it).
- **Membership inference** on the forget set: after unlearning, the forgotten records should look like records the model never saw, not like training records.
- **Extraction probes**: prompts, paraphrases and completions that tried to recover the data before; run them again, N times.
- **Retain-set quality**: unlearning that wrecks everything else is not a success.

A passing result is evidence, not proof. Record it like one: method, forget set, tests, thresholds, results, date, model version.

**The copies problem.** The model you unlearned may not be the only one. Distilled students, fine-tunes, quantised variants, cached outputs, evaluation sets and backups all carry the same influence. Your AI-BOM and lineage records ([Module 06](../06-ai-devsecops/)) tell you which derivatives exist.

**Design rules that make erasure possible.**

1. **Keep personal data out of weights when you can.** Use RAG with access control for facts about people; deleting a document is a real deletion.
2. **Scrub and deduplicate before training**, so there is less to forget (the exposure lab shows one copy is already risky).
3. If a model must learn from personal data, **design for deletion**: SISA-style sharding or a retraining budget, and a documented trigger (how many erasure requests, or which kind, force a retrain).
4. **DP training** limits how much any one record can influence the model, which is the property unlearning tries to restore after the fact.
5. **Answer the data subject honestly**: what was deleted where, which model versions are affected, and when the next retrain without their data will ship.

### 2.9 Split learning: "raw data never leaves", but something else does

**What it is.** In split learning the neural network is **cut in two at a chosen layer** (the *cut layer*). The data owner (a hospital, a bank branch, a phone) runs the first few layers on its raw data and sends only the outputs of the cut layer (the *activations*, sometimes called "smashed data") to a server. The server runs the remaining layers, computes the loss and sends gradients back to the cut layer, and the client finishes the backward pass on its own layers. The idea comes from MIT Media Lab research (Gupta and Raskar 2018; Vepakomma et al., *Split learning for health*, 2018).

| Variant | Who holds what | Typical use |
|---|---|---|
| **Vanilla** | Client: first layers + raw data. Server: the rest **and the labels** | Clients with raw data, server with outcomes |
| **U-shaped** | Client keeps the first **and** the last layers, so labels never leave the client either | Labels are sensitive too (diagnoses, fraud outcomes) |
| **Vertical** | Several parties hold *different features of the same people* (bank: balances; telco: usage), each runs its own bottom layers | Joint models across organisations without pooling columns |
| **SplitFed** (hybrid) | Split learning per client, plus federated averaging of the client-side layers | Speeds up training across many clients |

**Split vs federated learning (section 2.3).** In federated learning each client trains the **whole** model and sends weight updates; in split learning each client trains only a **small part**, which suits weak devices, and the server never holds the full model on the client side. Plain split learning trains clients one after another, so it is slower with many clients.

**What leaks anyway, and what to ask for:**

| Risk | What happens | Defence to ask for |
|---|---|---|
| **Activations reveal the input** | With a shallow cut (one or two layers), the server or an eavesdropper can often reconstruct inputs from the activations (model-inversion style attacks) | Deeper cut, noise or DP on activations, decorrelation training (for example NoPeek), encryption in transit, and an inversion test on *your* data |
| **Labels leak through gradients** | When labels stay with one party, the size and direction of the gradients sent back can reveal them | U-shaped split, gradient perturbation, a test that tries to infer labels |
| **Malicious server steers the client** | A server that sends crafted gradients can train the client's layers to produce activations it can invert (*feature-space hijacking*, Pasquini et al., ACM CCS 2021) | Client-side checks on incoming gradients, contractual and audit controls on the server operator |
| **Malicious client** | Poisoned activations or labels plant a backdoor | The federated-learning defences in section 2.3 |

**DBA analogy.** A distributed query that ships an *intermediate result set* instead of base rows is not automatically private: if the projection still carries a customer key or a rare combination of values, the remote site can rebuild the rows. Activations are an intermediate result set.

**How to check a "split learning keeps our data private" claim** (from a vendor, a paper or an AI assistant): ask *what crosses the wire* (activations? labels? gradients?), at which layer the cut is, who holds the labels, whether noise is added, and which reconstruction or label-inference tests were run on which data. "Raw data never leaves" is true and not the question; the DPIA (Lesson 02) should record what *does* leave and the residual risk.

### 2.10 Confidential computing in depth: what a TEE proves, and how keys reach it

A **trusted execution environment (TEE)** is hardware-enforced isolation: memory is encrypted and integrity-protected so that the host operating system, the hypervisor, the cloud operator's administrators and other tenants cannot read or change it. Process-level enclaves (Intel SGX) protect one application; VM-level TEEs (AMD SEV-SNP, Intel TDX, Arm CCA) protect a whole confidential VM; AWS Nitro Enclaves isolate a VM partition; newer data-centre GPUs add a confidential mode so the model and data stay protected on the GPU too.

**What a TEE protects, and what it does not:**

| Protects | Does **not** protect |
|---|---|
| Data and model weights **in use**, from the host, hypervisor, cloud admins and co-tenants | **The code inside.** A TEE faithfully protects whatever you loaded, including an inference server that logs prompts to an unencrypted disk or sends them to a telemetry endpoint. Attestation proves *which* code runs, not that it is *good* |
| Integrity of what was loaded: the launch is **measured** (hashed), so changed code has a different measurement | **Side channels.** Timing, cache, page-fault and power or frequency effects have broken TEEs repeatedly; vendors ship microcode and firmware fixes and some classes are explicitly out of their threat model |
| A way to **prove** the above to a remote party (attestation) | **Availability.** The host still schedules the TEE: it can pause, starve or kill it. Confidential computing is about confidentiality and integrity; your continuity plan does not change |
| | **Data after it leaves.** Network and disk I/O are only protected if the code encrypts them with keys that live inside the TEE |
| | **Debug mode.** A TEE launched with debugging enabled lets the host inspect it. It must never receive production keys |
| | **Outputs.** A model in an enclave can still leak training data in its answers (sections 2.2 and 2.8 still apply) |
| | **Trust in the vendor.** You trust the CPU or GPU vendor's hardware, firmware and attestation keys, and the attestation service you use |

**Remote attestation, in the words of the IETF RATS architecture (RFC 9334).** The **attester** (the TEE) produces **evidence**: a report signed by a key rooted in the hardware, containing measurements and configuration. A **verifier** checks the evidence against **endorsements** (the vendor's certificates) and **reference values** (your golden measurements) and issues an **attestation result**. A **relying party** (a key broker, a data owner) decides based on that result. The fields that matter in a report:

| Field | Why it matters | Policy |
|---|---|---|
| **Measurement** (launch digest, PCRs, image hash) | Identifies the exact code and configuration loaded | Must be on an allowlist of approved builds; update the allowlist through change control when you ship a new image, and remove retired images |
| **Debug / policy flags** | Debug lets the host read memory | Debug must be off |
| **TCB / security version** | Firmware and microcode level; side-channel fixes raise it | At or above the minimum set after the latest vendor advisory |
| **Nonce / freshness** | Stops replay of an old good report | A fresh, single-use nonce from the relying party |
| **Report data / key binding** | Binds the TEE's public key into the signed report | The key you release must be wrapped to *that* public key, or an attacker can relay a good report and present their own key |
| **Signature chain** | Proves the report came from genuine hardware | Must chain to the hardware vendor's root, not to a software emulator |
| **GPU evidence** (when a GPU is used) | The GPU signs its own report (identity, firmware, confidential mode) | Mode must be the confidential mode, and both CPU and GPU evidence must verify |

**Attestation-gated key release.** The control that turns attestation into protection: model weights (or customer data) are stored **encrypted**; the decryption key sits in a **key broker** (a KMS or HSM); the broker releases the key **only** after verifying a fresh attestation report against a release policy, and wraps it to the TEE's public key so the host never sees it. Every release and every denial is logged. Real implementations, by name (check the current documentation before you design on them):

- **Azure:** *Secure Key Release* in Azure Key Vault Premium and Managed HSM. An exportable, HSM-protected key carries a release policy listing required claims from a **Microsoft Azure Attestation** token (for example the TEE type and a compliance status); Key Vault releases the key only when a valid token meets the policy.
- **AWS:** KMS key policies with the **`kms:RecipientAttestation:ImageSha384`** and **`kms:RecipientAttestation:PCR<n>`** condition keys for Nitro Enclaves. The enclave sends its signed attestation document; KMS compares the measurements and encrypts the response to the public key in that document, so only the enclave can decrypt it.
- **GPUs:** NVIDIA's confidential computing (from the Hopper H100 generation) has CC modes **on, off and devtools**. The GPU's attestation report is verified (with NVIDIA's attestation SDK, locally or through NVIDIA's remote attestation service), and the deployment guide says the GPU does not accept work until a user in the confidential VM sets its *ready* state after attestation. Treat devtools mode as not confidential and require "on" in your policy (verify the details for your GPU generation and driver in NVIDIA's deployment guide).

**DBA analogy.** Oracle TDE with an **auto-login wallet** opens the master key for any process that can start the database on that host: that is the naive broker. A key held in an HSM or an external key manager that releases it only to an enrolled endpoint is closer to a key broker. Attestation adds one more question the DBA world never asked: not just "who are you?" but "**prove which code you are running, on what firmware, with debugging off**".

**What the SOC watches.** Key-release denials and attestation failures (Key Vault diagnostic logs or CloudTrail KMS events in your SIEM), a sudden spike of denials after a deployment (a new image not yet on the allowlist; the pressure will be to loosen the policy, which is the wrong fix), changes to a key's release policy or key policy (alert on them like changes to an admin group), releases to identities or attestation authorities you do not expect, and vendor TEE advisories that should raise the minimum TCB version. In India, putting customer data or model weights in confidential computing is a good "reasonable security safeguard" story under DPDP s.8(5), and it answers RBI-style questions about cloud administrators seeing customer data, but only with the attestation and key-release evidence behind it.

**How to check a "we run in confidential computing" claim** (a vendor deck, a colleague's design, an AI-written architecture note):

1. Which TEE, on CPU **and** GPU? Is the GPU in confidential mode, or only the CPU?
2. Who verifies the attestation, and against which reference measurements? Who updates them when the vendor ships a new image?
3. Is a key released **only** after attestation, and to a key bound to the report? Show the release policy or key policy.
4. Are debug mode and old TCB versions rejected? Is the nonce single-use?
5. What does the code inside do with prompts and outputs (logs, telemetry, caches)?
6. How are side-channel advisories tracked and the minimum TCB raised?
7. Can you see the release and denial logs, and how long are they kept?

If the answer to 2 and 3 is "the cloud handles it", the system is probably a VM with memory encryption, not an attested one.

### 2.11 Explanations in EU case law: SCHUFA (2023) and Dun & Bradstreet Austria (2025)

**First, correct a common claim.** "GDPR gives a *right to explanation* in Article 22" is said in many audit checklists and AI answers, and it is not what the text says. Article 22(3) lists safeguards: **human intervention, expressing one's point of view and contesting the decision**. The phrase "obtain an explanation of the decision" appears only in **Recital 71**, and recitals guide interpretation but are not binding provisions on their own. The binding transparency duty is **Art 13(2)(f), 14(2)(g) and 15(1)(h)**: *meaningful information about the logic involved*, plus the significance and envisaged consequences. What changed in 2025 is that the Court of Justice read Art 15(1)(h) as an entitlement to an explanation of how the decision was reached (below). The one provision actually titled a right to explanation is **EU AI Act Art 86** (explanation of individual decision-making for certain deployer decisions based on Annex III high-risk systems; it applies only where other EU law does not already provide the right; date in section 2.6).

**C-634/21 *SCHUFA Holding (Scoring)*, judgment of 7 December 2023 (ECLI:EU:C:2023:957).** A German credit bureau computes a probability score that banks use to decide on loans. The Court held that producing the score **is itself an "automated individual decision"** under Art 22(1) when the client (the bank) gives that score a **determining role** in whether a contract is granted. Consequences for AI systems:

- The **score maker** is in scope, not only the bank that presses "reject". A vendor selling fraud, credit, risk or candidate-ranking scores that clients rely on decisively needs an Art 22(2) exception, the Art 22(3) safeguards and Art 15(1)(h) information.
- A "human in the loop" at the client does not help if the human follows the score (the rubber-stamp point in [Lesson 02](02-privacy-gdpr-and-india-dpdp.md#22-gdpr-essentials-for-ai)).
- Whether German law gave a valid exception was left to the national court: the ruling sets the test, not the outcome for every bureau.

**C-203/22 *Dun & Bradstreet Austria*, judgment of 27 February 2025 (ECLI:EU:C:2025:117).** A mobile operator refused a contract worth EUR 10 a month because an automated credit assessment by Dun & Bradstreet Austria said the customer's credit standing was insufficient. The Court held (from its press release no. 22/25; read the judgment for the exact wording):

- The controller must describe **the procedure and principles actually applied**, so the person can understand **which of their personal data were used and how** in the automated decision.
- It may be appropriate to tell the person **how a change in their data would have changed the result**: that is a counterfactual, which is exactly what the lab's `xai_explainer.py` produces.
- **Handing over the algorithm or a complex formula is not enough**: it is not a concise and intelligible explanation.
- If the controller claims **trade secrets** or third parties' data, it must give that information to the **supervisory authority or court**, which balances the interests and decides how much the person gets. A national rule that excludes access *as a rule* whenever a trade secret is involved is incompatible with the GDPR.

**What to build from the two rulings** (a per-decision explanation record):

| Item | Example from this lesson's lab |
|---|---|
| The personal data items actually used, with the values as used | The applicant dictionary in Step 3 |
| How each item pushed the result, in plain words | Reason codes from Shapley or integrated gradients |
| The result, the threshold and the model version | `p_approve=0.161, threshold 0.5`, model version from the register |
| What change would have changed the outcome | The minimal actionable counterfactual |
| The route to human review and to contest | Lesson 02, Art 22(3) |
| A procedure to give protected details (weights, trade secrets) to the DPA or court on request | Documented in the DPIA and the response playbook |

**India angle.** DPDP has no Art 22 (Lesson 02, section 2.7 B). But an Indian company that scores EU residents, or sells a scoring API to EU banks, insurers or telcos, inherits SCHUFA through its clients, and RBI's FREE-AI expectations on explainability point the same way for Indian lenders.

**How to check a claim about explanation duties.** Ask for the **article and paragraph** (Art 22(3)? Recital 71? Art 15(1)(h)? AI Act Art 86?), and for case law the **case number and ECLI**. A press release is a summary "for media use", not binding: quote the judgment's paragraphs for anything you put in a policy. Dates matter: AI Act Art 86 applies from its own date, while the GDPR duties and these rulings apply now.

---

## 3. Defend it

| Control | Evidence an auditor accepts |
|---|---|
| PET selection recorded in the DPIA with reasons and residual risk | DPIA section, sign-off |
| DP budget policy: unit, total, per-query costs, refusal behaviour | Config export, accountant ledger, refusal test |
| FL threat model: aggregation method, secure aggregation, client attestation | Design record, tests with a poisoned client |
| Confidential computing with attestation verified before data release | Attestation logs |
| Attestation-gated key release: keys for weights or data released only to an allowlisted measurement, debug off, minimum TCB, fresh nonce, key bound to the report, GPU in confidential mode | Release policy or key policy export, release and denial log, change record for each allowlist update (`test_attested_key_release.py`) |
| Split learning: cut layer, who holds labels and the noise applied recorded, with an inversion test on real-shaped data | DPIA section, inversion and label-inference test report |
| Per-decision explanation record (data used, how, result, threshold, counterfactual, model version) and a procedure for trade-secret details to go to the DPA or court | Sample records, procedure document (section 2.11) |
| Synthetic data evaluated for leakage (nearest-record distance, membership tests) | Evaluation report |
| Per-decision explanation and reason codes for significant decisions | Sample explanations, reviewer sign-off, logs to reconstruct |
| Counterfactuals restricted to actionable, non-protected features | Config + test (`test_counterfactual_flips_the_decision_without_touching_immutables`) |
| Explanation endpoints rate-limited and access-controlled | Gateway config |
| Erasure path for trained models: retrain trigger or sharded training, unlearning method, and verification (canary exposure, membership tests on the forget set) | Unlearning record per request batch: method, tests, results, affected model versions and derivatives |

### What does NOT work on its own

- "We anonymised it" with no re-identification test.
- DP with no budget accounting, or ε chosen to "keep accuracy" with no stated unit.
- Federated learning presented as "private by design" without secure aggregation or DP.
- A SHAP plot handed to a customer as "the explanation".
- Human review that always agrees with the model (still solely automated in practice; see Lesson 02).

---

## 4. Hands-on lab

All synthetic, seeded and offline. From the repository root:

```powershell
python 08-ai-compliance/lab/ppml_xai_demo.py
```

### Step 1: Spend a privacy budget

Real output, section 1:

```text
=== 1. Differential privacy: Laplace counting query with a budget ===
True count of diabetics in the fake clinic: 29

  epsilon  expected MAE  measured MAE  95% of errors <=  rel. error
     0.05          20.0         20.85              61.5       71.9%
      0.1          10.0         10.43             30.75       36.0%
      0.5           2.0          2.09              6.15        7.2%
      1.0           1.0          1.04              3.07        3.6%
      2.0           0.5          0.52              1.54        1.8%
      5.0           0.2          0.21              0.61        0.7%

Differencing attack on person-042 (count with them minus count without them):
  exact answers  -> +1.00  (1 = diabetic: leaked)
  eps=0.5 each   -> -4.00
  eps=0.5 each   -> +3.85
  eps=0.5 each   -> +1.19

Averaging attack: ask the same query 500 times (eps=0.1 each)
  budget 1.0   -> answered 10, then REFUSED; mean of answers 31.90; spent 1.0
  no real cap  -> answered 500; mean of answers 29.50 (noise averaged away)
```

**How to read it.** The measured mean error matches 1/ε. On a count of 29, ε = 0.1 is useless (36% error) and ε = 1 is usable (3.6%): small groups pay the most for privacy. Exact counts leak person-042's diagnosis through a simple difference; noisy counts give answers from −4 to +3.85, so one difference proves nothing. But without a budget, 500 repeats average the noise away (29.50 vs 29). The accountant stops at 10 queries (`test_sequential_composition_limits_the_averaging_attack`).

### Step 2: Poison a federation

```text
=== 2. Federated averaging: 3 clients, client 3 poisoned ===
  true model: w=2.0, b=1.0
  mean          poisoned=False -> w=   2.026 b=   0.898  test MSE=0.003
  mean          poisoned=True  -> w= -11.905 b=  36.556  test MSE=483.997
  median        poisoned=True  -> w=   1.989 b=   0.992  test MSE=0.002
  trimmed_mean  poisoned=True  -> w=   1.989 b=   0.992  test MSE=0.002

  Gradient inversion (server sees one client's single-sample gradient):
    secret sample       (3.7, 8.42)
    recovered exactly   (3.7, 8.42)
    from a batch of 4   (3.368, 6.302)  (a blend, not any one record)
```

**How to read it.** One of three clients sends a model-replacement update every round; plain averaging follows it (test error jumps from 0.003 to 484). The coordinate-wise median ignores it because the attacker is a minority (with 3 clients, trimmed mean trimming one from each end *is* the median). The second part shows why "data never leaves the client" is not a privacy guarantee: for a linear model, one sample's gradient gives the sample back exactly (x = gradient of w / gradient of b). A batch blurs it, which is why secure aggregation and DP-SGD exist.

### Step 3: Explain a declined loan

```text
=== 3. Explaining a declined loan (fake model and applicant) ===
  applicant: {'income_lpa': 12.0, 'debt_to_income': 0.45, 'years_employed': 2.0, 'late_payments_12m': 2.0, 'age': 29.0, 'application_hour': 23.0}
  decision: DECLINE (p_approve=0.161, threshold 0.5)

  feature               occlusion   Shapley   IntGrad
  income_lpa              -0.0351     -0.05   -0.0513
  debt_to_income          -0.0981   -0.1277   -0.1281
  years_employed          -0.0481    -0.067   -0.0683
  late_payments_12m       -0.1597   -0.1952   -0.1922
  age                         0.0       0.0       0.0
  application_hour            0.0       0.0       0.0
  sum                               -0.4399   -0.4399   (f(x) - f(baseline) = -0.4400)
  principal reasons for decline: ['late_payments_12m', 'debt_to_income']

  Permutation importance on 300 fake applicants (base accuracy 0.947):
    income_lpa           accuracy drop 0.2527
    late_payments_12m    accuracy drop 0.2007
    debt_to_income       accuracy drop 0.1727
    years_employed       accuracy drop 0.1087
    age                  accuracy drop 0.0000
    application_hour     accuracy drop 0.0000

  Counterfactual: smallest actionable change that flips the decision
    income_lpa: 12.0 -> 16.0
    late_payments_12m: 2.0 -> 0.0
    cost 0.3053 (normalised), new p_approve 0.507; age and application_hour never changed
```

**How to read it.**

- **Three local methods agree on the ranking**: late payments, then debt-to-income. Shapley and integrated gradients both sum to the score gap against the baseline (the *efficiency* and *completeness* properties; `test_completeness_attributions_sum_to_the_score_gap`). Occlusion does not, because it ignores interactions through the sigmoid.
- **Local is not global.** For this applicant, late payments matter most; across the population, income matters most. A notice that lists "the most important features of the model" is not an explanation of *this* decision.
- **Unused features get exactly zero** in every method (`test_ignored_features_get_zero_attribution`). That proves the model ignores age directly; it does not prove there is no proxy for age.
- **The counterfactual gives recourse**: clear the two late payments and reach 16 lakh income. It never suggests changing age or the hour of application, and one step less on either change would not flip the decision (`test_counterfactual_is_minimal_one_step_less_does_not_flip`).

### Step 4: Run the tests

```powershell
python -m pytest 08-ai-compliance/lab/test_privacy_preserving_and_xai.py -v
```

```text
23 passed
```

(Your timing line will differ.)

### Step 5: Break it yourself (predict, then run)

1. In `fedavg_poisoning.py`, poison **two** of the three clients. Predict what the median does now. Run it.
2. Set `WEIGHTS["age"] = -0.05` (a model that uses age). Which tests fail? Which explanation shows it first?
3. Make the counterfactual search allow `age` (remove it from `IMMUTABLE` and add it to `ACTIONABLE`). Why is the result unacceptable even though it is "minimal"?
4. Change `noisy_count` so that it still returns an answer when `charge()` raises (it only logs a warning). Write a test that shows the averaging attack now recovers the true count. This is why a refusal must be enforced, not just recorded.

### Step 6: Release a key only to an attested TEE (section 2.10)

```powershell
python 08-ai-compliance/lab/attested_key_release.py
python -m pytest 08-ai-compliance/lab/test_attested_key_release.py -v
```

Real output:

```text
=== Attestation-gated key release (toy) ===
scenario                             gated broker   naive broker  reasons
approved image, CC on                RELEASED       RELEASED      -
debug mode on                        DENIED         RELEASED      DEBUG_ENABLED
tampered image                       DENIED         RELEASED      MEASUREMENT_NOT_ALLOWED
old firmware (TCB 5)                 DENIED         RELEASED      TCB_TOO_OLD
GPU in devtools mode                 DENIED         RELEASED      GPU_CC_MODE_DEVTOOLS
replayed old report                  DENIED         RELEASED      NONCE_MISMATCH
relayed report, attacker key         DENIED         RELEASED      KEY_BINDING_MISMATCH
software emulator, own vendor key    DENIED         RELEASED      UNTRUSTED_VENDOR, BAD_SIGNATURE
report edited after signing          DENIED         DENIED        BAD_SIGNATURE

On the wire the key is wrapped: cd3beb68eedba6ad960e6ce1 ...
The attested TEE unwraps it:    True
A host without the TEE's private value cannot: True
Audit log entries: 1 | key material in log: False
```

```text
16 passed
```

**How to read it.**

- The **naive broker** checks only that the report carries a valid signature for the vendor named *in the report*. Every unsafe TEE except the edited report gets the weights key: a debug VM, the wrong code, old firmware, a GPU in devtools mode, a replayed report from yesterday, a good report relayed by an attacker with their own key, and a software emulator that signs with its own made-up "vendor" key. "We use confidential computing" with this broker protects nothing.
- The **gated broker** checks every field from the table in section 2.10 and reports **all** failures, not just the first (`test_all_failed_checks_are_reported_not_just_the_first`), which is what an on-call engineer needs at 2 a.m.
- **Key binding** is the subtle one: the relayed report is genuine and fresh, but its `report_data` is the hash of the real TEE's public key, not the attacker's (`test_relayed_good_report_with_attacker_public_key_is_denied`).
- **Nonces are single-use**, pass or fail (`test_a_nonce_is_single_use_even_after_a_successful_release`).
- **Shipping a patched image is a policy change**: the new measurement is denied until it is allowlisted, and the retired one is denied afterwards (`test_new_release_needs_a_policy_update_and_retired_image_is_denied`). That change belongs in change control with an approver, because the allowlist *is* the security boundary.
- The **audit log** records every decision with reasons and no key material: that is the evidence row in section 3.

**Break it yourself (predict, then run).**

1. In `verify_report`, delete the `KEY_BINDING_MISMATCH` check. Which test fails, and what can an attacker now do with a good report they captured?
2. Set `allow_debug=True` in `make_broker()`'s policy "just for troubleshooting". Which scenario now releases the key, and why should that policy never reach production?
3. Make `request_key` stop at the first failed check. Which test fails? Why is the full list more useful for the SOC?
4. Make the verifier trust whatever `vendor` the report names (as `naive_release` does). Which scenario leaks?

### Stretch goals

- Implement the Gaussian mechanism and compare its error with Laplace at the same ε (you will need δ).
- Add norm clipping to the server: reject updates whose distance from the current model exceeds a bound. Compare with the median.
- Run real SHAP (`pip install shap`) on a scikit-learn model trained on the synthetic applicants and compare with the exact Shapley values here.

---

## 5. Real-world scenarios

1. **A hospital network wants to train a model across five hospitals without sharing records.** *Response:* federated learning with secure aggregation and DP-SGD, client authentication, a held-out validation set at the coordinator, robust aggregation tuned for non-IID data, and a DPIA that states the residual risks (inference from the final model).
2. **Marketing wants to publish "anonymised" customer statistics by postcode.** *Response:* small cells re-identify people. Use DP counts with a published budget, suppress small cells, and document the choice.
3. **A rejected loan applicant asks why.** *Response:* give the principal reasons (from attributions reviewed by compliance), the main factors in plain words, and actionable recourse (a counterfactual restricted to actionable features), plus the route to human review. Log what was sent.
4. **A vendor says their LLM runs in a "confidential computing" enclave.** *Response:* ask for the attestation flow: who verifies it, what measurements, how keys are released, and how side-channel advisories are handled.
5. **The night after a model-server release, inference pods cannot start: "key release denied".** The on-call engineer proposes removing the measurement condition from the key policy. *Response:* the new image's measurement is not on the allowlist yet. Add it through change control (with the build's provenance), roll forward, and remove the old measurement once traffic has moved. Loosening the policy turns the TEE back into an ordinary VM, and the SOC should alert on that policy change.
6. **An Indian fintech's AI vendor in Europe proposes split learning so that "no customer data leaves India".** *Response:* activations and gradients still leave. Ask for the cut layer, who holds the labels, the noise used and an inversion test; record it in the DPIA and the transfer register as "derived data leaves", not "nothing leaves".
7. **A customer refused credit asks for "the algorithm".** *Response:* after Dun & Bradstreet Austria, the answer is neither "trade secret, no" nor the model weights: give the data items used, how they affected the result, what would have changed it, and the review route. If details are a trade secret, they go to the DPA or court on request, which decides.

---

## 6. Common mistakes

- Treating pseudonymised data as anonymous.
- Choosing ε after seeing the accuracy, with no unit and no budget.
- Calling federated learning "privacy-preserving" without secure aggregation or DP.
- Using a population-level feature importance chart as a per-decision explanation.
- Letting counterfactuals suggest changes to protected or immutable attributes.
- Offering unlimited explanation queries on a public API.
- Quoting EO 14110 or the Blueprint for an AI Bill of Rights as current US policy.
- Writing "GDPR Art 22 right to explanation" in a policy. Art 22(3) gives human intervention, a view and contest; the explanation duty comes from Art 15(1)(h) as read in C-203/22, and Recital 71 is not binding on its own.
- Calling a confidential VM "attested" when nobody checks the report, or releasing keys without binding them to the report's public key.
- Leaving debug mode allowed, or the GPU in devtools mode, "temporarily".
- Treating split learning as anonymisation: activations and gradients are derived personal data.

---

## 7. Interview preparation

<details><summary><b>Q1. Explain differential privacy and epsilon to a product manager.</b></summary>We add carefully sized random noise so that results look almost the same whether or not any one customer is in the data. Epsilon is how much "almost": smaller means more privacy and more noise. Every query spends some of a fixed budget; when it is gone we stop answering, otherwise repeated questions would average the noise away.</details>

<details><summary><b>Q2. Is federated learning private?</b></summary>It keeps raw data on the clients, which helps with data-transfer rules, but updates can leak training data (gradient inversion, membership inference) and clients can poison the model. For real privacy add secure aggregation and differential privacy; for integrity add robust aggregation, client attestation and update checks.</details>

<details><summary><b>Q3. When would you choose homomorphic encryption over confidential computing?</b></summary>HE when you cannot trust any hardware vendor or operator and the computation is small enough to afford the large overhead, for example scoring an encrypted input with a simple model. Confidential computing when you need near-native performance for large models and can accept trust in the hardware and its attestation, plus side-channel risk.</details>

<details><summary><b>Q4. What are the limits of k-anonymity?</b></summary>Groups can share the same sensitive value (homogeneity), attackers can use background knowledge or other datasets, multiple releases can be combined, and with many attributes almost everyone is unique. Use it only with other controls, or prefer DP for published statistics.</details>

<details><summary><b>Q5. SHAP vs LIME?</b></summary>Both explain individual predictions. SHAP assigns each feature a share based on Shapley values; contributions sum to the difference from the baseline and are consistent, but it is expensive and assumes a baseline. LIME fits a simple local model around the input; it is flexible but can give different answers on different runs. Neither proves the model is fair.</details>

<details><summary><b>Q6. What does GDPR Article 22 require, and how does XAI help?</b></summary>For solely automated decisions with legal or similarly significant effects: a valid basis (contract necessity, law, or explicit consent), safeguards including human intervention and the right to contest, and meaningful information about the logic. Attributions and counterfactuals help give per-decision reasons and recourse, and help the human reviewer do a real review.</details>

<details><summary><b>Q7. How can explanations create security risk?</b></summary>They leak more information per query, helping model extraction and membership inference; they can be manipulated to hide unfair behaviour; and zero weights on protected attributes can hide proxies. Rate-limit and authenticate explanation access and test fairness on outcomes.</details>

<details><summary><b>Q8. Which US AI policy documents would you not cite anymore?</b></summary>Executive Order 14110 (revoked on 20 January 2025) and the Blueprint for an AI Bill of Rights as current policy. Cite the current executive orders and OMB memos after checking them, and NIST AI RMF and the NCSC/CISA secure AI development guidelines as voluntary references.</details>

<details><summary><b>Q9. A customer invokes the right to erasure. Their data was in a fine-tuning set. What do you do about the model?</b></summary>Delete the source records and every live copy first (database, index, logs, eval sets). For the model, the only exact options are retraining without the data, or retraining just the affected shard if it was trained SISA-style. Approximate unlearning is cheaper but has no formal guarantee, so I would only use it with verification: canary exposure and membership tests on the forget set, extraction probes, and a retain-set quality check, recorded with the model version. I would also list the derivatives (distilled or quantised variants, caches) and agree with the DPO what we tell the person and by when the retrained model ships. Long term: keep personal data in retrieval, not in weights.</details>

<details><summary><b>Q10. Does the GDPR give a right to explanation?</b></summary>Not under that name in an article. Art 22(3) gives the right to human intervention, to express a view and to contest; Recital 71 mentions obtaining an explanation but is not binding on its own. Art 13(2)(f), 14(2)(g) and 15(1)(h) require meaningful information about the logic involved, and in C-203/22 Dun & Bradstreet Austria (27 February 2025) the CJEU held that this means describing the procedure and principles actually applied, so the person understands which of their data were used and how; handing over the algorithm is not enough. The EU AI Act Art 86 adds an explicit right to explanation for certain high-risk decisions.</details>

<details><summary><b>Q11. What did the CJEU decide in SCHUFA (C-634/21), and why does an AI vendor care?</b></summary>That a credit bureau's score is itself an automated individual decision under Art 22(1) when the client gives it a determining role in granting a contract. So a vendor whose score drives a client's decision is in scope of Art 22, not just the client: it needs a valid exception, safeguards and meaningful information. "The bank makes the decision" is no longer a safe answer.</details>

<details><summary><b>Q12. What does a TEE not protect?</b></summary>The code inside (it protects a leaky program faithfully), side channels, availability (the host can stop it), data after it leaves unencrypted, debug-mode instances, and what the model reveals in outputs. You also trust the hardware vendor and the attestation service.</details>

<details><summary><b>Q13. Walk me through attestation-gated key release for model weights.</b></summary>Weights are encrypted at rest. The confidential VM requests a nonce from the key broker, the hardware signs a report with the measurement, debug flag, TCB version, the nonce and a hash of the VM's public key (plus GPU evidence if a GPU is used). The broker verifies the signature chain to the vendor, the nonce, the measurement against the allowlist, debug off, minimum TCB, the key binding and the GPU mode, then wraps the key to that public key and logs the decision. Examples: Azure Key Vault Secure Key Release with Azure Attestation claims; AWS KMS key policies with RecipientAttestation condition keys for Nitro Enclaves.</details>

<details><summary><b>Q14. Split learning vs federated learning?</b></summary>Federated: every client trains the full model and sends updates, which are averaged. Split: the network is cut at a layer; the client runs only the first layers and sends activations, the server runs the rest and returns gradients. Split suits weak clients and hides the full model, but activations can be inverted (especially with a shallow cut), labels can leak through gradients, and a malicious server can hijack the client's layers. Ask what crosses the wire and test it.</details>

---

## 8. Checklist (definition of done)

- [ ] I can pick a PET for three use cases and state what it does not protect.
- [ ] I ran `ppml_xai_demo.py` and explained the averaging attack and the refusal.
- [ ] I can explain why one poisoned client breaks the mean but not the median, and when the median fails.
- [ ] I can produce reason codes and a counterfactual for one decision and justify the feature restrictions.
- [ ] My DPIA lists PETs considered, chosen and rejected, with reasons.
- [ ] I can explain exact vs approximate machine unlearning, and how I would verify an unlearning claim (exposure, membership, extraction probes).
- [ ] I can explain what crosses the wire in split learning and what to test.
- [ ] I can list what a TEE does not protect and the seven fields a key broker should check; I ran `attested_key_release.py` and explained why the naive broker leaks.
- [ ] I can state what SCHUFA and Dun & Bradstreet Austria decided, and correct "GDPR Art 22 right to explanation".
- [ ] `python -m pytest 08-ai-compliance` passes.

---

## 9. References

- Dwork and Roth, *The Algorithmic Foundations of Differential Privacy* (free): https://www.cis.upenn.edu/~aaroth/privacybook.html
- NIST SP 800-226, Guidelines for Evaluating Differential Privacy Guarantees: https://csrc.nist.gov/pubs/sp/800/226/final
- OpenDP: https://opendp.org/ · Opacus (DP-SGD): https://opacus.ai/
- Zhu, Liu and Han, "Deep Leakage from Gradients" (NeurIPS 2019); Bagdasaryan et al., "How To Backdoor Federated Learning" (AISTATS 2020)
- UK ICO guidance on privacy-enhancing technologies: https://ico.org.uk/
- Confidential Computing Consortium: https://confidentialcomputing.io/
- SHAP: https://github.com/shap/shap · LIME: https://github.com/marcotcr/lime · Captum: https://captum.ai/ · DiCE: https://github.com/interpretml/DiCE · AIX360: https://github.com/Trusted-AI/AIX360
- Slack et al., "Fooling LIME and SHAP" (AIES 2020)
- EU AI Act (Art 13, 14, 50, 86): https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- UK NCSC, CISA and partners, *Guidelines for Secure AI System Development* (Nov 2023): https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development
- NIST AI RMF (MEASURE 2.8–2.10): https://www.nist.gov/itl/ai-risk-management-framework
- NIST CSRC glossary, *machine unlearning* (citing NIST AI 100-2 E2025): https://csrc.nist.gov/glossary/term/machine_unlearning
- Bourtoule et al., *Machine Unlearning* (SISA training; IEEE S&P 2021): https://arxiv.org/abs/1912.03817
- Maini et al., *TOFU: A Task of Fictitious Unlearning for LLMs* (2024): https://arxiv.org/abs/2401.06121 · Li et al., *The WMDP Benchmark* (2024): https://arxiv.org/abs/2403.03218
- EDPB, Opinion 28/2024 on certain data protection aspects related to the processing of personal data in the context of AI models (17 December 2024): https://edpb.europa.eu/system/files/2024-12/edpb_opinion_202428_ai-models_en.pdf
- GDPR Art 17 (right to erasure): https://eur-lex.europa.eu/eli/reg/2016/679/oj · India DPDP Act 2023, s.12 (correction and erasure): https://www.indiacode.nic.in/bitstream/123456789/22037/2/a2023-22.pdf
- CJEU, C-634/21 *SCHUFA Holding (Scoring)*, 7 December 2023, press release 186/23: https://curia.europa.eu/jcms/upload/docs/application/pdf/2023-12/cp230186en.pdf · judgment on EUR-Lex: https://eur-lex.europa.eu/eli/C/2024/913/oj/eng
- CJEU, C-203/22 *Dun & Bradstreet Austria*, 27 February 2025, press release 22/25: https://curia.europa.eu/jcms/upload/docs/application/pdf/2025-02/cp250022en.pdf · judgment on EUR-Lex: https://eur-lex.europa.eu/eli/C/2025/2041/oj/eng
- Vepakomma, Gupta, Swedish and Raskar, *Split learning for health* (2018): https://arxiv.org/abs/1812.00564 · Pasquini, Ateniese and Bernaschi, *Unleashing the Tiger: Inference Attacks on Split Learning* (ACM CCS 2021): https://arxiv.org/abs/2012.02670
- IETF RFC 9334, Remote ATtestation procedureS (RATS) Architecture: https://www.rfc-editor.org/rfc/rfc9334
- Confidential Computing Consortium, *A Technical Analysis of Confidential Computing* (v1.3): https://confidentialcomputing.io/wp-content/uploads/sites/10/2023/03/CCC-A-Technical-Analysis-of-Confidential-Computing-v1.3_unlocked.pdf
- Microsoft Learn, Secure Key Release with Azure Key Vault and Azure Confidential Computing: https://learn.microsoft.com/en-us/azure/confidential-computing/concept-skr-attestation
- AWS KMS condition keys for AWS Nitro Enclaves: https://docs.aws.amazon.com/kms/latest/developerguide/conditions-nitro-enclaves.html · Nitro Enclaves cryptographic attestation with KMS: https://docs.aws.amazon.com/enclaves/latest/user/kms.html
- NVIDIA confidential computing deployment guide, attestation step: https://docs.nvidia.com/confidential-computing/virtual-machines/v1.0.0/deployment-guide/attest · NVIDIA trusted computing solutions: https://docs.nvidia.com/nvtrust

---

**Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World* (Omar Santos, 4th ed., Pearson): chapter 16 ("Privacy-Preserving Techniques in AI" and "Leveraging AI to Enhance Privacy Protections") and chapter 17 ("Explainable AI (XAI)", "Tools for XAI" and "Guidelines for Secure AI System Development"). Read its chapter 17 US-policy sections with the "outdated" box above in mind.
