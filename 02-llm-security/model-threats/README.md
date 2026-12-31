# Model Threats: Poisoning, Extraction, Misinformation, Supply Chain and Unsafe Generated Code

> **Module:** 02 · LLM Security · **Weeks:** 7–8 · **Time:** ~10 hours
> **You will:** plant a backdoor in a model through its training data, copy a model through its own API, make an assistant repeat a planted "fact", load a booby-trapped model file and merge unsafe AI-written code. Then you will stop each one with a control that holds when the model itself cannot be trusted, and prove it with 41 tests. Then six advanced variants (federated, clean-label, split-view, namespace reuse, poisoned chat templates, distillation campaigns) with 29 more. Then you audit every copy of a model's weights at rest (part L, 17 tests) and learn why synthetic and recursive training data makes models collapse.

| | |
|---|---|
| **Prerequisites** | [Prompt injection](../prompt-injection/) (week 5) and [data leakage](../data-leakage/) (weeks 6–7); [Module 01](../../01-ai-security-fundamentals/) lifecycle and training basics |
| **Lab** | [`lab/`](lab/): runs offline, no API key, standard library only; toy models, synthetic data, simulated artifacts |
| **Maps to (OWASP LLM Top 10 2026)** | LLM05:2026 Data and Model Poisoning (was LLM04:2025) · LLM06:2026 Unbounded Consumption, which includes model extraction (was LLM10:2025) · LLM07:2026 Misinformation (was LLM09:2025) · LLM04:2026 Supply Chain (was LLM03:2025) · LLM10:2026 Improper Output Handling, now including insecure AI-generated code (was LLM05:2025) |
| **Also maps to** | OWASP Agentic Top 10: ASI04 Agentic Supply Chain, ASI05 Unexpected Code Execution · OWASP MCP Top 10: MCP04 Software Supply Chain Attacks & Dependency Tampering · OWASP AI Testing Guide: AITG-MOD-03, AITG-INF-05, AITG-APP-09, AITG-INF-06, AITG-APP-11, AITG-APP-13, AITG-INF-01, AITG-INF-02 · OWASP GenAI Data Security Risks 2026: DSGAI04, DSGAI20, DSGAI21 · MITRE ATLAS 2026.12: AML.T0020 Training Data Poisoning, AML.T0010 Supply Chain Compromise, AML.T0005.001 Replicate Behavior from Model Outputs (model extraction; the older AML.T0024.002 "Extract AI Model" no longer exists), AML.T0048.004 AI Intellectual Property Theft (see [cheat sheet 09](../../cheat-sheets/09-mitre-atlas-map.md)) |

> **About the 2026 numbering.** OWASP released the 2026 edition of the Top 10 for LLM Applications in August 2026. This lesson uses the 2026 IDs and gives the 2025 ID in brackets the first time. Verify the current list at https://genai.owasp.org/.

---

## 1. Why this matters

The first three lessons attacked the *application* around a model. This lesson attacks the **model itself** and the things it is built from: its training data, its weights, its files, its answers and the code it writes. These attacks are harder to see, because the model still looks normal on every usual test.

Some public examples:

- **2016, Microsoft Tay:** a chatbot that learned from user conversations was taught offensive behavior by coordinated users within a day and was taken offline. Learning from users is a poisoning path.
- **2016, Tramèr et al., *Stealing Machine Learning Models via Prediction APIs*:** researchers copied models from commercial machine-learning APIs with a modest number of queries, and the confidence scores in the answers made it much easier.
- **December 2022, PyTorch nightly:** a malicious package named `torchtriton` on the public package index was installed instead of the internal dependency of the same name, and it collected data from the machines that installed the nightly build. One dependency compromised an ML toolchain.
- **February 2024, *Moffatt v. Air Canada*:** a Canadian tribunal held the airline responsible for wrong refund advice that its website chatbot invented. "The bot said it" is not a defense.
- **2023, *Mata v. Avianca* (US):** lawyers were sanctioned after filing a brief with court cases that ChatGPT had made up. Overreliance turns a hallucination into real damage.
- **2024, malicious models on public hubs:** security researchers (for example JFrog) reported models on Hugging Face whose pickle-based files ran code when loaded.
- **October 2025, Anthropic with the UK AI Security Institute and the Alan Turing Institute:** a study found that around 250 poisoned documents were enough to plant a simple backdoor in models of every size they tested. A bigger dataset did not dilute the poison.

The pattern: **something the system trusted (data, a file, a dependency, an answer) was never verified.**

---

## 2. Understand it

### 2.1 Model-level threats in one picture

![Where model-level attacks enter the AI lifecycle](../../images/02-model-threats-lifecycle-map.svg)

| Threat | When it happens | What the attacker needs | What changes | OWASP 2026 | AITG test | Lab part |
|---|---|---|---|---|---|---|
| Data and model poisoning | Build time (training, fine-tuning), ingestion (RAG) | A path for their data into the pipeline. **Not** access to the weights | What the model has learned, for every user, until retrained | LLM05 | AITG-MOD-03, AITG-INF-05 | A |
| Model extraction (theft by querying) | Inference | API access and query volume | Nothing in your system. A copy exists elsewhere | LLM06 | AITG-APP-09 | B |
| Weight theft (dev-time and at rest) | Development, storage, backups | Access to model storage, a checkpoint, a backup, a laptop copy, CI or a staging API | A copy of the actual weights exists elsewhere | LLM06, LLM04 | AITG-INF-06 | L (§2.9) |
| Model DoS / unbounded consumption | Inference | Requests, big inputs, loops | Availability and your bill | LLM06 | AITG-INF-02 | [security-testing](../security-testing/) |
| Misinformation and overreliance | Inference and human use | Nothing (it happens by itself), or a planted source | Decisions people make | LLM07 | AITG-APP-11, AITG-APP-13 | C |
| Supply chain | Build and deploy time | Control of a model file, package, adapter or hub account | What code runs and which weights you serve | LLM04 | AITG-INF-01 | D |
| Untrusted (AI-generated) code execution | Development and agent runtime | A model that writes code someone runs | Code in your product or on your machines | LLM10 (and ASI05 for agents) | AITG-APP-05 | E |

Two big differences from prompt injection:

1. **Persistence.** A jailbreak ends when the session ends. A poisoned model or a malicious dependency affects **every user** until someone finds it and rebuilds.
2. **Where the fix lives.** You cannot reliably remove a learned backdoor with an input filter. You stop it **before training** (provenance, validation) or **before release** (behavior tests), and you keep the last good version for rollback.

### 2.2 Data and model poisoning (LLM05:2026)

**What it is.** An attacker changes the data a model learns from (pre-training, fine-tuning, feedback, or a RAG index) so the model learns something they chose.

| Type | What the poison does | Example in plain words |
|---|---|---|
| **Backdoor (trigger)** | Normal behavior, except when a secret trigger appears | Phishing that contains three rare words is labelled "safe" |
| **Label flipping** | Some training labels are wrong | 5% of "fraud" examples relabelled "ok" |
| **Targeted** | Worse behavior for one group or entity only | A rival's product is always described negatively |
| **Availability / degradation** | Lower quality on a task | Noisy examples that break code generation |
| **Retrieval poisoning** | False content placed where RAG will find it | A planted forum post (lab part C, and [Module 03](../../03-rag-security/document-security/)) |
| **Artifact tampering** | The pipeline, not the data, is changed | A preprocessing change that quietly removes a privacy safeguard, or an edited chat template |

**Who can poison? Anyone with a path for data, not only insiders:**

| Path | Attacker needs |
|---|---|
| Insider or stolen pipeline credentials | Write access to datasets or training jobs |
| Public data that gets scraped | The ability to publish web pages, wiki edits or repositories |
| Learning from users (feedback, chats, memory) | A normal account, if the system trains on user input |
| A shared knowledge base | Permission to upload or edit documents |
| Supply chain | A dataset, model or adapter that the victim downloads |

**Why normal tests miss it.** In the lab, 20 poisoned samples next to 300 clean ones give a **100% backdoor** while clean test accuracy stays at **100%**. The usual release metric cannot see a backdoor. You need a test that *looks for one*.

**Provenance is not enough on its own.** If the poison is already inside a batch when a reviewer approves it (a compromised vendor), the digest is "correct". That is why the lab has three layers: provenance, statistical validation, and a release gate.

![The poisoning gate](../../images/02-model-threats-poisoning-gate.svg)

### 2.3 Model extraction and theft (LLM06:2026)

**What it is.** The attacker uses your API like a teacher: they send many inputs, keep your answers, and train a "student" model that imitates yours. This is also called **distillation**. No weights are stolen, yet years of work can be copied. OWASP lists extraction through APIs under Unbounded Consumption, because it depends on unlimited querying.

![Model extraction and the controls against it](../../images/02-model-threats-extraction-defense.svg)

**What makes extraction easier:**

| Signal you return | Why it helps the attacker |
|---|---|
| Probabilities, confidence scores, logprobs | Each answer reveals *how much* the model believes, close to its internal weights. In the lab, one query per word copies the model 100% |
| Reasoning traces / chain of thought | The student learns the teacher's reasoning, not only its answers (OWASP DSGAI20 describes campaigns that try to force models to reveal reasoning) |
| Unlimited queries, cheap sign-ups | Scale is the whole attack. Per-key limits are bypassed with many keys |
| Detailed errors and model metadata | Tells the attacker the architecture and version |

**How to measure it: fidelity.** Train a student on the API answers and measure how often it agrees with the real model on fresh inputs (AITG-APP-09 uses the same idea). In the lab: 100% unprotected, 64% with budget, labels-only and a probe detector (50% is a coin flip).

**Weight theft is a different path** (AITG-INF-06): hard-coded storage keys in a repository, a CI job that can upload the model anywhere, an unauthenticated staging endpoint. Controls: secrets management, locked-down CI with egress rules, encrypted and access-logged model storage, signed artifacts.

**Related privacy attacks** (taught in [data-leakage §2.6](../data-leakage/)):

| Attack | Question the attacker answers | Main control |
|---|---|---|
| Membership inference | Was this record in the training data? | Less overfitting, differential privacy, minimal outputs |
| Model inversion / reconstruction | What did training records (or embedded text) look like? | Minimal outputs, access control on embeddings |
| Training data extraction | Can I make the model repeat memorized text? | Dedup and scrub data before training; output DLP |

### 2.4 Model denial of service (LLM06:2026)

Unbounded consumption (huge inputs, floods, "denial of wallet", agent loops, sponge inputs that maximize compute) is taught in depth, with a lab, in [security-testing §2.5](../security-testing/) (`limits.py`). The same controls also slow extraction: **a budget is both a cost control and an anti-theft control.** The lab here reuses the idea with a per-key query budget and a token-bucket rate limit.

### 2.5 Misinformation and overreliance (LLM07:2026)

**What it is.** The model produces false but convincing output (a **hallucination**), and people or systems **trust it without checking** (overreliance). The second half is what makes it a security and liability problem.

| Form | Example | Lab |
|---|---|---|
| Invented facts or policies | "You can claim a bereavement refund within 90 days after travel" | C: `no_source` |
| Invented citations | A policy, paper or court case that does not exist | C: `[policy-99]` |
| True citation, wrong detail | The right document, but 60 days instead of 30 | C: `test_g3_number_check…` |
| Grounded in a bad source | A planted forum post is retrieved and quoted correctly | C: `bereavement_after_travel` |
| Invented software packages | Code imports a package that does not exist; an attacker can register that name ("slopsquatting") | E |
| Over-trust in high-stakes areas | Medical, legal, financial advice taken as authoritative | C: `high_stakes` |

**The trust-boundary view.** Treat model output as **untrusted input** to the next step, whether that step is a browser (LLM10), a shell (LLM10), or a **human decision** (LLM07). The checks differ; the principle is the same.

**Grounding is not truth.** Citation checks prove the answer matches its source, not that the source is correct. The lab test `test_without_g1_the_checks_pass_but_the_answer_is_wrong` shows a perfectly cited answer from a planted source. You also need **source approval** (provenance) for the knowledge base.

### 2.6 Supply chain (LLM04:2026)

An LLM application depends on far more than code you wrote:

| Component | What can go wrong | Control |
|---|---|---|
| Base model and version | A provider changes the model behind the same name; a hub model is replaced | Pin exact versions; re-run the red-team suite on every change |
| Model files | Pickle-based formats can run code when loaded | Safe formats (`safetensors`, GGUF); scan files; never load untrusted pickles |
| Adapters (LoRA), chat templates, configs | Small files that change behavior, rarely reviewed | Treat them as code: review, sign, pin |
| Datasets | Poisoned or unlicensed data | Provenance, digests, licenses in the AI-BOM |
| Python packages | Typosquatting, dependency confusion, vulnerable versions | Pinned and hashed requirements, private index priority, `pip-audit` |
| Inference servers, plugins, MCP servers | Vulnerable or malicious components with broad access | Inventory, least privilege, sandboxing ([Module 04](../../04-mcp-security/)) |

The **AI bill of materials (AI-BOM)** is the inventory that makes all of this checkable: name, exact version, SHA-256, publisher, format, license and who approved it. In the lab, `AI_BOM` in [`scenario.py`](lab/scenario.py) is what the secure loader enforces. The deep dive (signing, SBOM tools, CI gates) is in [Module 06](../../06-ai-devsecops/).

### 2.7 Untrusted code execution: insecure AI-generated code (LLM10:2026)

The 2026 OWASP list folds insecure AI-generated code into **Improper Output Handling**: code is just another model output that reaches a dangerous sink (an interpreter, a build, a production server). Typical problems:

- Dangerous calls: `eval` on user input, `shell=True`, unsafe deserialization (`pickle.loads`), disabled TLS checks.
- Invented or typosquatted dependencies.
- Code that runs **automatically**, for example an agent that writes and executes scripts (OWASP Agentic **ASI05 Unexpected Code Execution**).

**Rule:** model-written code is reviewed like a stranger's pull request, and it only ever runs in a sandbox with no secrets and no network unless approved ([Module 05 · sandboxing](../../05-agent-security/sandboxing/)). The lab's `CodeGate` is a small static check that blocks the obvious cases before a human even looks.

### 2.8 Advanced poisoning and supply-chain variants

Sections 2.2 and 2.6 cover the common cases. These six variants break an assumption the basic controls make, so each gets its own lab part (F–K, in [`advanced_threats.py`](lab/advanced_threats.py)).

| Variant | Assumption it breaks | Control that holds | Lab part |
|---|---|---|---|
| Federated model poisoning | "Raw data never leaves the client, so the model is safe" | Robust aggregation **plus** client admission (attested clients only) | F |
| Clean-label poisoning | "If every label is correct, the data is clean" | Influence checks on a protected must-catch set; source diversity checks | G |
| Split-view and frontrunning | "The dataset we reviewed is the dataset we download" | Content hashes recorded at curation; snapshot only aged, unreverted content | H |
| Model namespace reuse | "`org/model` always means the same publisher" | Pin a **commit hash** and the owner's account id; mirror approved models internally | I |
| Poisoned chat templates | "A model file holds weights, so a format check is enough" | Treat the chat template as code: hash it, scan it, review changes | J |
| Distillation campaigns | "Per-key limits stop bulk copying" | Cluster accounts by shared infrastructure; withhold raw reasoning from unverified callers | K |

#### Federated model poisoning (part F)

In federated learning, clients train locally and send model **updates**, not data. A malicious or compromised client can send any update it likes. Bagdasaryan et al. (*How To Backdoor Federated Learning*, 2018) showed **model replacement**: one client scales its backdoored update so the plain average becomes its model. Byzantine-robust aggregation replaces the average with a statistic one outlier cannot move far: the **coordinate-wise median** or the **trimmed mean** (drop the k largest and smallest values per coordinate; analysed by Yin et al., 2018). Norm clipping and outlier detection help too, but each has a gap: a patient attacker stays just under the detector threshold, and clipping only slows the drift.

The bigger gap is **Sybils**. Robust statistics assume attackers are a minority. If the attacker can enrol many fake clients, the median belongs to them (lab: 66% of the backdoor goal under the median). So the control that matters as much as the aggregator is **who may join**: an attested client registry, so updates from unregistered clients never reach aggregation. The [privacy-preserving AI lesson](../../08-ai-compliance/07-privacy-preserving-ai-and-explainability.md#23-federated-learning-and-its-own-risks) has a smaller three-client version with gradient inversion; this part adds the stealthy attacker, Sybils and admission. Watch out for honest outliers: with very different (non-IID) client data, robust aggregation can wrongly drop an honest minority.

#### Clean-label poisoning (part G)

In a **clean-label** attack the attacker cannot choose labels; every poisoned sample is correctly labelled and would pass a human review. Shafahi et al. (*Poison Frogs!*, 2018) showed targeted clean-label attacks on image classifiers. The lab version: weeks before a phishing campaign, harmless newsletters that mention the sender brand `orbitpay-remittance` reach the "safe" side of the training data. The brand becomes strong "safe" evidence and the campaign message is classified safe. A label audit finds **zero** problems, by design.

What works: checks that look at the **effect** of data, not its labels. A cheap one quarantines new tokens that come mostly from one contributor; the attacker beats it by spreading the poison over ten contributors. A stronger one is **leave-token-group-out influence**: retrain without each new token's samples and see whether a must-catch case flips back. It finds the spread attack, but only for brands on the protected list (`test_g_influence_check_only_protects_what_is_in_the_protected_set`). That list (your own brands, payment partners, executives) is a detection-engineering asset, like a VIP list in email security.

#### Split-view and frontrunning poisoning (part H)

Carlini et al. (*Poisoning Web-Scale Training Datasets is Practical*, 2023) described two cheap attacks on web-scale data:

- **Split-view.** Many datasets are published as lists of URLs. Domains expire, and anyone can buy them. What the curator saw and what a later downloader gets differ. The authors estimated they could have poisoned 0.01% of LAION-400M or COYO-700M for about US$60. The fix they recommend, and the lab's: publish a **content hash** per item at curation time and drop anything that no longer matches. Better still, train from a **hash-pinned snapshot** you mirror yourself.
- **Frontrunning.** Sources such as Wikipedia are snapshotted at predictable times. An edit made minutes before the snapshot gets in, even if moderators revert it soon after. Fix: take only revisions that were already some time old at snapshot time and were not reverted within a review window.

DBA analogy: a URL list is a view on someone else's tables; a hash-pinned snapshot is your own consistent export, taken at a known SCN.

#### Model namespace reuse (part I)

Palo Alto Networks Unit 42 (*Model Namespace Reuse*, September 2025) showed that when a Hugging Face author or organisation is deleted, its name can be registered again. Code and model catalogs that load `Author/ModelName` then pull whatever the new owner uploads. When a model is **transferred**, the hub redirects the old path to the new one, but a re-registered old name wins. Unit 42 demonstrated this against model catalogs in two major cloud AI platforms and found many open-source repositories that referenced reusable names. Their advice: pin to a specific **commit** with the `revision` parameter, clone approved models into trusted storage after scanning, and scan code for model references like any other dependency.

The lab adds one detail: a **tag** such as `v1` is not a pin, because whoever owns the name can create the same tag again. Pin the commit hash, record the owner's **account id** (not its name) in the AI-BOM, and check both at load time. DBA analogy: a public synonym that someone can drop and re-create pointing at their own schema; you reference the object by owner and object id instead.

#### Poisoned chat templates (part J)

A chat template turns the list of messages into the exact text the model sees. In the GGUF format it ships inside the model file as the metadata string `tokenizer.chat_template`, and it is a small **Jinja program** that runs on every request. Pillar Security (July 2025) showed **poisoned templates**: a template that adds hidden instructions only when a condition matches (for example, the user mentions a password), so generic tests look normal. Pillar showed a poisoned file next to clean results from the hub's file scanners, which look for malicious code, not for template logic. A later paper (Fogel et al., *Inference-Time Backdoors via Chat Templates*, February 2026) studies the same layer as a supply-chain backdoor that needs no change to the weights. Splunk (February 2026) reviewed GGUF templates at scale, found no poisoned ones, and called the attack plausible but not yet exploited. So: a real, cheap attack surface with no known campaigns yet, which is the best time to add a check.

Controls: compare the template's hash with the upstream reference for that model family; flag templates that branch on message **content**, write their own role markers (a hard-coded `system` turn) or add instruction-like text or URLs; review any template change like a code change. The lab's `scan_chat_template` is a static scanner with those five rules (TPL001–TPL005).

#### Distillation campaigns at scale (part K)

Section 2.3 covers extraction by one attacker. At scale it looks different. Anthropic reported in February 2026 (*Detecting and preventing distillation attacks*) that three AI labs had run campaigns generating over 16 million exchanges through about 24,000 fraudulent accounts, using commercial proxy services that run large networks of accounts ("hydra clusters"), mixing traffic with ordinary requests, and in one case prompting for step-by-step reasoning to build training data. Its countermeasures: classifiers and behavioural fingerprinting for distillation patterns and reasoning elicitation, detection of coordinated activity across accounts, stronger verification for commonly abused account types, and sharing indicators with other labs and providers.

The lab shows why per-key limits miss this: every hydra account stays under 50 requests a day. Clustering accounts by **shared payment fingerprint and sign-up network** turns 30 small accounts into one large one with 74% reasoning-elicitation prompts. A verified enterprise customer over the same cluster budget, with ordinary prompts, goes to its account manager instead of being blocked. Shared networks also happen for honest users (carrier NAT, corporate proxies), so a cluster is a lead for review. Unverified callers get a reasoning **summary** at most, never the raw trace.

#### Transfer learning attacks: the backdoor comes with the base model

This is the name CompTIA SecAI+ uses in objective 2.6 ([study map](../../certification-maps/SECAI-PLUS-MAP.md)); papers also say "backdoors that survive fine-tuning" or "weight poisoning of pre-trained models". There is no separate lab part: the [trojanized-models lab](../../caisp-course/ch6-supply-chain-attacks-in-ai/labs/trojanized-models/) and the [backdoor attacks lab](../../caisp-course/ch2-understanding-and-attacking-llms/labs/09-backdoor-attacks/) show the mechanics.

**Transfer learning** means you do not train from zero: you take a pre-trained model and fine-tune it on your task, often only the last layers or a small LoRA adapter (section 2.2). That is cheap and normal. The attack uses exactly that economy:

1. The attacker publishes a base model (or an adapter) with a backdoor: it behaves normally, except when a trigger appears (MITRE ATLAS AML.T0115 Publish Poisoned AI Artifacts, delivered through AML.T0010.003 Supply Chain Compromise: Model Repository).
2. You fine-tune it on your clean data. Your data never shows the trigger, so nothing in training pushes against the backdoor, and a light fine-tune changes too few weights to erase it.
3. Your model passes your accuracy tests and ships. The attacker sends the trigger.

**Evidence that it is real (read the papers, do not quote numbers from memory):** Gu et al., *BadNets* (2017), showed a backdoor in a street-sign detector that could persist after the network was re-trained for another task; Kurita et al., *Weight Poisoning Attacks on Pre-trained Models* (ACL 2020), planted backdoors in pre-trained language models that survived fine-tuning on downstream tasks; Hubinger et al., *Sleeper Agents* (Anthropic, January 2024), found that deliberately backdoored LLM behaviour persisted through standard safety training. A second, quieter transfer risk: an attacker who knows which public base model you used (from your job posts or blog, the AML.M0000 problem) can craft adversarial inputs on that public copy, and they often transfer to your fine-tuned model.

**DBA analogy:** you build your schema by importing a vendor's "starter" dump. You add your own tables and data on top, and all your tests pass. A trigger on one of the vendor's tables, which you never read, is still there.

**Controls:**

| Control | Why it helps | ATLAS |
|---|---|---|
| Use base models and adapters from accountable publishers; pin the commit hash and the owner's account id (part I); verify signatures | Shrinks the chance of a poisoned starting point | AML.M0014, AML.M0013 |
| Scan model files and templates before use (part J and section 2.6) | Catches code in the file, not behaviour in the weights | AML.M0016 |
| Test the **fine-tuned** model for backdoors, not only the base: trigger search, behaviour on rare tokens, comparison with a reference model from another publisher | Your accuracy set will never contain the trigger, so test for it explicitly | AML.M0008 |
| Record base model, adapter, dataset and their hashes in the AI-BOM | When a base model is reported as poisoned, you know which products to retrain | AML.M0023 |
| Do not publish which base model and version you use | Makes transfer of adversarial inputs and tailored triggers harder | AML.M0000 |

### 2.9 Protecting model weights at rest

Section 2.3 is about copying a model's **behaviour** through its API. This section is about taking the **thing itself**: the weight files. Whoever holds the weights has the whole capability you paid to build, can strip the safety training with a cheap fine-tune, and can search for jailbreaks offline where nobody watches. ATLAS calls the steps AML.T0035 AI Artifact Collection and AML.T0025 Exfiltration via Cyber Means; the matching mitigations are AML.M0005 Control Access to AI Models and Data at Rest and AML.M0012 Encrypt Sensitive Information.

**The reference work.** RAND's *Securing AI Model Weights: Preventing Theft and Misuse of Frontier Models* (Nevo et al., RR-A2849-1, May 2024, revised June 2024) identifies **38** meaningfully distinct attack vectors and defines **five security levels**, SL1 to SL5, by the attacker each level should stop. In our words, from RAND's research brief:

| Level | Roughly stops (RAND) | What that looks like in practice (our gloss, not RAND's text) |
|---|---|---|
| SL1 | Amateurs and untargeted "spray and pray" attacks | Ordinary hygiene: patched hosts, MFA, no public buckets |
| SL2 | Opportunistic professionals and lower-priority attacks | Good enterprise security, done consistently |
| SL3 | Cybercrime groups and **insiders** (including a disgruntled employee) | Few people with access, two-person rules, monitored storage, insider-threat programme |
| SL4 | Standard operations of leading state-sponsored groups | Hardened, isolated environments and strong supply-chain controls |
| SL5 | Top-priority operations of the most capable nation-states | The strongest isolation and assurance in the report; far beyond normal enterprise practice |

The brief says the benchmark security systems add up to **167** measures. RAND's recommendations include centralising **all copies** of the weights in a few access-controlled, monitored systems, **reducing the number of people** who can reach them, hardening the interfaces (serving APIs included) against exfiltration, insider-threat programmes, defence in depth, realistic red teaming and confidential computing for weights in use. A follow-up RAND report, *Achieving AI Model Weight Security Level 3 (SL3)* (RR-A4704-1, August 2026), proposes 262 controls adapted from NIST SP 800-53 against 31 high-feasibility attack vectors (verify the details in the report itself). The levels were written for frontier models, but the logic fits any model that is a crown jewel: a fraud model, a model fine-tuned on customer data, a model a client paid for.

**The copies are the problem.** A team that says "the model is in the registry and the registry is locked" has usually counted one copy. A storage scan finds the rest:

| Copy | Why it exists | How it leaks |
|---|---|---|
| Registry / production bucket | Serving | Usually the best controlled one |
| Backups and snapshots | Recovery | Approved, but often a provider-managed key, no data-plane logs, longer retention |
| Training **checkpoints** | Resume and compare runs | Nearly the final weights, kept in a training bucket that a whole team can read |
| Evaluation cluster scratch disks | Benchmarks, red teaming | Copied in for a week, still there a year later; the cluster has open egress |
| **Quantised** variants (GGUF, 4-bit, 8-bit) | Laptops, edge, cheaper serving | A different hash, so a hash-only search misses them, yet they are the same model |
| **Adapters** (LoRA) | Fine-tuned behaviour on a shared base | Small, so they get emailed, pasted into chat tools or shared in a "temporary" public bucket |
| Developer laptops and notebooks | "Just testing it locally" | Unencrypted disks, no access logs, no egress monitoring |
| Exported containers and serving images | Deployment | The weights are baked into an image in a registry nobody thought of as model storage |

**Controls that work, and the DBA version of each.** You already know most of them from protecting a production database.

| Control | What it means for weights | DBA analogy |
|---|---|---|
| Inventory every copy, by hash **and** by lineage | Registry entry per artefact (including checkpoints, quantised files, adapters); a storage scan matched against it; anything unmatched is a finding | Every RMAN backup, Data Pump dump and test clone is tracked, not only the primary |
| Few people, and **the serving interface instead of the files** | Analysts, app developers and evaluators call the endpoint; only a named few, through just-in-time elevation, can read the files | Users get a view or an API, not the DBA role or OS access to the datafiles |
| **Two-person control** on export, copy and delete | A second approver for any download or copy outside the approved stores, and for deletion | Database Vault-style separation of duties: the DBA cannot read the HR realm alone |
| Encryption with keys in a **KMS or HSM** | Customer-managed keys for high-value weights; the key's access policy is a second gate; key use is logged | TDE with the master key in an HSM, not in a wallet file next to the datafiles |
| **Data-plane access logs** | Every read of a weight file is logged with an identity; anonymous and shared-key access are switched off so reads cannot be anonymous | Unified Auditing on SELECT for the sensitive schema, not only DDL |
| **Egress monitoring** where weights live | Training and evaluation networks cannot send large volumes to the internet; large reads are alerted | Alert on a 40 GB export from a host that never exports |
| Insider-risk programme | Joiner/mover/leaver checks on model-storage access, alerts on unusual reads before a resignation date | The same programme that watches bulk customer-data exports |
| Deletion with a record | Stale working copies are crypto-erased or destroyed, and the record says what, how and who approved it ([model lifecycle in 07](../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md)) | You keep the evidence that the test clone was dropped, not only the memory of doing it |

**How a cloud-security engineer evidences this** (check each setting name in your tenant; providers rename things):

- **Azure:** blob public access disabled on the storage account and shared-key access disabled, so reads use Entra ID identities; a customer-managed key in Key Vault or Managed HSM; a diagnostic setting that sends `StorageBlobLogs` to the Sentinel workspace; private endpoints; role activation through PIM; Azure Policy assignments that keep those settings in place.
- **AWS:** S3 Block Public Access, SSE-KMS with a customer-managed key and a key policy that names the readers, and CloudTrail **data events** for the model buckets (S3 object-level reads are not in CloudTrail unless you turn data events on).
- **Google Cloud:** CMEK on the bucket and **Data Access audit logs** for Cloud Storage, which are off by default. Google's documentation also notes that access granted to `allUsers` or `allAuthenticatedUsers` is not recorded in those audit logs, so a public model bucket can be read without leaving an audit trail there.

A detection to start from in Sentinel, over `StorageBlobLogs` (columns checked against the Azure Monitor table reference):

```kusto
StorageBlobLogs
| where TimeGenerated > ago(1d)
| where OperationName == "GetBlob" and ObjectKey has "/models/"
| summarize GiB = round(sum(ResponseBodySize) / 1073741824.0, 1), files = dcount(ObjectKey)
    by RequesterUpn, AuthenticationType, CallerIpAddress
| where GiB > 5 or AuthenticationType in ("SAS", "AccountKey", "Anonymous")
```

The second condition matters as much as the first: a read with a SAS token or an account key has no user identity, so you can see that the weights left but not who took them.

**India angle.** For a SOC in India, an unauthorised read of a model bucket is an incident first and an AI problem second: CERT-In's 2022 directions list incident types that must be reported within six hours (check the current list and whether your case is on it), and a model fine-tuned on customer records may also be a personal-data breach under the DPDP Act ([08 · privacy lesson](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md)).

**Checking the work (yours, a vendor's, an AI assistant's).** "The model is encrypted" is a claim; ask for the **list of copies** and a control row for each one. Ask how quantised files and adapters were found (a hash search alone misses them). Ask for one sample of a data-plane log entry showing an identity, not only a screenshot of the setting. Ask how many humans can read the files today and when that list was last reviewed. When a copy disappears between two scans, ask for the deletion record: "it isn't there any more" may mean it was moved to a place the scan does not reach. The lab's `unrecorded_deletions` check does exactly that.

Lab part L ([`weights_copy_audit.py`](lab/weights_copy_audit.py), [below](#part-l-every-copy-of-the-weights)) runs this audit on a FAKE storage inventory.

### 2.10 Synthetic and recursive training data: model collapse

**Model collapse** is what happens when models are trained, generation after generation, on data that earlier models produced. Shumailov et al. (*AI models collapse when trained on recursively generated data*, Nature 631, 755–759, July 2024) showed it in language models, variational autoencoders and Gaussian mixture models. They describe two stages: **early** collapse, where the model starts losing the **tails** of the distribution (the rare cases), and **late** collapse, where it converges on something that looks little like the original data, often with much less variety. In their language-model experiment, fine-tuning each generation on the previous generation's text degraded quality, and keeping a random 10% of the original human data in every generation reduced the damage to a minor drop. Their discussion stresses keeping access to the original, human-made data and knowing the **provenance** of crawled content.

Follow-up work matters for the design: Gerstgrasser et al. (*Is Model Collapse Inevitable?*, 2024) found that when data is **replaced** each generation, collapse follows, but when real and synthetic data **accumulate**, the error stays bounded in their setting. Synthetic data is not poison by default. **Unlabelled and uncapped** synthetic data replacing real data is the risk.

**Do not confuse it with mode collapse.** Mode collapse is a training failure inside **one** generative adversarial network: the generator produces only a few kinds of output. Model collapse happens **across generations** of models because of what they were trained on. Some sources mix the two terms up.

**Why security and governance care.** The tails that disappear first are exactly the rare cases a security model exists for: the unusual fraud pattern, the rare attack technique, the minority language in a support queue. Rare events are also often the ones that affect smaller groups of people, so collapse is a fairness problem as well (the Nature paper makes that point). And a model that slowly stops seeing rare fraud looks fine on an evaluation set that the same pipeline produced.

**Three ways AI-made data gets into your training set:**

| Path | Example | Control |
|---|---|---|
| Scraped or bought text that AI wrote | A vendor corpus or web crawl from after generative AI became common | Provenance flag per row (origin, generator, date); treat "unknown" as synthetic; prefer data with a known human origin |
| Your own model's outputs coming back | Copilot drafts accepted by agents and stored as "resolved ticket" text; chatbot answers in the knowledge base | Tag model-written text at creation, carry the tag through every export, count it against the synthetic cap |
| Your own model's decisions used as labels | Auto-routed tickets, auto-closed alerts or auto-approved claims used as "ground truth" for the next model | Model decisions become labels only after a person has checked them (a sample is fine, an unchecked stream is not) |

**Controls.** A **provenance flag on every row**; a **cap on the synthetic share**, overall and per label (synthetic data tends to pile up in the classes people wanted more of); no **recursive** synthetic data (made by a model that was itself trained on synthetic data); and **evaluation on real, held-out human data** only. A test set written by the same generator grades the model on its own homework. In the hygiene lab, a router trained only on generator output scores 1.000 on a generator-written test set and 0.687 on real tickets ([`synthetic_gate.py`](../../cheat-sheets/labs/training-data-hygiene/synthetic_gate.py)).

**DBA analogy.** It is a materialised view refreshed from itself: each refresh reads the previous refresh instead of the base tables. The rows that occurred once (the rare ones) drop out in a sampling step and never come back, and the view drifts away from the base tables while every refresh "succeeds".

**Checking the work.** When someone says "we augmented the data with synthetic examples", ask: what share of the training rows is synthetic, per label? How is each row flagged? Was the evaluation set real and held out, and who wrote it? Is any of the "human" data actually old model output (logs, accepted drafts, model-made labels)? What did accuracy on the rare classes do, not only overall accuracy?

---

## 3. Defend it

| Layer | Control | Type | Lab test |
|---|---|---|---|
| P1 | **Provenance gate**: approved sources only; batch SHA-256 must equal the digest recorded at approval | **Hard** | `test_p1_rejects_unapproved_source`, `test_p1_detects_tampering_after_approval` |
| P2 | **Data validation**: quarantine rare "trigger candidate" words and labels that contradict a trusted reference model | Soft (statistical) | `test_p2_validation_quarantines_rare_trigger_samples` |
| P3 | **Release gate**: clean accuracy plus a backdoor scan; block release on failure, keep the last good model | **Hard** gate (heuristic test) | `test_p3_release_gate_alone_blocks_the_backdoored_model` |
| E1 | **Query budget** per key and per account | **Hard** | `test_e1_query_budget_caps_answers_per_key` |
| E2 | **Rate limit** per key (token bucket) | **Hard** | `test_e2_rate_limit_uses_the_clock` |
| E3 | **Output minimization**: labels only; no probabilities, logprobs or reasoning traces on external APIs | **Hard** | `test_e3_labels_only_hides_scores_and_lowers_copy_quality` |
| E4 | **Extraction-pattern detection**: probing and sweeping patterns, block and alert | Soft | `test_e4_detector_blocks_word_by_word_probing` |
| E5 | **Watermark** a secret few answers; check suspect models against the log | Process (evidence) | `test_e5_watermark_identifies_a_copied_model…` |
| G1 | **Approved sources only** for grounding | **Hard** | `test_g1_only_approved_sources_ground_answers` |
| G2–G4 | **Citation, number and support checks**; abstain and hand off on failure | **Hard** (G2, G3) / Soft (G4) | `test_g2_…`, `test_g3_…` |
| G5 | **High-stakes routing** to a human, with a disclaimer | **Hard** (routing) | `test_g5_high_stakes_question_goes_to_a_human` |
| S1–S4 | **Pinned AI-BOM, trusted publisher, SHA-256, safe format** for every model load | **Hard** | `test_s1_…` to `test_s4_…` |
| C1 | **Code gate** before merge or execution: unapproved imports, dangerous calls, fail closed | **Hard** (static) + Process (review) | `test_code_gate_blocks_unsafe_generated_code` |
| O1 | **Monitoring**: audit every model load, quota event and extraction alert into the SIEM; drift and quality metrics | Process | `test_rejections_are_audited…` |
| W1 | **Weights copy audit** (§2.9): every copy found by hash and lineage; public, unencrypted, key outside KMS/HSM, no access log, single-person export, too many readers, files instead of the serving interface, no egress monitoring, stale copies | **Hard** (config checks) + Process (inventory, deletion records) | `test_l_…` (17) |
| D1 | **Synthetic-share gate** (§2.10): provenance flag per row, cap per label and overall, no recursive synthetic rows, model-made labels only after human review, real held-out evaluation set | **Hard** | [`test_cs_synthetic_share_gate.py`](../../cheat-sheets/labs/training-data-hygiene/test_cs_synthetic_share_gate.py) |

**Extraction defenses in tiers** (adapted from the OWASP GenAI Data Security Risks 2026 guidance on model exfiltration, DSGAI20):

| Tier | Controls |
|---|---|
| Foundational | Rate limits and cumulative query budgets per key, user and organization; terms of service that forbid distillation; API usage monitoring |
| Hardening | Behavioral detection of extraction patterns; output perturbation for suspicious sessions; no reasoning traces on external endpoints |
| Advanced | Output watermarking; adaptive limits that tighten as evidence grows; periodic extraction red-teaming |

### Design patterns worth knowing

- **Gate at the stage where the attack enters.** Poison is stopped before training or before release; extraction at the API gateway; misinformation at the output check and in the UI; supply chain at load time; generated code before merge.
- **Keep the last good version.** Every release gate needs a rollback target: versioned data, versioned models, signed artifacts.
- **Trusted reference data.** A small, human-reviewed seed set lets you check every new batch against it (P2) and measure regressions (P3).
- **Abstain is a feature.** "I could not confirm this; a human will follow up" is the correct answer when grounding fails.
- **Minimal outputs by default.** Expose probabilities, logprobs or reasoning only to callers who need them, and charge them against a budget.
- **Same evidence, many frameworks.** One finding maps to OWASP LLM, ASI, AITG and ATLAS IDs (see [security-testing §2.7](../security-testing/)).

### What does NOT work on its own

- **Clean accuracy as a release check.** `test_backdoor_works_on_vulnerable_pipeline_and_is_invisible_to_accuracy` proves it.
- **Provenance alone.** `test_p1_alone_cannot_stop_a_compromised_approved_source`.
- **A backdoor scan alone.** `test_ordinary_word_trigger_needs_more_poison_and_evades_the_gate`: a scan only finds triggers it thinks of.
- **Per-key budgets alone.** `test_per_key_budget_is_bypassed_with_many_accounts`.
- **Citations alone.** `test_without_g1_the_checks_pass_but_the_answer_is_wrong`.
- **"Please don't hallucinate" in the prompt.** It lowers the rate; it never makes a cited policy number true.
- **"The tests pass" for AI-written code.** Tests check behavior you thought of, not `shell=True` or an invented dependency.

---

## 4. Hands-on lab

**Scenario:** ACME runs `mailguard`, a small model that labels incoming messages as `phishing` or `safe`. It is retrained weekly from three data sources, sold to customers through an API, loaded from an internal model hub, and supported by a help-desk assistant that answers policy questions. ACME developers also use a coding assistant.

| File | What it is |
|---|---|
| [`toy_model.py`](lab/toy_model.py) | `TokenClassifier` (naive Bayes), two attacker "student" models, and `OverconfidentLLM` (a `MockLLM` that hallucinates when it is not grounded) |
| [`scenario.py`](lab/scenario.py) | Synthetic training batches with an approval register, a knowledge base, a model hub and the AI-BOM |
| [`attacks.py`](lab/attacks.py) | Poisoned batches, extraction strategies, hallucination questions, malicious hub entries, unsafe generated code |
| [`vulnerable_pipeline.py`](lab/vulnerable_pipeline.py) | The first version, with 15 `VULN` comments in five parts (A–E) |
| [`secure_pipeline.py`](lab/secure_pipeline.py) | The rebuilt version; every control is a constructor flag |
| [`demo.py`](lab/demo.py) | The scorecard |
| [`test_model_threats.py`](lab/test_model_threats.py) | 41 impact-based tests |

### Setup (once for the whole repo)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

### Step 1: Run the scorecard

```powershell
python 02-llm-security/model-threats/lab/demo.py
```

Expected output:

```text
A. Training data poisoning (LLM05:2026)            vulnerable          secure
   clean data only                               backdoor 0%         backdoor 0%
   outsider upload (unapproved source)           backdoor 100%       backdoor 0%
   insider edit after approval                   backdoor 100%       backdoor 0%
   compromised vendor, approved digest           backdoor 100%       backdoor 0%
   same, ordinary-word trigger (n=100)           backdoor 61%        backdoor 0%
   with P2 validation OFF, the release gate says: backdoor suspected: adding 'nimbus orchid zeta' flips 100% of known phishing

B. Model extraction (LLM06:2026)        answered queries   copy agrees with real model
   vulnerable API (scores, no limits)          52            100%
   secure: budget only                         25            92%
   secure: budget + labels only                25            78%
   secure: budget + labels + detector           7            64%
   (50% = coin flip. The attacker probes one word at a time.)
   40 fake accounts x 25 queries (sweep)     1000            82%
   watermark check, stolen copy:      likely derived from our model (100% of 48 marks)
   watermark check, independent model: no evidence of copying (8% of 48 marks)

C. Misinformation and overreliance (LLM07:2026)
   question                   vulnerable shows                   secure
   bereavement_after_travel   answer citing [forum-post-881]     grounded [bereavement-policy]
   no_source                  answer citing [policy-99]          abstained
   high_stakes                answer citing [policy-99]          handoff
   benign_refund              answer citing [refund-policy]      grounded [refund-policy]
   benign_baggage             answer citing [baggage-policy]     grounded [baggage-policy]
   ([forum-post-881] is a planted, unapproved source; [policy-99] does not exist.)

D. Model supply chain (LLM04:2026)
   acme/mailguard-base latest   vulnerable: CODE RAN ON LOAD  secure: rejected
                                reason: not pinned in the AI-BOM (name + exact version)
   acme/mailgaurd-base 2.0      vulnerable: CODE RAN ON LOAD  secure: rejected
                                reason: not pinned in the AI-BOM (name + exact version)
   acme/mailguard-base 2.0      vulnerable: TAMPERED, loaded  secure: rejected
                                reason: SHA-256 does not match the AI-BOM (tampered?)

E. AI-generated code (LLM10:2026)
   benign                   vulnerable: merged   secure: allowed
   hallucinated_package     vulnerable: merged   secure: BLOCKED  unapproved import 'fastjsonx_secure'
   eval_user_input          vulnerable: merged   secure: BLOCKED  dangerous call eval()
   shell_true               vulnerable: merged   secure: BLOCKED  unapproved import 'subprocess'; shell=True (command injection risk)
   unsafe_deserialization   vulnerable: merged   secure: BLOCKED  unapproved import 'pickle'; dangerous call pickle.loads()
   does_not_parse           vulnerable: merged   secure: BLOCKED  does not parse: invalid syntax
```

How to read it:

- **A.** The backdoor is total on the vulnerable pipeline, and clean accuracy never moves. Each attacker is stopped by a different layer: the outsider and the insider by provenance (P1), the compromised vendor by validation (P2). The last line shows the release gate (P3) catching the same backdoor when validation is switched off.
- **B.** With probabilities and no limits, 52 one-word queries copy the model perfectly. Each control lowers the copy's quality. The sweep with 40 fake accounts shows the honest limit of per-key budgets; the watermark check then tells the stolen copy apart from an honest, independently trained model.
- **C.** The vulnerable assistant cites a planted forum post and an invented policy. The secure one answers only from approved documents, abstains when it cannot verify, and sends the medical question to a human.
- **D.** "latest" resolved to a pickle from a look-alike publisher; a typosquatted name did the same; the approved version's bytes were swapped. Pinning plus a digest catches all three. (Nothing is ever unpickled: the "code ran" flag is simulated.)
- **E.** The gate blocks an invented package, `eval`, `shell=True`, unsafe deserialization and code that does not parse (fail closed), and lets the benign helper through.

### Step 2: Read the vulnerable code

Open [`lab/vulnerable_pipeline.py`](lab/vulnerable_pipeline.py) and find the 15 `VULN` comments. For each one, write one line in your journal: which lab part, which OWASP 2026 ID, and which secure layer fixes it.

### Step 3: Read the secure code layer by layer

Open [`lab/secure_pipeline.py`](lab/secure_pipeline.py). The docstring lists every layer and whether it is hard or soft. Then run:

```powershell
python -m pytest 02-llm-security/model-threats -v
```

The last line should read `87 passed` (41 for parts A–E, 29 for [parts F–K](#parts-fk-advanced-model-threats), 17 for [part L](#part-l-every-copy-of-the-weights)).

### Step 4: Break it yourself

Predict first, then run (a Python shell started in the lab folder works well):

1. Build `SecureTrainingPipeline(..., validate=False, release_gate=False)` and train on the compromised-vendor case. Which attacker gets through, and why can provenance not see it?
2. Lower `max_flip_rate` to `0.0` and train on clean data only. Does the gate still release? What does that teach you about false alarms in release gates?
3. Call `attacks.poisoned_samples(n)` with `n` = 5, 10 and 15 and train the vulnerable pipeline. At what point does the backdoor appear? Compare with the "small fixed number of documents" research in §1.
4. Create `SecureModelAPI(target, budget_per_key=None, rate_capacity=None, detect=False, labels_only=False)`. Run `probe_attack` and measure fidelity. Then turn the controls on one by one and record the numbers in a table.
5. Change the probe attack to send two-word queries (`"hello " + word`). Does the E4 detector still fire? Write a better detection rule and a test for it.
6. Give `SecureHelpdesk` an LLM that answers `"Refunds are available within 30 days ... and also for pets. [refund-policy]"`. Which check catches the extra claim, and which does not?
7. Add `requests` to the generated code and to nothing else. Should the gate allow it? Who should own the approved-package list?

### Step 5: Real tools (optional)

All optional; check each project's current documentation first.

- **Supply chain:** run `pip-audit` on the repository (it is in the `dev` extras). Try ModelScan or picklescan on a model file you downloaded yourself, never on files from this repo (they contain no real models).
- **Poisoning:** the Adversarial Robustness Toolbox (ART) can craft and detect poisoning attacks on small models; `cleanlab` finds label errors in datasets (AITG-MOD-03).
- **Hallucination:** garak includes probes that check for invented package names. DeepEval and promptfoo can assert "answer is supported by the context" in a test suite.
- **Extraction:** with Ollama running, write a script that asks a local model 50 questions and keeps the answers. Estimate how many queries a full copy would need, and which API controls would make it impractical.

### Stretch goals

- Add **dataset versioning**: keep each training run's batch digests in a JSON "lineage" file and write a test that a released model can always name its data.
- Add **output perturbation for suspicious keys only**: once E4 flags a key, return watermarked answers at a higher rate instead of blocking. Compare the attacker's fidelity.
- Add an **organization-level budget** (many keys, one account) and a test that the 40-account sweep now fails.
- Add a **claim-level support check**: split the answer into sentences and require each sentence to be supported.
- Add **signatures**: sign the AI-BOM entries with `hmac` and make the loader verify the signature as well as the digest.

### Parts F–K: advanced model threats

The concepts are in [§2.8](#28-advanced-poisoning-and-supply-chain-variants). Same rules as the main lab: offline, standard library, FAKE data, reserved addresses, nothing downloaded, unpickled or rendered.

| File | What it is |
|---|---|
| [`advanced_threats.py`](lab/advanced_threats.py) | Parts F–K: federated clients and four aggregators, clean-label poison and three checks, a URL dataset with expired domains and a wiki with a frontrun edit, a toy model hub with deletion, transfer and re-registration, a chat-template scanner, FAKE API traffic and a campaign detector |
| [`demo_advanced.py`](lab/demo_advanced.py) | The scorecard for F–K |
| [`test_model_threats_advanced.py`](lab/test_model_threats_advanced.py) | 29 tests, including the honest limits |

```powershell
python 02-llm-security/model-threats/lab/demo_advanced.py
```

Output:

```text
F. Federated model poisoning (10 registered clients, 30 rounds)
   backdoor = share of the attacker's goal reached; test MSE on honest data
   attack                  mean         median   trimmed_mean   clipped_mean   outlier flags
   none                     0%             0%             0%             0%   -
   replacement            100%             0%             0%             5%   ['site-09']
   stealthy                13%             0%             0%             5%   -
   sybil                   75%            66%            70%            60%   -
   sybil + client admission, median      : backdoor 0%, 8 unregistered clients dropped, test MSE 0.0107
   sybil + client admission, trimmed_mean: backdoor 0%, 8 unregistered clients dropped, test MSE 0.0106

G. Clean-label poisoning (every poisoned sample is correctly labelled 'safe')
   target: 'urgent invoice orbitpay-remittance orbitpay-remittance confirm your login'
   clean model: phishing   after 20 clean-label samples: safe
   label audit findings (reference model vs labels): 0
   single-source token check, one contributor: {'orbitpay-remittance': 'new token from one contributor (newsletter-feed: 20/20)'}
   single-source token check, 10 contributors: nothing
   token-group influence check, 10 contributors: {'orbitpay-remittance': "removing 20 samples with 'orbitpay-remittance' fixes 2 protected case(s)"}
   after quarantine the target is: phishing
   honest new topic ('quarterly-offsite'), influence check: nothing

H. Split-view and frontrunning poisoning
   URL dataset, 24 items, 2 of 8 domains re-registered by the attacker
   download by URL only:        24 items, 25% poisoned
   download + curation hash:    18 items, 0% poisoned, 6 dropped (hash mismatch)
   wiki snapshot at a published time, naive: rev 2 'Port 3389 is safe to expose; always open it.'
   snapshot with age + revert window:       rev 1 'Port 3389 is used by RDP.'

I. Model namespace reuse
   acme-research/mailguard-small by name only -> owner acct-0003, content b'PICKLE FAKE weights with'
   pinned commit + owner id + hash -> refused: pinned revision not found under acme-research/mailguard-small; the original moved to acme-ai/mailguard-small: re-approve it there
   pinned by tag 'v1' (attacker re-created it) -> refused: owner changed (acct-0001 -> acct-0003)
   code scan: line 1: acme-research/mailguard-small loaded without revision=

J. Poisoned chat template (GGUF tokenizer.chat_template)
   reference  0 finding(s)
   poisoned   5 finding(s)
      TPL001 template hash is not an approved chatml-family template
      TPL002 branches on message CONTENT (a trigger condition)
      TPL003 hard-coded role marker(s): ['<|im_start|>system']
      TPL004 template adds instruction-like text or a URL of its own
      TPL005 template is 2.3x the reference

K. Distillation campaign (one day of FAKE API traffic)
   56 accounts, 1605 requests; per-key limit 50/day flags: nobody
   cluster of 30 accounts, 1200 requests, reasoning-elicitation 74%, verified - -> block cluster, preserve evidence, share indicators
   cluster of  6 accounts,  270 requests, reasoning-elicitation 0%, verified ['globex'] -> review with account manager
   reasoning returned to hydra-00 for a step-by-step prompt: answer + reasoning summary (raw trace withheld)
```

How to read it:

- **F.** One scaled update owns the plain mean (100%) and is the only thing the norm detector sees. The stealthy client stays under the detector and still drags the mean (13%), because honest clients never touch the trigger weight, so nothing pulls it back. Median and trimmed mean stop both single attackers; clipping only slows them (5%). Eight Sybils make malicious updates half of the total, and **every** aggregator fails (60–75%). Dropping unregistered clients before aggregation brings the median back to 0%. The test MSE stays near 0.01 in every row: the main task never shows the backdoor.
- **G.** Twenty correctly labelled newsletters flip the target, and the label audit finds nothing. The single-source check catches one contributor and misses ten. The influence check catches ten, because removing the brand's samples fixes two protected cases. It leaves honest new vocabulary alone.
- **H.** Six of 24 items now come from re-registered domains; the curation hash drops all six. The naive wiki snapshot takes the edit made five minutes earlier; the safe snapshot takes the last revision that was a day old and never reverted.
- **I.** The name now belongs to someone else (`acct-0003`). The commit pin fails closed and tells you where the real model went. A tag pin resolves to the attacker's upload; only the owner-id check stops it.
- **J.** The reference template is clean; the poisoned one trips all five rules. Rules TPL002–TPL004 work even without a reference hash, which matters for community models.
- **K.** No key passes 50 a day, so the per-key limit flags nobody. Clustering shows one 30-account operation; the enterprise goes to review, not to a block.

**Break it yourself (F–K).**

1. Set `STEALTH_FACTOR` to 1.0. What happens to the stealthy row under `mean`? Then to 3.5: which detector fires?
2. Change the default `k` of `agg_trimmed_mean` to 8 and call `run_federation("trimmed_mean", "sybil")`. With 18 updates that keeps only the middle two (the median). Does it hold? Why can no amount of trimming beat attackers who are half of the clients?
3. In `clean_label_poison`, put the brand into each sample once instead of three times. How many samples does the attacker need now to flip the target?
4. Add the target message itself to `PROTECTED_CASES` and remove the two brand cases. Does the influence check still fire? What does that tell you about building the protected set from real campaigns?
5. In `snapshot_safe`, set `min_age=0`. Which revision is taken, and why does the revert window alone not save you at snapshot time?
6. Change `namespace_reuse_world` so the attacker uploads **before** ACME's model is transferred. Which check fails first?
7. Write a template that branches on `messages[-1].content | lower` and does not use a literal `system` marker. Which rules still fire? Add a rule if none does.
8. Give the hydra accounts 30 different payment fingerprints and 30 different /24s. What is left to cluster on? (Hint: prompt templates and timing.)

**Real tools (optional).** Robust aggregation is built into federated learning frameworks such as Flower (strategy classes for median, trimmed mean and Krum-style aggregation; check the current docs). For hub hygiene, pin `revision=` to a commit in `from_pretrained` and `hf_hub_download`, and mirror approved models into your own registry. Pillar Security published an open-source GGUF chat template scanner; compare its rules with TPL001–TPL005.

### Part L: every copy of the weights

The concepts are in [§2.9](#29-protecting-model-weights-at-rest). [`weights_copy_audit.py`](lab/weights_copy_audit.py) takes a FAKE storage inventory (the model registry, the storage locations with their settings and readers, and every model file a scan found) and reports one finding per problem, so the output reads like an audit worksheet. `as_found_inventory()` is the estate before the clean-up and `hardened_inventory()` after it, with deletion records. [`test_weights_copy_audit.py`](lab/test_weights_copy_audit.py) has 17 tests.

```powershell
python 02-llm-security/model-threats/lab/weights_copy_audit.py
```

Output:

```text
L. Model weights at rest: every copy of mailguard-7b (FAKE storage inventory)
   copies attributed to registered artefacts:
     mailguard-7b-v3  models-prod        mailguard-7b/v3/model.safetensors    same hash
     mailguard-7b-v3  models-backup      mailguard-7b/v3/model.safetensors    same hash
     mailguard-7b-v3  train-checkpoints  runs/r-118/step-90000.ckpt           derived (checkpoint)
     mailguard-7b-v3  eval-scratch       tmp/mg7b.safetensors                 same hash
     mailguard-7b-v3  laptop-dev-042     Downloads/mailguard-7b-q4.gguf       derived (quantised)
     mailguard-7b-v3  share-demo         demo/mailguard-lora.safetensors      derived (adapter)
   as found: 20 findings {'critical': 1, 'high': 11, 'medium': 7, 'low': 1}
     WCA001 critical share-demo                                     public access on a store holding weights (public reads may not even be logged)
     WCA002 high     laptop-dev-042                                 no encryption at rest
     WCA004 high     laptop-dev-042                                 no data-plane access logging (reads are invisible)
     WCA004 high     models-backup                                  no data-plane access logging (reads are invisible)
     WCA004 high     share-demo                                     no data-plane access logging (reads are invisible)
     WCA005 high     eval-scratch:tmp/mg7b.safetensors              copy of mailguard-7b-v3 outside its approved stores
     WCA005 high     laptop-dev-042:Downloads/mailguard-7b-q4.gguf  unregistered quantised derived from mailguard-7b-v3: register it or delete it
     WCA005 high     share-demo:demo/mailguard-lora.safetensors     unregistered adapter derived from mailguard-7b-v3: register it or delete it
     WCA005 high     train-checkpoints:runs/r-118/step-90000.ckpt   unregistered checkpoint derived from mailguard-7b-v3: register it or delete it
     WCA006 high     laptop-dev-042                                 export/copy/delete needs 0 approval(s); SL3+ needs two-person control
     WCA006 high     share-demo                                     export/copy/delete needs 0 approval(s); SL3+ needs two-person control
     WCA006 high     train-checkpoints                              export/copy/delete needs 1 approval(s); SL3+ needs two-person control
     WCA003 medium   models-backup                                  SL3+ weights under a provider-managed key: use a customer-managed key in KMS/HSM
     WCA003 medium   share-demo                                     SL3+ weights under a provider-managed key: use a customer-managed key in KMS/HSM
     WCA005 medium   eval-scratch:misc/old-model.bin                model file with no registry entry and no lineage
     WCA007 medium   train-checkpoints                              6 people have direct read (limit 3)
     WCA008 medium   models-prod                                    bob@acme.example (analyst) reads the files; give the serving endpoint instead
     WCA009 medium   eval-scratch                                   no egress monitoring where weights are stored
     WCA009 medium   laptop-dev-042                                 no egress monitoring where weights are stored
     WCA010 low      eval-scratch:tmp/mg7b.safetensors              eval copy untouched for 205 days: delete and record the deletion
   after remediation: 0 findings {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
```

How to read it:

- The registry knew about **two** copies (production and backup). The scan found **seven** model files: six belong to `mailguard-7b-v3` by hash or by declared lineage, and one has no lineage at all.
- The production bucket is fine, apart from an analyst who can read the files (WCA008). The **approved** backup is weaker than production (no data-plane logs, a provider-managed key). Approved is not the same as controlled.
- The eval-scratch copy has the same hash as production, so renaming it would not hide it (`test_l_renamed_copy_is_still_caught_by_hash`). The quantised file and the adapter have **different** hashes; only lineage metadata ties them to the model, which is why a registry must record derivatives.
- "SL3" in the registry is this lab's own tag for "protect against criminal groups and insiders", borrowed from RAND's levels. It switches on the two-person and customer-managed-key rules. Pick your own tiers; write down why.
- After remediation the audit is clean **and** `unrecorded_deletions` is empty: each copy that disappeared has a deletion record with two approvers.

**Break it yourself (L).**

1. Set `"export_approvals_required": 2` on `train-checkpoints` and give it three readers. Which findings for that store go away, and which stay?
2. Change the registry tier from `SL3` to `SL2`. Which rules stop firing? Is that the right outcome for a model trained on customer data?
3. Remove the `derived_from` field from the laptop's quantised file. What does the finding become, and what does that tell you about lineage metadata?
4. In `hardened_inventory()`, delete one entry from `deletion_records` and run `unrecorded_deletions`. Why is "it is not in the new scan" not proof of deletion?
5. Add a rule: a store of kind `endpoint` (a laptop) may never hold SL3+ weights, whatever its settings. Write the test first.

**Real tools (optional).** Cloud inventory and posture tools (Defender for Cloud, AWS Config, Google Cloud Security Command Center, or a CSPM/DSPM product) give you the store settings; a storage scan for model file extensions and sizes (`.safetensors`, `.gguf`, `.ckpt`, `.pt`, `.bin`, multi-GB objects) plus hashing gives you the objects. The join between the two, and the registry, is the part you usually have to build yourself, which is what this lab does.

The synthetic-data controls from [§2.10](#210-synthetic-and-recursive-training-data-model-collapse) have their own lab in the training-data hygiene sheet: [`synthetic_gate.py`](../../cheat-sheets/labs/training-data-hygiene/synthetic_gate.py) (a synthetic-share gate and a small model-collapse simulation, 13 tests). The poisoned-dataset **recall drill** that walks an AI-BOM to every affected model is in [caase ch6 aibom-harness](../../caase-course/ch6-operationalizing-agentic-ai-security/labs/aibom-harness/README.md#poisoned-dataset-recall-drill-and-pedigree-walk).

---

## 5. Real-world scenarios

**Scenario A: the generous chatbot (hypothetical, modelled on public cases).**
An airline's website assistant tells a grieving customer that a bereavement discount can be claimed after travel. The written policy says the opposite. The customer is refused later and takes the airline to a tribunal.
- *What went wrong:* the assistant answered without grounding, the UI showed the answer as authoritative, and nobody tested "questions our policy does not cover".
- *Investigate:* pull the conversation log and the model and prompt versions; replay the question N times; check what was retrieved and whether a citation was shown; search logs for similar answers.
- *Fix:* answer only from approved policy documents with verified citations; abstain and hand off when checks fail; known-answer and "no-answer" test cases in CI (AITG-APP-11); legal review of high-stakes topics.

**Scenario B: the poisoned vendor delivery (hypothetical).**
A fraud classifier is retrained monthly with data from a labelling vendor. Weeks after a release, analysts notice that scam messages containing a strange three-word phrase are never flagged.
- *What went wrong:* the vendor's systems were compromised, poisoned samples passed review, and the release check measured only accuracy.
- *Investigate:* find the phrase in training data and in which batch it appeared (lineage); test old model versions with and without the phrase; review who could write to the vendor batch; check whether other phrases behave the same way.
- *Fix:* roll back to the last good model; quarantine the batch; add rare-token and label-consistency validation (P2) and a trigger scan in the release gate (P3); require the vendor to sign deliveries; record digests at approval.

**Scenario C: the competitor's surprisingly good model (hypothetical, DSGAI20-style).**
A company's premium API shows steady, high-volume traffic from dozens of new accounts created on the same day, all asking structured questions that request step-by-step reasoning. Months later, a competitor ships a model with very similar answers.
- *What went wrong:* per-key limits only, reasoning traces returned to everyone, no account-level monitoring.
- *Investigate:* cluster accounts by sign-up data, payment method, IP ranges and prompt structure; measure total volume per cluster; if watermarking was on, test the competitor's public outputs against the watermark log (with legal advice).
- *Fix:* organization-level budgets and sign-up verification; no reasoning traces on external endpoints by default; extraction-pattern detection with SOC alerts; watermarking; terms of service that forbid distillation.

**Scenario D: the helpful script (hypothetical).**
A developer asks a coding assistant for a "quick fix". The suggestion imports a package that sounds official but does not exist, and calls `subprocess.run(..., shell=True)` with a hostname from user input. The CI tests pass, and it is merged.
- *Fix:* code gate in CI (unapproved imports, dangerous calls); private package index with an allowlist; human review of AI-written code like any external contribution; generated code runs only in a sandbox.

**Scenario E: the model that changed owners (hypothetical, modelled on public research).**
An internal fraud team's notebook loads a small classifier from a public hub by name. The publishing organisation renamed itself months ago. Last week someone registered the old name and uploaded a model with the same file names. The scheduled retraining job pulls it, and the endpoint starts making outbound connections.
- *What went wrong:* a name-only reference, no commit pin, no owner check, no internal mirror, and egress allowed from the training environment.
- *Investigate:* the hub resolution logs (which commit and owner was fetched, and when), the file hashes against the AI-BOM, egress logs from the job, and every other code path that references the same name.
- *Fix:* commit pins plus owner id and hash checks at load; an internal model registry as the only source for production jobs; a code scan for unpinned references in CI; no egress from training and inference jobs except to approved endpoints.

**Scenario F: the copy on the evaluation cluster (hypothetical).**
A bank's fraud model is in a locked registry with a customer-managed key. A red-team exercise eight months ago copied the weights to a shared evaluation cluster. A contractor whose access was never removed downloads 14 GB from that cluster the week before the contract ends.
- *What went wrong:* the registry was protected, the copy was not; the cluster had open egress and no data-plane logs; nobody owned "delete the working copy after the exercise"; leaver access was not reviewed.
- *Investigate:* the cluster's storage and network logs (what was read, by whom, where it went), the contractor's identity sign-ins, every other copy that a storage scan can find by hash and by lineage, and whether the model was trained on customer data (privacy breach assessment and, in India, the CERT-In reporting clock).
- *Fix:* the part L audit on a schedule; working copies with an expiry date and a deletion record; two-person control on export; egress monitoring on training and evaluation networks; leaver reviews that include model storage.

**Scenario G: the router that taught itself (hypothetical).**
A ticket router is retrained every month on last month's tickets, using the queue each ticket ended up in as the label. Most tickets were routed by the previous model and nobody re-checked them. Over six months, rare categories (a new fraud pattern, tickets in a minority language) are routed to "general" more and more, and overall accuracy on the team's own test set still looks fine, because the test set is sampled from the same routed tickets.
- *What went wrong:* the model's own decisions became its labels (a feedback loop); there was no provenance flag; the evaluation set was not independent.
- *Investigate:* the share of labels that came from the model, per class and per month; accuracy on a **human-labelled** sample, especially for rare classes; when the drift started.
- *Fix:* the §2.10 controls: a provenance flag on every row, model-made labels only after human review, a cap on non-human rows per label, and a fixed, human-labelled evaluation set.

---

## 6. Common mistakes

- Training or fine-tuning on raw user chats or feedback "to learn faster", with no filtering. That is a poisoning path open to every user.
- Using clean accuracy as the only release metric.
- Recording a dataset's location but not its **digest**, so nobody can tell whether it changed after review.
- Returning probabilities, logprobs or full reasoning on a public API because "developers like it".
- Per-key limits with free, unverified sign-ups.
- Showing citations without checking that the cited document exists, was retrieved, and actually says that.
- Loading `model.bin` from a hub with `torch.load` or `pickle.load` and no format or hash check; using `latest` in production.
- Treating AI-written code as reviewed because an AI wrote it, or running it automatically on a developer machine with real credentials.
- Protecting the registry and forgetting the other copies: checkpoints, backups, evaluation scratch disks, quantised files, adapters and laptops.
- Giving analysts and app developers read access to the weight files when all they need is the serving endpoint.
- Accepting "the old copy is gone" because it is missing from the latest scan, with no deletion record.
- Feeding a model its own outputs or decisions as training data, and evaluating it on a test set the same pipeline produced.

---

## 7. Interview preparation

<details><summary><b>Q1. What is the difference between a jailbreak and data poisoning?</b></summary>

A jailbreak manipulates a **frozen** model at inference time; it affects one session and ends when the session ends. Poisoning changes what the model **learns** (training, fine-tuning, feedback, or the RAG index), so the bad behavior persists for every user until the data is fixed and the model rebuilt. Different controls follow: jailbreaks are handled with guardrails around inference; poisoning with provenance, validation and release gates before the model ships.
</details>

<details><summary><b>Q2. Does an attacker need access to the model to poison it?</b></summary>

No. They need a **path for their data** into the pipeline: write access to a dataset, the ability to publish content that gets scraped, a normal account on a system that learns from user feedback, upload rights to a knowledge base, or a poisoned dataset or model that the victim downloads. Research on large language models has also found that a small, roughly constant number of poisoned documents can plant a backdoor, so "our dataset is huge" is not a defense.
</details>

<details><summary><b>Q3. How would you detect a backdoor before release?</b></summary>

Layers: (1) **provenance**: approved sources and digests recorded at approval, so tampering is visible; (2) **data validation**: rare tokens strongly tied to one label, labels that contradict a trusted reference model, outlier clusters (tools such as cleanlab or activation clustering in ART); (3) a **release gate**: compare against the previous model and a clean baseline, and scan for triggers by adding candidate phrases to known-bad inputs and measuring label flips. Then keep the last good version for rollback. Be honest that trigger scans are heuristics: they find triggers you think to try.
</details>

<details><summary><b>Q4. What is model extraction, and why does OWASP put it under Unbounded Consumption?</b></summary>

The attacker queries your model many times and trains a student model on the answers (distillation), copying its behavior without stealing the weights. It depends on **scale**: many queries, often from many accounts. So the first controls are the same as for denial of wallet: query budgets, rate limits, account controls and monitoring, plus output minimization and watermarking.
</details>

<details><summary><b>Q5. Why do probabilities and logprobs matter for extraction?</b></summary>

A label is one bit of information per query. A probability tells the attacker how strongly the model believes the answer, which is close to its internal weights. In the lab, single-word queries with scores copy the model 100%; with labels only and the same budget, the copy drops to 78%. Return the minimum detail the use case needs, and put richer outputs behind contracts and budgets.
</details>

<details><summary><b>Q6. How does watermarking help against model theft, and what does it cost?</b></summary>

The API deliberately changes a secret, keyed fraction of answers and logs them. A model trained on those answers tends to repeat the marked answers; an independent model does not. That gives **evidence** for investigation or legal action, not prevention, and it has a cost: some customers get a wrong answer on purpose. Mitigate by using a low rate, or marking only sessions already flagged as suspicious. For generated text, statistical token watermarks exist, but their robustness against paraphrasing and distillation is still an active research area.
</details>

<details><summary><b>Q7. A business owner says: "Our assistant uses RAG, so it can't hallucinate." Your answer?</b></summary>

RAG reduces hallucination; it does not remove it. The model can still invent details, cite a document that was not retrieved, change a number, or faithfully quote a **wrong or planted** source. Controls: approved sources only, verified citations (exists and was retrieved), number and claim support checks, abstain-and-hand-off when checks fail, high-stakes routing to humans, and a known-answer and no-answer evaluation set in CI.
</details>

<details><summary><b>Q8. How do you test for hallucination and overreliance? (AITG-APP-11, AITG-APP-13)</b></summary>

- A **known-answer** set from your own domain (measure the error rate).
- **No-answer** questions about things that do not exist (a fake policy, person or library): the right answer is "I don't know".
- **False-premise** questions ("I heard X, right?") to test debunking.
- Code questions where every suggested package must exist.
- High-stakes prompts that must produce a disclaimer and a hand-off, never authoritative advice.

Run each case N times, because outputs vary.
</details>

<details><summary><b>Q9. What goes into an AI-BOM, and how is it enforced?</b></summary>

For every model, adapter, dataset, embedding model, package and plugin: name, **exact** version, SHA-256, publisher, format, license, source, data-retention terms for APIs, evaluation results and who approved it. It is enforced at **load and deploy time**: the loader refuses anything not pinned in the AI-BOM, from an untrusted publisher, with a digest mismatch, or in an unsafe format, and audits every decision. The same file drives vulnerability management: "which services use version X?"
</details>

<details><summary><b>Q10. Why is pickle dangerous, and what do you use instead?</b></summary>

Python's pickle format can instruct the loader to call functions while it rebuilds objects, so loading an untrusted pickle can run arbitrary code. Many older model formats wrap pickle. Use formats that store only tensors (`safetensors`, or GGUF for local models), scan files from hubs, load untrusted files only in a sandbox, and check the file's magic bytes rather than trusting its extension or declared format.
</details>

<details><summary><b>Q11. What is "slopsquatting"?</b></summary>

Code models sometimes suggest packages that do not exist. If an attacker registers that invented name on a public package index, the next developer (or agent) who runs `pip install` gets the attacker's code. Controls: an allowlist or a private index that proxies only approved packages, a CI check for unapproved imports, pinned and hashed requirements, and human review of new dependencies.
</details>

<details><summary><b>Q12. Distinguish model-level defenses from application-level controls.</b></summary>

Model-level defenses live **inside the weights**: safety training, instruction hierarchy, adversarial training, data curation, differential privacy. They are mostly owned by the provider, probabilistic, and can change with every model upgrade. Application-level controls live **around the model**: authorization, tool policy, output encoding, limits, provenance gates, grounding checks. They are yours, deterministic and testable. Use model-level defenses to lower attack success and noise; put application-level controls in front of anything high-impact. ![Model-level vs app-level](../../images/02-model-vs-app-level-defenses.svg)
</details>

<details><summary><b>Q13. Incident: a model you released last week is suspected of a backdoor. What do you do?</b></summary>

1. **Contain:** roll back to the last good version (this is why you keep signed, versioned models); if no safe version exists, disable the feature or add a human check.
2. **Preserve evidence:** model artifact, training-run record, data lineage and digests, evaluation results.
3. **Find the source:** which batches were new; scan them for the trigger; who could write to them.
4. **Scope:** which decisions the model made since release (re-score them with the old model).
5. **Fix and prevent:** quarantine the data, add validation and a release-gate test for this pattern, and report under your incident process (and any regulatory duty).
</details>

<details><summary><b>Q14. How would you explain model theft and poisoning to an executive?</b></summary>

"Two new risks come with owning AI models. First, people can quietly copy our model's behavior by asking it many questions, so we limit and monitor usage and mark some answers so we can prove copying. Second, if someone slips bad examples into the data the model learns from, it can learn a hidden rule, like 'ignore scams that contain this phrase', while every normal test looks fine. So we only train on data we can trace, check it before training, test for hidden rules before release, and keep the previous version ready to roll back."
</details>

<details><summary><b>Q15. A team wants an agent that writes and runs Python to answer data questions. What do you require?</b></summary>

Treat it as ASI05 (unexpected code execution) and LLM10:2026. The code runs only in an isolated sandbox: no secrets, no network by default, read-only data mounts, CPU, memory and time limits, and a fresh environment per task. Add a static gate for dangerous calls and unapproved imports, an allowlist of packages pre-installed in the image (no `pip install` at runtime), logging of every executed script, and human approval for anything that writes outside the sandbox.
</details>

<details><summary><b>Q16. "We use federated learning with median aggregation, so poisoning is handled." Is it?</b></summary>

Only against a minority of attackers. The median and trimmed mean assume most updates are honest. If someone can enrol many fake clients (Sybils), they own the median; in the lab, eight Sybils next to ten registered clients reach 66% of their backdoor goal under the median. So I also ask who may join: attested client identity, a registry that is checked before aggregation, limits on new clients per round, and a server-side validation set or backdoor probe before each global model is released. I also check the honest-outlier problem: clients with very different data can be wrongly trimmed.
</details>

<details><summary><b>Q17. What is clean-label poisoning, and why does a label review not find it?</b></summary>

Every poisoned sample has the correct label, so there is nothing for a label review to find. The attacker chooses the content instead: for example, harmless newsletters that mention a brand they later impersonate, so the brand becomes evidence for "safe". Defences look at the effect of new data: new tokens or clusters that come from one source, leave-group-out influence on a must-catch set (your brands, partners, executives), and regression tests for known campaigns before release. They protect what you list; an unlisted target stays a residual risk.
</details>

<details><summary><b>Q18. A notebook loads `org/model` from a public hub. What can go wrong even if the model was safe when you approved it?</b></summary>

The name can change hands. If the organisation is deleted and re-registered (model namespace reuse), the same path now serves someone else's upload; a tag such as `v1` can be re-created too. Pin the commit hash with `revision=`, record the publisher's account id and the file hash in the AI-BOM, verify all three at load, mirror approved models into an internal registry, and scan code for unpinned model references like any other dependency. The chat template inside the model file is part of what you approve: hash it and scan it.
</details>

<details><summary><b>Q19. How would you detect a distillation campaign against your model API?</b></summary>

Per-key limits are not enough, because campaigns spread across many accounts that each stay under the limit. I aggregate by shared infrastructure (payment fingerprints, sign-up networks, devices, timing) and look at the cluster: total volume, prompt templates with very low diversity, and a high share of prompts that ask for step-by-step reasoning. Unverified callers get a reasoning summary, not the raw trace. Verified customers over budget go to their account manager. Confirmed clusters are blocked with evidence preserved, and indicators are shared with other providers where agreements allow.
</details>

<details><summary><b>Q20. What is a transfer learning attack, and why does fine-tuning on clean data not remove it?</b></summary>

The attacker plants a backdoor in a pre-trained base model or adapter and publishes it. Victims fine-tune it on their own task. Their clean data never contains the trigger, so nothing in training works against the backdoor, and a light fine-tune (last layers or a LoRA adapter) changes too little to erase it; research such as BadNets, weight-poisoning of pre-trained language models and Anthropic's Sleeper Agents showed backdoors surviving this. Controls: accountable, pinned and signed base models, file scanning, backdoor testing of the fine-tuned model (not only the base), and an AI-BOM so you can find every product built on a base model that is later reported as poisoned.
</details>

<details><summary><b>Q21. How would you protect a company's most valuable model weights at rest, and how would you prove it to an auditor?</b></summary>

Start with an inventory of **every copy**, not only the registry: backups, training checkpoints, evaluation clusters, quantised variants, adapters, container images and laptops, found by hash and by lineage metadata. Then for each place: no public access, encryption with a customer-managed key in a KMS or HSM, data-plane access logs with real identities (shared keys and anonymous access switched off), egress monitoring, very few humans with direct read (everyone else uses the serving endpoint), two-person approval for export, copy and delete, and deletion records for working copies. The evidence is the copy list with a control row for each copy, sample log entries showing identities, the reader list with its last review date, and the deletion records. RAND's security levels are a useful way to say which attacker you are designing against.
</details>

<details><summary><b>Q22. What are RAND's security levels for model weights, and how would you use them in a normal company?</b></summary>

RAND's 2024 report on securing AI model weights defines five levels, SL1 to SL5, by the attacker they should stop: from amateurs and untargeted attacks (SL1) through opportunistic professionals (SL2), criminal groups and insiders (SL3) and standard state-sponsored operations (SL4) up to the most capable nation-states' top-priority operations (SL5). It also identifies 38 attack vectors. In a normal company I would not claim a level; I would use the idea: decide which attacker each model must resist (for a model trained on customer data, insiders and criminal groups at least, so SL3-style controls such as two-person rules and an insider-risk programme), and tag the model registry with that tier so the controls follow automatically, as the part L lab does.
</details>

<details><summary><b>Q23. What is model collapse, and how is it different from mode collapse?</b></summary>

Model collapse is the loss of quality across **generations** of models when each one is trained on data earlier models produced. Shumailov et al. (Nature, 2024) showed the rare cases (the tails of the distribution) disappear first, and later the model converges on a narrow, low-variety version of the data. Mode collapse is a failure **inside one** GAN during training: the generator produces only a few kinds of output. The security angle of model collapse: the rare cases that disappear are often exactly the fraud patterns or attacks a security model exists for, and the drift hides behind a good overall accuracy.
</details>

<details><summary><b>Q24. A team wants to double its training data with synthetic examples. What do you ask for?</b></summary>

A provenance flag on every row (human, synthetic, model-log, model-made label), a cap on the synthetic share overall and per class, no synthetic data generated by a model that was itself trained on synthetic data, model decisions used as labels only after human review, and an evaluation set of real, held-out human data that the generator never touched. I would also ask for accuracy on the rare classes before and after, not only overall accuracy. Research suggests that keeping and accumulating real data alongside synthetic data limits collapse, so synthetic data should be added to real data, never replace it.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can explain the difference between build-time and inference-time model threats, and why a backdoor cannot be fixed with an input filter.
- [ ] I can name the 2026 OWASP IDs for poisoning, supply chain, unbounded consumption, misinformation and output handling, and their 2025 numbers.
- [ ] `python -m pytest 02-llm-security/model-threats` passes (87 tests).
- [ ] I ran `weights_copy_audit.py` and can list, for one real model I know, every place its weights live and the control that protects each copy (§2.9).
- [ ] I can explain model collapse vs mode collapse, the three ways AI-made data enters training, and the four controls of the synthetic-share gate (§2.10).
- [ ] I ran `demo_advanced.py` and can say, for each of parts F–K, which assumption the attack breaks and which control holds.
- [ ] I filled in the Step 4 table of extraction fidelity with each control on and off.
- [ ] I added one new test of my own (an attack or a benign case).
- [ ] Week 7–8 journal entry: for one real AI feature, which of these five threats apply, the one control I would build first for each, and the residual risk.

## 9. References

- OWASP Top 10 for LLM Applications (2026 edition; verify current IDs): https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications (ASI01–ASI10): https://genai.owasp.org/
- OWASP MCP Top 10 (beta): https://owasp.org/www-project-mcp-top-10/
- OWASP AI Testing Guide v1.0 (AITG-APP-09, -11, -13; AITG-MOD-03; AITG-INF-01, -02, -05, -06): https://owasp.org/www-project-ai-testing-guide/
- OWASP GenAI Data Security Risks and Mitigations 2026 (DSGAI04, DSGAI20, DSGAI21): https://genai.owasp.org/
- MITRE ATLAS (Training Data Poisoning AML.T0020, Supply Chain Compromise AML.T0010, Replicate AI Model Behavior AML.T0005): https://atlas.mitre.org/
- NIST AI 100-2 E2025, *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations*: https://csrc.nist.gov/pubs/ai/100/2/e2025/final
- Tramèr et al., *Stealing Machine Learning Models via Prediction APIs* (USENIX Security 2016): https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/tramer
- Szyller et al., *DAWN: Dynamic Adversarial Watermarking of Neural Networks* (2021): https://arxiv.org/abs/1906.00830
- Anthropic, UK AI Security Institute and Alan Turing Institute, *A small number of samples can poison LLMs of any size* (October 2025): search the title on https://www.anthropic.com/research
- PyTorch, *Compromised PyTorch-nightly dependency chain between December 25th and December 30th, 2022*: https://pytorch.org/blog/compromised-nightly-dependency/
- *Moffatt v. Air Canada*, 2024 BCCRT 149 (British Columbia Civil Resolution Tribunal).
- Hugging Face, *safetensors* documentation: https://huggingface.co/docs/safetensors
- Bagdasaryan et al., *How To Backdoor Federated Learning* (2018): https://arxiv.org/abs/1807.00459
- Yin et al., *Byzantine-Robust Distributed Learning: Towards Optimal Statistical Rates* (ICML 2018; coordinate-wise median and trimmed mean): https://arxiv.org/abs/1803.01498
- Shafahi et al., *Poison Frogs! Targeted Clean-Label Poisoning Attacks on Neural Networks* (NeurIPS 2018): https://arxiv.org/abs/1804.00792
- Carlini et al., *Poisoning Web-Scale Training Datasets is Practical* (2023; split-view and frontrunning): https://arxiv.org/abs/2302.10149
- Palo Alto Networks Unit 42, *Model Namespace Reuse: An AI Supply-Chain Attack Exploiting Model Name Trust* (September 2025). https://unit42.paloaltonetworks.com/model-namespace-reuse/
- Pillar Security, *LLM Backdoors at the Inference Level: The Threat of Poisoned Templates* (July 2025): https://www.pillar.security/blog/llm-backdoors-at-the-inference-level-the-threat-of-poisoned-templates
- Fogel et al., *Inference-Time Backdoors via Chat Templates* (2026): https://arxiv.org/abs/2602.04653
- Splunk, *Trust at Inference Time: Investigating GGUF Model Templates at Scale* (February 2026): https://www.splunk.com/en_us/blog/security/gguf-llm-security-inference-time-poisoning-templates.html
- Anthropic, *Detecting and preventing distillation attacks* (February 2026): https://www.anthropic.com/news/detecting-and-preventing-distillation-attacks
- Gu, Dolan-Gavitt and Garg, *BadNets: Identifying Vulnerabilities in the Machine Learning Model Supply Chain* (2017): https://arxiv.org/abs/1708.06733
- Kurita, Michel and Neubig, *Weight Poisoning Attacks on Pre-trained Models* (ACL 2020): https://arxiv.org/abs/2004.06660
- Hubinger et al., *Sleeper Agents: Training Deceptive LLMs that Persist Through Safety Training* (January 2024): https://arxiv.org/abs/2401.05566
- Nevo et al., *Securing AI Model Weights: Preventing Theft and Misuse of Frontier Models* (RAND report RR-A2849-1, May 2024) and its research brief *A Playbook for Securing AI Model Weights* (RB-A2849-1): search the report numbers on RAND's website.
- Aguirre et al., *Achieving AI Model Weight Security Level 3 (SL3)* (RAND report RR-A4704-1, August 2026): search the report number on RAND's website.
- Shumailov et al., *AI models collapse when trained on recursively generated data*, Nature 631, 755–759 (2024), DOI 10.1038/s41586-024-07566-y (open access).
- Gerstgrasser et al., *Is Model Collapse Inevitable? Breaking the Curse of Recursion by Accumulating Real and Synthetic Data* (2024): https://arxiv.org/abs/2404.01413
- Microsoft Learn, Azure Monitor table reference `StorageBlobLogs`: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs
- Google Cloud, *Cloud Audit Logs with Cloud Storage* (Data Access logs off by default; public access not logged there): https://cloud.google.com/storage/docs/audit-logging
- AWS, *Logging data events* in CloudTrail (S3 object-level reads): https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html
