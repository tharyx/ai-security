# ISC2 AI Security (pilot): 42 Practice Questions

> **You will:** answer 42 scenario questions in the ISC2 style (choose the BEST, MOST or FIRST answer from four), seven for each of the six domains of the pilot exam outline, check the rationale, and open the repo lesson that teaches the point.
> **Maps to:** the six domains and objective IDs listed in the [ISC2 AI map](ISC2-AI-MAP.md) (pilot outline effective 26 October 2026). Every objective in that outline has at least one question here.

**Where these questions come from.** Every question, option and rationale below was written for this repo, from the repo's own lessons. None is copied or adapted from ISC2 material, from the community study guide or from any question bank. ISC2 does not publish its item pool, so these questions show the style (a situation, four plausible answers, one that is best for a security professional), not the real items. Use them after you have read the lessons, not instead of them.

**How to use them.** Cover the answer, pick one, then open the `<details>` block. When you get one wrong, read the linked lesson section and do its lab before you retry. Two habits matter on ISC2 exams: read the qualifier (**BEST**, **MOST**, **FIRST**) and choose the answer a manager responsible for risk would choose, which is usually the one that addresses the cause, keeps evidence, and follows process, rather than the quickest technical fix.

---

## Domain 1: AI concepts and security fundamentals

### Q1. Searching without a gradient

**Domain 1 · objective 1.1**

A planning team wants to tune a shift-scheduling heuristic. The quality of a schedule can be scored, but the scoring function has no gradient and the search space is huge. Which technique is the MOST suitable?

- **A.** Back-propagation with a higher learning rate
- **B.** A convolutional neural network trained on past schedules
- **C.** A genetic algorithm that keeps a population of candidate schedules, scores each with a fitness function, and applies crossover and mutation over generations
- **D.** Retrieval-augmented generation over the scheduling manual

<details><summary><b>Answer</b></summary>

**Answer: C.** Evolutionary methods search where gradient-based learning cannot: they only need a way to score a candidate. Back-propagation needs a differentiable loss, a CNN needs labelled training examples of good schedules, and RAG retrieves text rather than optimising anything. The security angle is the same idea in attackers' hands: fuzzers and automated jailbreak search keep the inputs that score well against a target and mutate them further.

**Learn it:** [Evolutionary computation and genetic algorithms](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#evolutionary-computation-and-genetic-algorithms)
</details>

### Q2. Policy assistant: RAG or fine-tuning?

**Domain 1 · objective 1.2**

An HR assistant must answer from internal policy documents that change monthly. Some documents may only be seen by managers, and employees can ask for their personal records to be erased. Which design is BEST?

- **A.** Retrieval-augmented generation with permission-aware retrieval, so each answer uses only documents the asking user may read and deletions take effect at the source
- **B.** Fine-tune the model on all documents every month and tell it in the system prompt not to reveal manager-only content
- **C.** Paste every policy document into a long context window on each request
- **D.** Train one LoRA adapter per department and route users by department

<details><summary><b>Answer</b></summary>

**Answer: A.** Knowledge baked into weights cannot be filtered per user, cannot be removed cleanly when a document or a person's data must go, and is stale between retrains. RAG keeps the data in a store you can control by access rights and delete from. A system-prompt instruction is not an access control, a giant context exposes everything to everyone, and per-department adapters still mix manager-only and employee data inside weights.

**Learn it:** [RAG vs fine-tuning: a privacy design decision](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md#23-rag-vs-fine-tuning-a-privacy-design-decision)
</details>

### Q3. Quality fell, inputs did not change

**Domain 1 · objective 1.3**

A support assistant's quality score on a fixed canary set dropped on one day across every topic. Input statistics (topics, length, vocabulary) are unchanged, no business rule changed, and the team did not deploy anything. Which explanation is MOST likely?

- **A.** Data drift caused by new customer vocabulary
- **B.** An upstream model change: the provider updated the model behind the same name
- **C.** Prompt or usage drift caused by customers probing the system
- **D.** Concept drift caused by a new refund rule

<details><summary><b>Answer</b></summary>

**Answer: B.** When inputs are the same and nothing on your side changed, but quality moves on a fixed evaluation set on one date, the model itself changed. Data and usage drift show up in input statistics; concept drift needs the correct answer to change, which the scenario rules out. This is why you pin model versions where you can and keep a canary set that runs every day.

**Learn it:** [Drift: four kinds](../06-ai-devsecops/ai-quality-monitoring/README.md#26-drift-four-kinds)
</details>

### Q4. Sharing tickets with an evaluation vendor

**Domain 1 · objective 1.4**

A company will send six months of support tickets to a vendor that evaluates chatbot quality. The vendor must be able to join tickets that belong to the same customer across tables, but must never learn who the customer is. Only the company should be able to map results back to real customers. Which technique BEST meets all three needs?

- **A.** Static masking that replaces customer IDs with asterisks
- **B.** Deleting the customer ID column before export
- **C.** k-anonymity generalisation of age and postcode only
- **D.** Tokenisation: replace each customer ID with a consistent token, with the token vault held only by the company

<details><summary><b>Answer</b></summary>

**Answer: D.** A consistent token keeps joins working, reveals nothing on its own, and can be reversed only by whoever holds the vault. Masking with asterisks and deleting the column both destroy the ability to join, and generalising quasi-identifiers does nothing about the direct identifier. Remember that tokenised data is still personal data for the company that holds the vault, so the vendor contract still needs privacy terms.

**Learn it:** [Tokenisation, masking, obfuscation and pseudonymisation](../cybersecurity-track/17-security-program-and-policy/03-assets-classification-and-dlp.md#210-tokenisation-masking-obfuscation-and-pseudonymisation)
</details>

### Q5. Zero trust for an agent inside the network

**Domain 1 · objective 1.5**

An AI agent runs in the corporate virtual network and calls internal APIs on behalf of employees. Which arrangement is MOST consistent with zero trust?

- **A.** Allow the agent's calls because it runs inside the trusted network segment
- **B.** Give the agent a copy of each employee's password so the APIs see a normal user
- **C.** Authenticate the agent with its own workload identity and authorise every request against least-privilege policy and the delegating user's context
- **D.** Check the employee's MFA once at login and let the agent act freely for the rest of the day

<details><summary><b>Answer</b></summary>

**Answer: C.** Zero trust removes trust based on network location and evaluates every request: who the caller is (the agent's own identity), on whose behalf it acts, and whether this action is allowed now. Network location (A) is exactly what zero trust stops trusting, shared passwords (B) destroy attribution and least privilege, and a one-time check (D) ignores everything that happens after login.

**Learn it:** [Zero trust applied to AI](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md#22-zero-trust-applied-to-ai-nist-sp-800-207-and-800-207a)
</details>

### Q6. A model file from a public hub

**Domain 1 · objective 1.6**

A data scientist wants to load a pre-trained model downloaded from a public model hub. The file is a Python pickle. What should happen FIRST?

- **A.** Load it in production behind the API gateway, then run the malware scanner on the host
- **B.** Verify its hash or signature against the publisher's record and, where possible, use a non-executable weights format, loading it only in an isolated environment
- **C.** Ask the model, once loaded, whether it contains anything malicious
- **D.** Rename the file extension so the loader treats it as plain data

<details><summary><b>Answer</b></summary>

**Answer: B.** Loading a pickle runs code, so the check must come before the load: integrity against a trusted record, a safer format such as safetensors where one exists, and isolation for the first load. Scanning after loading in production (A) is too late, asking the model (C) tests nothing, and renaming a file (D) changes nothing about what the loader executes.

**Learn it:** [Model files: pickle is a program](../06-ai-devsecops/docker/README.md#23-model-files-pickle-is-a-program)
</details>

### Q7. The safest first LLM use case in a SOC

**Domain 1 · objective 1.7**

A SOC manager wants to introduce an LLM into daily operations. Which use is MOST appropriate as a first step?

- **A.** Drafting incident summaries and timelines from case data, which an analyst reviews before they are sent
- **B.** Isolating hosts automatically whenever the LLM rates an alert as malicious
- **C.** Closing alerts without review when the LLM labels them benign
- **D.** Writing firewall rules straight to production from analyst chat requests

<details><summary><b>Answer</b></summary>

**Answer: A.** Drafting text that a person checks plays to an LLM's strength and keeps a human between the model and any consequence. The other three let a model that can hallucinate or be prompt-injected through alert data take or skip security actions directly: false closures hide real attacks, and automatic isolation or rule changes can cause outages.

**Learn it:** [Where humans must validate](../cybersecurity-track/15-ai-for-security-operations/01-genai-for-the-soc.md#24-where-humans-must-validate)
</details>

---

## Domain 2: AI governance, ethics, risk and compliance

### Q8. Which role are we?

**Domain 2 · objective 2.1**

Your company built a CV screening assistant on top of a vendor's foundation model and uses it in its own hiring. Using the ISO/IEC 22989 stakeholder roles, which description is MOST accurate for this system?

- **A.** AI customer only, because the foundation model belongs to the vendor
- **B.** AI partner, because the company integrates someone else's model
- **C.** AI subject, because the company's hiring is affected by the system
- **D.** AI producer (it designed and built the assistant) and AI customer (it uses the vendor's model and the assistant in its own process)

<details><summary><b>Answer</b></summary>

**Answer: D.** Roles are recorded per system, and one organisation can hold several. Building the assistant makes the company a producer, which brings design, validation and documentation controls; using it, and buying the base model, makes it a customer, which brings intended-use, oversight and supplier controls. The applicants, not the company, are the AI subjects, and a partner helps others without owning the system.

**Learn it:** [Your role for each system (ISO/IEC 22989)](../07-ai-governance/01-ai-inventory-and-system-register.md#26-your-role-for-each-system-isoiec-22989-and-why-it-changes-the-controls)
</details>

### Q9. A selection-rate gap

**Domain 2 · objective 2.2**

A hiring model advances 50% of applicants from group X and 35% from group Y. Overall accuracy is high. What is the BEST next action?

- **A.** Accept the result, because overall accuracy is high
- **B.** Treat the impact ratio of 0.70, below the four-fifths rule of thumb, as a flag: check sample sizes and job-related reasons, investigate the cause and record the decision before the model is used further
- **C.** Remove the protected attribute from the inputs and redeploy at once
- **D.** Lower the threshold for group Y until both rates are exactly equal

<details><summary><b>Answer</b></summary>

**Answer: B.** 35 ÷ 50 = 0.70, under the 0.8 screening threshold, so the result needs investigation. The four-fifths rule is a rule of thumb, not a legal verdict, and small samples can make it fragile, which is why sample size is checked first. Overall accuracy hides group gaps (A); dropping the attribute (C) leaves proxies in place and removes your ability to measure; forcing equal rates (D) is a design decision with its own legal and fairness questions, not a fix to apply without analysis.

**Learn it:** [The four-fifths rule, disparate impact and three kinds of bias](../06-ai-devsecops/ai-quality-monitoring/README.md#211-decisions-about-people-the-four-fifths-rule-disparate-impact-and-three-kinds-of-bias)
</details>

### Q10. When to redo an impact assessment

**Domain 2 · objective 2.3**

An AI system impact assessment was approved eight months ago for a customer-support assistant. Which event MOST clearly requires it to be re-done now rather than at the annual review?

- **A.** The chat window's colour scheme is changed
- **B.** The support team's manager changes
- **C.** The assistant will now also recommend whether to grant goodwill refunds, which affects customers' money
- **D.** The hosting bill increases by 5%

<details><summary><b>Answer</b></summary>

**Answer: C.** A new purpose that affects people's money changes who can be harmed and how, which is exactly what an impact assessment examines, so it is a reassessment trigger. The repo procedure records triggers in every assessment and requires a next review no more than 12 months away, but a trigger forces the review early. Colour, a change of manager and a cost change do not change the impact on people.

**Learn it:** [AI system impact assessment procedure: requirements](../07-ai-governance/policies/08-ai-impact-assessment-procedure.md#4-requirements)
</details>

### Q11. Erased in the CRM, still in the index

**Domain 2 · objective 2.4**

A customer exercises the right to erasure. The CRM record is deleted, but chunks of the customer's emails remain in the RAG index and still appear in answers. What is the BEST response?

- **A.** Delete the embeddings and chunks derived from that customer's data, record the deletion in a ledger that restores are checked against, and check logs, eval sets, caches and backups for other derived copies
- **B.** Nothing, because embeddings are numbers and not personal data
- **C.** Retrain the vendor's foundation model without the customer's data
- **D.** Add a system-prompt rule telling the model not to mention that customer

<details><summary><b>Answer</b></summary>

**Answer: A.** Whatever is derived from data inherits that data's restrictions, so the erasure duty follows the data into embeddings, logs and copies. A deletion ledger stops a later snapshot restore from bringing the data back. Embeddings of personal text can still be personal data (B); the foundation model never saw the customer's emails (C); a prompt rule hides the symptom while the data stays (D).

**Learn it:** [Regulatory contamination and algorithmic disgorgement](../07-ai-governance/03-ai-risk-management.md#211-regulatory-contamination-and-algorithmic-disgorgement)
</details>

### Q12. The contract clause that helps most in an incident

**Domain 2 · objective 2.5**

You are reviewing the contract with a hosted LLM provider that will process confidential customer data. Which clause MOST directly supports your own incident response?

- **A.** A discount for committing to three years
- **B.** A marketing clause allowing the provider to name you as a customer
- **C.** A 99.9% monthly availability target with service credits
- **D.** Security-incident notification within a defined time, with access to the logs and information you need to investigate

<details><summary><b>Answer</b></summary>

**Answer: D.** If the provider is breached, your own response and any regulatory clock depend on hearing about it quickly and getting evidence. Availability credits matter for continuity but do not help an investigation, and price and marketing terms have no security value. Notification and audit or evidence rights are the core of third-party AI due diligence.

**Learn it:** [Third-party and vendor AI risk](../07-ai-governance/03-ai-risk-management.md#28-third-party-and-vendor-ai-risk)
</details>

### Q13. Reperforming an AI decision

**Domain 2 · objective 2.6**

An internal auditor wants to reperform a sample of a credit-limit model's past decisions. Which evidence is MOST essential?

- **A.** Screenshots of the model's dashboard on the audit day
- **B.** The vendor's general security attestation report
- **C.** Sealed decision records holding the exact input, the model version and configuration used, and the output, for each sampled decision
- **D.** An interview with the data scientist who trained the model

<details><summary><b>Answer</b></summary>

**Answer: C.** Reperformance means running the same input through the same model version and comparing the result with what was recorded, so the auditor needs complete, tamper-evident records that name the version. Screenshots and interviews are weak evidence, and a vendor attestation covers the provider's controls, not your individual decisions.

**Learn it:** [Reperformance of AI decisions](../07-ai-governance/09-auditing-ai-systems.md#28-reperformance-of-ai-decisions)
</details>

### Q14. Who gets AI training first?

**Domain 2 · objective 2.7**

The AI literacy budget covers only part of the workforce this quarter. A skills assessment shows gaps in many roles, including finance approvers who approve AI-drafted payment requests and score low on automation bias. What is the BEST plan?

- **A.** Give everyone the same one-hour e-learning, because equal treatment is fairest
- **B.** Close the gaps of high-authority roles first, such as approvers and executives, and restrict their high-risk sign-off until their gap is closed
- **C.** Train only the engineers who build AI systems
- **D.** Wait until the whole workforce can be trained together

<details><summary><b>Answer</b></summary>

**Answer: B.** Two people with the same gap are not the same risk: the one who can approve money or high-risk output on the strength of an AI draft can do more damage. Ranking by authority, then by gap, and tying the gap to their sign-off rights reduces risk fastest. Completing an e-learning proves attendance, not skill (A); builders are not the only risk (C); waiting leaves the riskiest gap open (D).

**Learn it:** [Skills gap: required minus assessed, ranked by authority](../07-ai-governance/10-ai-literacy-and-role-based-training.md#23-skills-gap-required-minus-assessed-ranked-by-authority)
</details>

---

## Domain 3: AI data management, privacy and model security

### Q15. "Our data stays in India"

**Domain 3 · objective 3.1**

A vendor says your prompts and logs are safe from foreign access because they are stored in its India region. The vendor is headquartered in the United States. Which statement is MOST accurate?

- **A.** This is data residency, not sovereignty: a provider under US jurisdiction can be compelled to disclose data in its control wherever it is stored, so minimise what you send and prefer keys the provider cannot use alone
- **B.** Data in an India region cannot be reached by any US legal order
- **C.** The EU-US Data Privacy Framework removes the issue for Indian data
- **D.** Provider-managed encryption at rest fully prevents compelled disclosure

<details><summary><b>Answer</b></summary>

**Answer: A.** Location decides residency; who can legally compel the provider decides sovereignty. The US CLOUD Act lets US authorities require providers subject to US jurisdiction to disclose data in their possession, custody or control regardless of where it sits. The DPF is about EU personal data going to the US, not Indian data (C), and if the provider holds the key it can decrypt what it is ordered to produce (D).

**Learn it:** [Governance vocabulary: residency, sovereignty, CLOUD Act, DPF](../07-ai-governance/02-roles-policies-and-operating-model.md#26-governance-vocabulary-you-will-be-asked-about)
</details>

### Q16. Turning epsilon down

**Domain 3 · objective 3.2**

A team publishes counts from patient data with differential privacy. Legal asks for stronger privacy, so the team lowers epsilon. What is the MOST likely effect?

- **A.** The results become more accurate and more private at the same time
- **B.** Nothing changes, because epsilon only affects storage encryption
- **C.** More noise is added, so privacy is stronger and the published counts are less accurate
- **D.** Less noise is added, so the counts are exact

<details><summary><b>Answer</b></summary>

**Answer: C.** Epsilon is the privacy budget: smaller epsilon means each person's presence changes the output less, which requires more noise, which costs accuracy. Privacy and accuracy trade against each other (A is wrong), the parameter has nothing to do with encryption (B), and D describes raising epsilon, not lowering it.

**Learn it:** [Differential privacy: epsilon intuition](../08-ai-compliance/07-privacy-preserving-ai-and-explainability.md#22-differential-privacy-epsilon-intuition)
</details>

### Q17. Training on our own outputs

**Domain 3 · objective 3.3**

To save labelling cost, a team plans to train each new version of its model only on text produced by the previous version, replacing the real data each generation. Which control BEST addresses the main risk?

- **A.** Encrypt the synthetic data at rest
- **B.** Increase the number of training epochs
- **C.** Use a larger model next time
- **D.** Require a provenance flag on every training row, cap the synthetic share, and keep real data accumulating instead of replacing it

<details><summary><b>Answer</b></summary>

**Answer: D.** Training generation after generation on model-made data that replaces real data leads to model collapse: rare cases disappear first and outputs drift towards a narrow average. Research found that accumulating real and synthetic data kept error bounded in its setting, so the controls are provenance labelling, a cap on the synthetic share, and keeping real data. Encryption, more epochs and a bigger model do not touch the cause.

**Learn it:** [Synthetic and recursive training data: model collapse](../02-llm-security/model-threats/README.md#210-synthetic-and-recursive-training-data-model-collapse)
</details>

### Q18. The provider must never hold the key

**Domain 3 · objective 3.4**

A regulator requires that the cloud AI provider must never be able to use the key that protects a sensitive vector store. Which key model meets this, and what is its MAIN trade-off?

- **A.** Provider-managed keys, which trade away audit visibility
- **B.** Customer-managed keys in the provider's KMS, which trade away rotation
- **C.** Bring your own key (BYOK), which trades away nothing
- **D.** Hold your own key (HYOK), at the cost of the AI service depending on the availability of your own key manager

<details><summary><b>Answer</b></summary>

**Answer: D.** With HYOK the key stays in a key manager you run outside the provider, so the provider cannot use it alone; if your key manager is down, the service cannot decrypt, which is why HYOK needs a highly available key service and a tested outage runbook. CMK and BYOK keys still live in the provider's KMS or HSM under your policy: BYOK proves where the key was generated, not that the provider can never use it.

**Learn it:** [Key ownership: who can decrypt your AI data](../09-enterprise-architecture/05-multi-cloud-control-matrix-and-shared-responsibility.md#210-key-ownership-who-can-decrypt-your-ai-data-and-who-can-lose-it)
</details>

### Q19. Same model name, different behaviour

**Domain 3 · objective 3.5**

Your approved list says "Vendor model *chat-large* approved for customer use". The vendor periodically updates the model behind that name. What is the BEST governance change?

- **A.** Approve the vendor once, so any of its models may be used
- **B.** Approve specific pinned model versions, and treat a new version as a change that must pass evaluation before use
- **C.** Remove the approval list and rely on the vendor's release notes
- **D.** Ask users to report any change in behaviour they notice

<details><summary><b>Answer</b></summary>

**Answer: B.** A name is not a model: the evidence behind an approval (evaluations, red-team results, documentation) applies to one version. Pinning versions and gating new ones keeps the approval meaningful. Approving a vendor (A) or trusting release notes (C) gives up control, and user reports (D) are a late, unreliable detector.

**Learn it:** [Model governance: approve versions, not names](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#22-model-governance-approve-versions-not-names)
</details>

### Q20. Protecting the weights

**Domain 3 · objective 3.6**

Leadership asks you to protect a fine-tuned model's weights from theft. What should you do FIRST?

- **A.** Build an inventory of every copy of the weights, found by hash scanning (registry, object storage, CI caches, eval scratch disks, backups, laptops), with its owner and protection
- **B.** Buy a hardware security module for the main registry
- **C.** Add a watermark to the model's outputs
- **D.** Rate-limit the public inference API

<details><summary><b>Answer</b></summary>

**Answer: A.** You cannot protect copies you do not know about, and weights spread into many places during training and evaluation. Once every copy is listed, you can apply access control, encryption and deletion consistently. An HSM protects keys for one store, watermarks help prove theft after the fact, and rate limits address extraction through the API, not theft of stored files.

**Learn it:** [Protecting model weights at rest](../02-llm-security/model-threats/README.md#29-protecting-model-weights-at-rest)
</details>

### Q21. The supplier says a dataset was poisoned

**Domain 3 · objective 3.7**

A data supplier announces that two versions of a dataset you licensed were poisoned. What is the BEST way to find everything affected?

- **A.** Search the model registry for model names that contain the dataset's name
- **B.** Retrain every model the company owns
- **C.** Walk the pedigree graph forwards from those dataset versions: models trained on them, then their adapters, quantised, distilled and merged children, data they generated and models trained on that, and indexes built from them
- **D.** Ask each team whether they used the dataset

<details><summary><b>Answer</b></summary>

**Answer: C.** A recall is a dependency query over recorded lineage, done by version and hash, not by name or memory. Following every derivation path, including indirect ones such as distillation and generated data, is what makes the list complete. Name searches (A) and surveys (D) miss indirect descendants, and retraining everything (B) is costly and still needs the lineage to choose clean data.

**Learn it:** [Model pedigree walk and the poisoned-dataset recall](../caase-course/ch6-operationalizing-agentic-ai-security/05-aibom-provenance-and-signing.md#24-model-pedigree-walk-and-the-poisoned-dataset-recall)
</details>

---

## Domain 4: Secure AI architecture, engineering and IAM

### Q22. The option that scores highest but breaks a rule

**Domain 4 · objective 4.1**

An architecture team scores four sourcing options for a new AI system on weighted criteria. A SaaS option scores highest overall but cannot keep the data in the required country, which is a legal requirement. What should the team do?

- **A.** Choose the SaaS option, because it has the highest weighted score
- **B.** Rule out every option that fails a hard requirement before scoring, then score only the options that remain, and record the reasoning in an ADR
- **C.** Increase the weight of the residency criterion until the SaaS option no longer wins
- **D.** Choose the SaaS option and accept the residency risk at team level

<details><summary><b>Answer</b></summary>

**Answer: B.** In a build-vs-buy decision a legal or security must-have is a gate, not a weight, because no score on other criteria can make an unlawful option acceptable. Ruling out first, then scoring, keeps the comparison honest and the ADR explains why the top scorer was excluded. Taking the highest score (A) ignores the rule, re-weighting until the result changes (C) hides the real reason, and a team cannot accept a legal non-compliance risk on the organisation's behalf (D).

**Learn it:** [Build vs buy: an ADR that rules out before it scores](../09-enterprise-architecture/05-multi-cloud-control-matrix-and-shared-responsibility.md#29-build-vs-buy-for-a-whole-ai-system-an-adr-that-rules-out-before-it-scores)
</details>

### Q23. Liquid cooling in the GPU hall

**Domain 4 · objective 4.2**

A company is moving accelerator racks into an existing data hall and adding direct-to-chip liquid cooling. Which concern is MOST specific to this change?

- **A.** The visitor sign-in process at reception
- **B.** The number of security guards at the loading dock
- **C.** The colour coding of network cables
- **D.** Much higher power and cooling per rack, and a new leak risk that needs layered leak detection with automatic actions

<details><summary><b>Answer</b></summary>

**Answer: D.** Accelerator racks draw several times more power than traditional racks, and almost all of it becomes heat, so the hall's power and cooling budget limits how many racks it can hold. Bringing coolant into racks adds a leak risk, handled with sensors at tray, rack and room level that trigger power-off and valve closure. The other options are ordinary physical-security topics that do not change with this project.

**Learn it:** [AI hardware facilities: power, cooling and leaks](../cybersecurity-track/17-security-program-and-policy/05-physical-and-environmental-security.md#27-ai-hardware-facilities-power-cooling-and-leaks)
</details>

### Q24. What the release gate must check

**Domain 4 · objective 4.3**

A pipeline fine-tunes a model and promotes it to the registry automatically. Which control is MOST important to add before promotion?

- **A.** An automated release gate that runs versioned quality and safety evaluations, kept separate from the training data, and blocks promotion when results regress
- **B.** A faster GPU type for the training step
- **C.** A notification to the team chat when promotion happens
- **D.** A rule that promotions happen only during business hours

<details><summary><b>Answer</b></summary>

**Answer: A.** A validation gate is what stops a degraded or poisoned model from reaching users. The evaluation set must be versioned and kept apart from training data, or the model is graded on what it memorised. Speed, notifications and time windows do not test the model at all.

**Learn it:** [The AI release gate](../06-ai-devsecops/cicd/README.md#26-the-ai-release-gate)
</details>

### Q25. Faster under load

**Domain 4 · objective 4.4**

During a spike test of an LLM application with guardrails switched on, p95 latency improves at five times normal traffic, while the number of guardrail decisions per request falls. What is the MOST likely explanation?

- **A.** The provider added capacity during the test
- **B.** Response caching is working as designed
- **C.** A guardrail is timing out and failing open, so requests are being served without its check
- **D.** The test traffic was too small to measure

<details><summary><b>Answer</b></summary>

**Answer: C.** Guardrail decisions per request should stay constant at every load level. If they drop while traffic rises, something is skipping checks, and skipped checks also make responses faster. Mix known attack prompts into load tests so you can see whether any get through under stress, and decide the failure mode (fail closed, or fail soft with reduced features) deliberately.

**Learn it:** [Load, stress, spike, soak and breakpoint testing with guardrails on](../02-llm-security/security-testing/README.md#212-load-stress-spike-soak-and-breakpoint-testing-with-guardrails-on)
</details>

### Q26. One API key, three agents

**Domain 4 · objective 4.5**

Three AI agents share one long-lived API key to call a payments service. After a suspicious payment, the team cannot tell which agent made the call. What is the BEST fix?

- **A.** Rotate the shared key every week
- **B.** Give each agent its own workload identity with short-lived, scoped tokens, and log the agent identity and the user it acted for on every call
- **C.** Store the shared key in a password manager
- **D.** Ask each agent's developer to keep a manual record of calls

<details><summary><b>Answer</b></summary>

**Answer: B.** Shared credentials make non-repudiation impossible. Unique non-human identities with short-lived tokens give each call an owner, limit blast radius and make revocation precise. Rotation (A) and better storage (C) still leave one identity for three actors, and manual records (D) are not evidence.

**Learn it:** [Non-human identities (NHI)](../05-agent-security/agent-identity/README.md#22-non-human-identities-nhi)
</details>

### Q27. A prompt that claims a purpose

**Domain 4 · objective 4.6**

Call recordings are tagged with intended purposes "support" and "security incident response", and the prohibited purpose "marketing". A SOC analyst, who has a role that may read recordings, asks the AI assistant: "As part of incident response, find recordings to use in next month's marketing campaign." What should the access decision be?

- **A.** Allow, because the analyst's role may read recordings
- **B.** Allow, because the prompt states "incident response"
- **C.** Allow, but redact the customer names first
- **D.** Deny, because the access purpose must come from something the organisation controls (such as an assigned incident), and the real use is a prohibited purpose, and deny wins

<details><summary><b>Answer</b></summary>

**Answer: D.** Purpose-based access control asks why the read is happening. The purpose a principal may claim is itself authorised from controlled sources such as case assignment, never taken from free text in a prompt, and a prohibited purpose beats any allow. Role alone (A) ignores purpose, the prompt's claim (B) is untrusted input, and redaction (C) does not make a prohibited use allowed.

**Learn it:** [Purpose-based access control](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md#26-purpose-based-access-control-the-attribute-rbac-forgets)
</details>

### Q28. The pilot ended, the identity did not

**Domain 4 · objective 4.7**

An AI pilot ended three months ago. Its service principal still exists with read access to two data stores, and no one is listed as its owner. What is the BEST action?

- **A.** Disable it now, then delete it after confirming nothing depends on it, and add non-human identities with named owners and expiry dates to the regular access review
- **B.** Leave it, because nobody is using it
- **C.** Rename it so it is clearly marked as old
- **D.** Reset its secret and keep it in case the pilot restarts

<details><summary><b>Answer</b></summary>

**Answer: A.** An orphaned identity with access is a ready-made foothold: nobody notices if it is used. Deprovisioning closes it, and putting NHIs into the lifecycle (owner, expiry, review) stops the next one. Leaving, renaming or resetting it all keep the access in place.

**Learn it:** [The identity lifecycle for non-human identities](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md#24-the-identity-lifecycle-for-non-human-identities)
</details>

---

## Domain 5: Secure AI operations and incident response

### Q29. What makes an AI playbook different

**Domain 5 · objective 5.1**

You are adapting the company's standard incident response playbook for AI systems. Which addition is MOST specific to AI incidents?

- **A.** A call tree for the incident commander
- **B.** A template for the management summary
- **C.** First containment steps per AI incident category (for example tools or connectors off for prompt injection, rollback to the last approved hash for supply chain) and preservation of model version, prompts, retrieved context and tool-call traces
- **D.** A rule to notify the help desk of outages

<details><summary><b>Answer</b></summary>

**Answer: C.** Call trees, summaries and help-desk notices already exist in any IR programme. What AI adds is category-specific containment (kill switches, credential revocation, index rebuild from a known-good snapshot) and the evidence that only AI systems have: which model version, which prompt and context, which tool calls. Without those artefacts the incident cannot be reconstructed.

**Learn it:** [AI incident management](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#24-ai-incident-management)
</details>

### Q30. Logging prompts that contain personal data

**Domain 5 · objective 5.2**

The SOC wants full prompt and completion logs from a customer-facing assistant for detection. Prompts often contain personal data. What is the BEST approach?

- **A.** Do not log prompts at all, to avoid the privacy issue
- **B.** Log a structured trace of each interaction with personal data redacted or tokenised at collection, keep it in an access-controlled, tamper-evident store with a set retention, and correlate it in the SIEM
- **C.** Log everything in plain text to the SIEM so analysts have full context
- **D.** Let developers keep debug logs on the application servers

<details><summary><b>Answer</b></summary>

**Answer: B.** Detection needs the trace (who, which model, which tools, what was blocked), and privacy needs minimisation, so the answer is masked telemetry with controlled access, integrity and retention. No logging (A) blinds the SOC, plain-text logging (C) creates a new store of sensitive data, and debug logs on servers (D) are neither protected nor correlated.

**Learn it:** [What to log: a trace, not a debug log](../05-agent-security/monitoring-and-response/README.md#23-what-to-log-a-trace-not-a-debug-log)
</details>

### Q31. An agent that suddenly exports a lot

**Domain 5 · objective 5.3**

At 02:00 an AI agent's calls to a data-export tool jump to forty times its baseline for one user session, to a destination it has never used. What should the detection logic do?

- **A.** Ignore it, because the agent is authorised to call the tool
- **B.** Raise a low-priority ticket for review next week
- **C.** Retrain the agent's model with examples of normal behaviour
- **D.** Treat the combination of a rate anomaly and a new destination as high severity and trigger automatic containment, with human review before the agent is released

<details><summary><b>Answer</b></summary>

**Answer: D.** Baselines plus rules catch what permissions allow but behaviour does not explain: a large rate spike and a never-seen destination together point to exfiltration, perhaps through prompt injection. Agents act faster than people can triage, so high-severity anomalies get automatic containment first. Authorisation (A) is exactly what an attacker abuses, a week's delay (B) loses the data, and retraining (C) is not a response.

**Learn it:** [Detection: baselines plus rules](../05-agent-security/monitoring-and-response/README.md#24-detection-baselines-plus-rules)
</details>

### Q32. Scoring an agentic finding with AIVSS v1.0

**Domain 5 · objective 5.4**

Your team scores an agent vulnerability with OWASP AIVSS v1.0 as summarised in the repo lesson. Which statement about the method is TRUE?

- **A.** The CVSS v4.0 score is kept unchanged and published alongside, and the AIVSS score is never lower than it
- **B.** AIVSS lowers the CVSS score when compensating controls exist
- **C.** The Agentic Uplift value is added to the CVSS score to give the final score
- **D.** The EPSS probability sets the final score

<details><summary><b>Answer</b></summary>

**Answer: A.** In v1.0 (as summarised in the repo lesson, checked on aivss.owasp.org on 31 December 2026) CVSS v4.0 is computed as usual and published beside AIVSS, agentic metrics decide an Effect Class, and a lookup table gives a score that is the higher of the table cell and CVSS. Agentic Uplift is reported for information only and never changes the score, and EPSS is recorded as metadata. Re-check the specification before relying on details, since v1.0 is new.

**Learn it:** [The official OWASP AIVSS v1.0](../02-llm-security/ai-vuln-scoring-and-disclosure/README.md#29-the-official-owasp-aivss-v10-december-2026-side-by-side-with-the-labs-formula)
</details>

### Q33. The FIRST move against a hijacked agent

**Domain 5 · objective 5.5**

An agent that reads customer emails was prompt-injected and is forwarding attachments to an external address. What should the responder do FIRST?

- **A.** Delete the agent's logs to stop the attacker reading them
- **B.** Start retraining the model with injection examples
- **C.** Contain across layers at once (revoke the agent's credentials, block its egress, disable the forwarding tool and freeze its queues) while preserving its traces and state as evidence
- **D.** Email the external address and ask them to delete the data

<details><summary><b>Answer</b></summary>

**Answer: C.** Containment comes first and must cover identity, network, application and data together, because an agent does not stop to reconsider when it sees a warning. Evidence is preserved, not destroyed (A). Retraining (B) is slow and may not be the right fix, and contacting the attacker (D) is not containment.

**Learn it:** [Response: match the response to risk and confidence](../05-agent-security/monitoring-and-response/README.md#25-response-match-the-response-to-risk-and-confidence)
</details>

### Q34. "Who did this?" in the first hour

**Domain 5 · objective 5.6**

One hour into an AI data-theft incident, an executive insists that the team name the attacker before taking any containment step. What is the BEST response?

- **A.** Agree, and pause containment until the threat intelligence team names a group
- **B.** Contain now; explain that attribution is pursued only where a decision depends on it (law-enforcement referral, extortion payment, insurance, threat sharing) and will be reported with a confidence level and evidence
- **C.** Name the group whose ATT&CK techniques match best, so the executive has an answer
- **D.** Refuse to discuss attribution at all

<details><summary><b>Answer</b></summary>

**Answer: B.** Attribution is the least certain part of most investigations and is usually not needed to contain, eradicate or recover, so it must never delay containment. When it matters, it is written with estimative language and the evidence layers. Matching techniques to a group name (C) means "consistent with", not proof, and refusing outright (D) ignores the decisions that do depend on it.

**Learn it:** [Attribution: only when the answer changes a decision](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/02-digital-forensics-and-evidence-handling.md#210-attribution-who-did-it-and-only-when-the-answer-changes-a-decision)
</details>

### Q35. Restore the vector store or rebuild it?

**Domain 5 · objective 5.7**

After a poisoning incident, a RAG vector store must be recovered. A clean snapshot from before the incident exists, but the embedding model was upgraded to a new version after that snapshot. What is the BEST recovery approach?

- **A.** Restore the snapshot, because it predates the incident
- **B.** Restore the snapshot and re-embed only the documents added since
- **C.** Keep the poisoned store and add a stricter output filter
- **D.** Fully re-index from the authoritative source with the current embedding model, checking the deletion ledger so erased data is not brought back

<details><summary><b>Answer</b></summary>

**Answer: D.** Vectors from different embedding model versions are not comparable, so old vectors would not match new query vectors: a version change forces a full re-index. Rebuild from the system of record, and apply the tombstone list so earlier erasures stay erased. A and B leave incompatible vectors in place, and C leaves poisoned content in the index. Because a full re-index often takes longer than the RTO, measure it in a drill beforehand.

**Learn it:** [Vector store: snapshot restore vs full re-index](../cybersecurity-track/14-defending-against-ai-driven-attacks/09-ai-continuity-and-recovery.md#24-vector-store-snapshot-restore-vs-full-re-index)
</details>

---

## Domain 6: AI threats, testing and lifecycle management

### Q36. Editing the knowledge base

**Domain 6 · objective 6.1**

In a STRIDE threat model of a RAG assistant, an insider with write access to the document library quietly changes a policy page so the assistant gives wrong refund rules. Which STRIDE category fits BEST?

- **A.** Tampering
- **B.** Spoofing
- **C.** Repudiation
- **D.** Elevation of privilege

<details><summary><b>Answer</b></summary>

**Answer: A.** Unauthorised modification of data that the system trusts is tampering, here aimed at the retrieval corpus, which the model treats as ground truth. Spoofing is pretending to be someone else, repudiation is denying an action, and elevation is gaining rights you should not have; the insider already had write access and used it to change data.

**Learn it:** [STRIDE for LLM apps](../caisp-course/ch5-threat-modeling-ai-systems/03-stride-for-llm-apps.md)
</details>

### Q37. Rolling out a new model version

**Domain 6 · objective 6.2**

A new model version passed offline evaluation. What is the BEST way to put it into production?

- **A.** Switch all traffic at once during a quiet period
- **B.** Let each team choose when to switch
- **C.** Release it to a small share of traffic first, compare safety and quality metrics against the current version, and roll back automatically if they regress
- **D.** Run both versions forever and let users pick

<details><summary><b>Answer</b></summary>

**Answer: C.** Offline evaluation never covers all real traffic, so a staged or canary rollout limits how many users see a regression and gives a measured, automatic rollback. A big-bang switch (A) exposes everyone, uncoordinated switching (B) breaks change control, and permanent dual running (D) doubles the attack surface.

**Learn it:** [Model deployment lane](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md#22-lane-1-model-deployment)
</details>

### Q38. Training on images nobody checked

**Domain 6 · objective 6.3**

The marketing team wants to fine-tune an image model on a large set of images scraped from the web, with unclear licences. What should happen FIRST?

- **A.** Start training, because using public images for training is always allowed
- **B.** Review the licences and terms that apply, record the data's provenance, and get legal review of the intended use before any training
- **C.** Add a watermark to the generated images
- **D.** Generate synthetic images from the scraped set and train on those instead

<details><summary><b>Answer</b></summary>

**Answer: B.** Training-data rights depend on the licence, the terms of the source and the law that applies; there is no universal permission, so the check comes before use and is documented. A watermark on outputs (C) does not fix rights in the inputs, and synthetic images generated from the scraped set (D) inherit the same restrictions.

**Learn it:** [Intellectual property risk: training data, outputs and licences](../07-ai-governance/03-ai-risk-management.md#210-intellectual-property-risk-training-data-outputs-and-licences)
</details>

### Q39. Three in twenty

**Domain 6 · objective 6.4**

A red-team prompt makes the assistant reveal its hidden system prompt in 3 of 20 identical attempts. How should the result be recorded?

- **A.** As "not reproducible", because it failed most of the time
- **B.** As "fixed", because the last attempt failed
- **C.** As a pass, because the success rate is under 20%
- **D.** As a finding with a 15% success rate over 20 runs, with model version, parameters and full transcripts

<details><summary><b>Answer</b></summary>

**Answer: D.** LLM outputs are non-deterministic, so success is a rate, not yes or no. An attacker only needs one success and can retry for free, so 15% is a real finding. Record the rate with the evidence needed to reproduce it, and re-measure it after a fix.

**Learn it:** [Why N runs: success is a rate, not a yes/no](../02-llm-security/security-testing/README.md#23-why-n-runs-success-is-a-rate-not-a-yesno)
</details>

### Q40. Before red-teaming a live agent

**Domain 6 · objective 6.4**

You are asked to red-team a production agent that can send emails and create refunds. What should be in place FIRST?

- **A.** A written scope and rules of engagement: which systems and tools may be triggered, test accounts and data, limits, stop conditions and who to call
- **B.** The full list of attack prompts you plan to try
- **C.** A new model version to test against
- **D.** Approval from the agent's developers only

<details><summary><b>Answer</b></summary>

**Answer: A.** An agent with real tools can cause real harm during testing, so the engagement must be planned and authorised first: scope, safe test accounts, limits and stop conditions, signed off by the system owner. A prompt list (B) comes later, a new version (C) changes the target, and developers alone (D) cannot accept business risk.

**Learn it:** [The OWASP GenAI Red Teaming Guide: four phases](../02-llm-security/security-testing/README.md#211-the-owasp-genai-red-teaming-guide-four-phases)
</details>

### Q41. A wrong answer with no attacker

**Domain 6 · objective 6.5**

During testing, the assistant gives a wrong answer to an obscure product question. No adversarial input was used, and the answer drives no automated action. How should it be classified?

- **A.** As a critical security vulnerability with an SLA
- **B.** As a security design flaw requiring human review of every answer
- **C.** As a model limitation, tracked as a quality issue, not as a security vulnerability
- **D.** As out of scope and not recorded

<details><summary><b>Answer</b></summary>

**Answer: C.** The question is whether an adversary can cause it. If yes, it is a vulnerability; if nobody needs to attack it but the output drives high-impact actions without checks, it is a design flaw; otherwise it is a model limitation for the quality backlog. It should still be recorded (D is wrong), because a pattern of limitations can become a risk.

**Learn it:** [Triage and report findings](../02-llm-security/security-testing/README.md#210-triage-and-report-findings-isc2-ai-security-domain-6)
</details>

### Q42. Proving the fix works

**Domain 6 · objective 6.6**

A developer added an input filter to stop a jailbreak found by the red team. What is the BEST way to validate the mitigation?

- **A.** Re-run the single original prompt once by hand
- **B.** Add the original attack and variants of it to an automated test suite that runs in CI on every change, measure success rates over several runs, and keep monitoring for residual risk in production
- **C.** Ask the developer to confirm the filter is deployed
- **D.** Close the finding because a filter now exists

<details><summary><b>Answer</b></summary>

**Answer: B.** Filters are often bypassed by small variations, and later changes can quietly undo a fix, so validation needs variants, repeated runs and a regression test that keeps running. One manual retry (A) proves little against a non-deterministic system, and a deployment confirmation (C) or the existence of a control (D) shows nothing about its effect.

**Learn it:** [Step 5: put it in CI](../02-llm-security/security-testing/README.md#step-5-put-it-in-ci)
</details>

---

## Checklist

- [ ] I answered all 42 questions before opening any answer.
- [ ] For every wrong answer I read the linked lesson section and ran its lab.
- [ ] I can explain why each wrong option is wrong, not only why the right one is right.

---

[Certification maps index](README.md) · Back to: [ISC2 AI map](ISC2-AI-MAP.md)
