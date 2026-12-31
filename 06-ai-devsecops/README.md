# Module 06 · AI DevSecOps: Secure Delivery of AI Systems

> **Weeks:** 21–24 · **Time:** ~45 hours · **Outcome:** you can add repeatable, testable security gates to the way AI applications, models and their infrastructure are built and shipped, and you can explain each gate in an interview.

## What and why

Modules 02–05 taught you to secure an AI application's *behavior*: prompts, retrieval, tools and agents. This module secures the **path to production**: the infrastructure code, the container image, the model file, the cluster and the pipeline that ships all of them.

Why it deserves its own module:

- **The weakest point is often not the model.** Public buckets, open AI compute ports, keys in images and over-powered CI tokens have caused more real AI incidents than clever model attacks (see the incidents in each lesson).
- **AI adds new artifacts with their own supply chain.** Model weights can execute code (pickle). Datasets carry licenses and personal data. Behavior can change with no code change. Your pipeline must track and test all of that.
- **Controls only count if they are automatic.** A checklist in a wiki doesn't stop a release. A failing pipeline step does.

Every lesson follows the same pattern: **insecure configuration → a Python policy checker with rule IDs → hardened configuration → tests that prove each rule catches a specific exposure.** Real tools (Checkov, Trivy, hadolint, ModelScan, kube-linter, zizmor, cosign) are optional steps, never required.

## Learning path

| # | Lesson | Weeks | You build | Rules |
|---|---|---|---|---|
| 1 | [Secure IaC for AI infrastructure (Terraform)](terraform/) | 21–22 | A policy checker over `terraform show -json` plans, with expiring waivers | TF-AI-001 … 060 (17) |
| 2 | [Secure model-serving images and model files (Docker)](docker/) | 23 | A Dockerfile linter and a pickle scanner that never loads the file | DF-001 … 012 (12) + model scan |
| 3 | [Hardened model serving on Kubernetes](kubernetes/) | 23 | A manifest checker: PSS, network isolation, workload identity, GPU pools | K8S-001 … 017 (17) |
| 4 | [Secure AI delivery pipelines (CI/CD)](cicd/) | 24 | A GitHub Actions linter, an AI release gate over an AI-BOM and eval evidence, and a deployment approval check | GHA-001 … 011 (11) + GATE-001 … 010 + ENV/APR (11) |
| 5 | [AI runtime security](runtime-security/) | 24 | A vulnerable vs secure model-serving gateway (auth, model access, limits, vault, redacted logs, spans), a runtime monitor and an AI vulnerability register | L1–L8 + RT-001 … 007 |
| 6 | [AI-assisted remediation in the PR loop (Checkov + Kiro)](ai-assisted-remediation/) | 24 | A Checkov-like scanner with SARIF, a plan simulator, a PR simulator, unsafe vs guarded AI fixers, and FixGuard: the gate that only lets real AI fixes merge | AIFIX-001 … 008 (8) |
| 7 | [AI quality monitoring: hallucination, bias and drift after launch](ai-quality-monitoring/) | 24 | A groundedness scorer and an LLM judge calibrated against human labels (kappa), sliced evals with Wilson intervals and fairness metrics plus a reweighting fix, PSI/KS/embedding drift, a 10% online eval with a hysteresis alert, a refreshed and contamination-checked golden set, and a canary set for silent model updates | AIQ-001 (quality), AIQ-003 (upstream change) |
| 8 | [AI infrastructure and MLOps security: five lanes on one DevOps foundation](ai-infrastructure-and-mlops-security/) | 22–24 | A config checker over FAKE KServe, vLLM, Triton, MLflow, notebook, pipeline, feature-store, Airflow, GPU pool (time-slicing, MPS, MIG, vGPU), GPU Operator, Kueue, PriorityClass and RDMA configs, plus streaming side-channel padding; a canary/shadow gate that blocks a faster model failing its security eval; a GPU autoscaling cost simulation of a token flood with and without per-tenant quotas | AIINF-001 … 042 (36) + ROLL-001 … 010 |
| 9 | [Cutting AI cost without cutting controls: trim, cache, route, batch, measure](ai-cost-optimisation-security/) | 24 | A toy request pipeline with the five cost stops in a naive and a secure version: policy-safe compression with the guard on original and compressed text, a cache keyed on tenant, scope, policy, model and context fingerprint, routing on server-side facts with a per-model safety gate, a batch path that reuses the same guards, maps by ID and re-checks access, and a release gate on cost AND quality AND safety (naive saves 97.9% and fails 16 of 17 checks; secure saves 90.0% and passes all) | 17 safety checks (trim 3, cache 6, route 2, batch 5, measure 1) |

Week mapping from the [36-week plan](../00-program/36-week-plan.md): week 21 = secure AI SDLC and design-time gates (this page + Terraform); week 22 = model/dataset provenance and artifacts (Terraform artifact storage, the AI-BOM in [CI/CD](cicd/), model files in [Docker](docker/)); week 23 = containers, Kubernetes, secrets, network and workload identity; week 24 = CI/CD, adversarial testing gates, deployment approvals, then [runtime security](runtime-security/): secrets, model access control, gateway limits, telemetry, vulnerability management and incident response (Phase 6 gate). [AI-assisted remediation](ai-assisted-remediation/) extends weeks 21–24: what changes when an AI agent fixes the scanner findings on your pull requests. [AI quality monitoring](ai-quality-monitoring/) completes week 24's *Operate* stage: after launch, watch for hallucination, bias and drift, not only for attacks. [AI infrastructure and MLOps security](ai-infrastructure-and-mlops-security/) revisits weeks 22–24 from the platform side: the five ways DevOps engineers specialise in AI infrastructure (model deployment, serving, MLOps, GPU clusters, platform engineering) and the attack surface each one adds.

Run every lab test in the module:

```powershell
python -m pytest 06-ai-devsecops
```

Expected: `359 passed`.

## Module architecture

![AI secure delivery pipeline: code, data, model, image, deploy, runtime](../images/06-ai-secure-delivery-pipeline.svg)

Six things move to production, and each has its own gate:

| Stage | Main risks | Gate | Lesson |
|---|---|---|---|
| **Code** | Leaked secrets, malicious PRs, hijacked actions, script injection | Secret scan, SAST, dependency audit, pinned actions, least-privilege tokens | [CI/CD](cicd/) |
| **Data** | Poisoning, unlicensed data, PII | Provenance, license, PII-scrub record, dataset hash in the AI-BOM | [CI/CD](cicd/) |
| **Model** | Pickle code execution, swapped weights, untested upgrades | safetensors only, model scan, AI eval bound to the digest, signature, registry promotion RBAC, rollout gate on security evals | [Docker](docker/), [CI/CD](cicd/), [AI infrastructure](ai-infrastructure-and-mlops-security/) |
| **Image** | Secrets in layers, root, big attack surface, CVEs | Multi-stage distroless, non-root, digest-pinned, SBOM, signed | [Docker](docker/) |
| **Deploy** | Public endpoints, static keys, wildcard IAM, privileged pods | Policy as code on plans and manifests, OIDC, private endpoints, admission control | [Terraform](terraform/), [Kubernetes](kubernetes/) |
| **Runtime** | Stolen keys, prompt injection with an exit path, exfiltration, GPU/cost abuse, unpatched runtimes | Gateway auth and model entitlements, quotas and limits, vault-managed keys, default-deny egress, security telemetry and detection, vulnerability SLAs, incident playbooks | [Runtime security](runtime-security/), [Kubernetes](kubernetes/), [AI infrastructure](ai-infrastructure-and-mlops-security/) (engines, GPU sharing, cost-DoS), [Cost optimisation](ai-cost-optimisation-security/) (cache, routing and batch controls), this page |

The enterprise view of the same ideas, used again in the capstone:

![Enterprise capstone architecture](../images/capstone-enterprise-architecture.jpeg)

## Secure AI SDLC: the lifecycle gates

| Stage | Security activity | Evidence |
|---|---|---|
| Intake | Intended use, owner, users, data classes, risk tier | AI system intake record |
| Design | Threat model, data flow, trust boundaries, privacy review | Approved architecture ([Module 01](../01-ai-security-fundamentals/)) |
| Build | Secure coding, dependency and secret checks | CI reports |
| Model / data | Provenance, license, integrity, evaluation | Model and data inventory (AI-BOM) |
| Test | SAST, DAST, LLM / RAG / agent abuse tests | Test and eval reports |
| Release | Artifact integrity, policy approval, rollback plan | Release record, signatures, provenance |
| Operate | Security and quality monitoring (hallucination, bias, drift), quotas, incident response | Dashboards, runbooks, eval-set versions |
| Retire | Revoke access, delete or retain data, archive evidence | Decommission record |

### What to track for models and data (the AI-BOM)

- **Model:** identifier, provider, version or revision, **digest**, format, source/registry, license, base model.
- **Adaptation:** fine-tuning adapters (e.g. LoRA) and their training config.
- **Runtime:** tokenizer, inference runtime, framework and dependency versions.
- **Data:** dataset origin, license, collection method, classification, consent or legal basis, PII handling, snapshot hash.
- **Evaluation:** eval datasets, suites, results, and the model digest they ran on.
- **Storage:** artifact location, access policy, integrity verification.
- **Governance:** approvals and change history.

Threats this inventory helps with: malicious model files, compromised dependencies, poisoned datasets, unauthorized adapters and unreviewed model upgrades.

## Operate: telemetry and incident response (week 24)

The hands-on version of this section is the [runtime security lesson](runtime-security/): a gateway that emits these fields as spans, detection rules over them, and a vulnerability register.

**Security telemetry to collect** for every AI request (attributable, but redacted):

- principal and tenant IDs; correlation / request ID
- model, provider and version (or digest); prompt template version
- policy and guardrail decisions; authorization result
- retrieval source IDs (not the full documents)
- tool, MCP server and action identifiers; approval ID for human-approved actions
- token counts, cost and latency

**Avoid** logging raw prompts, full documents, bearer tokens or personal data by default. If you need samples for debugging, use a separate, access-controlled, short-retention store.

**Runtime controls:** request, token and cost quotas; per-tenant isolation; egress allowlists; secrets manager integration; workload identity; non-root hardened containers; resource limits and network policies; model/API version pinning with rollback; anomaly detection and security alerting.

**Incident playbooks to prepare and tabletop-test:**

| Scenario | First moves |
|---|---|
| Prompt injection with data exposure | Disable the affected tool/feature flag, preserve logs, identify affected tenants, add the payload to the regression suite |
| Unauthorized RAG retrieval (cross-tenant) | Block the index or filter, audit retrieval logs by tenant, notify per policy |
| MCP / tool credential compromise | Revoke tokens, rotate secrets, review tool-call logs for the window |
| Agent action outside scope | Kill switch, roll back the actions, tighten approval policy |
| Model supply-chain tampering | Stop deployments, compare digests with the AI-BOM, roll back to the last signed release, scan all model files |
| Runaway cost / denial of service | Enforce quotas, scale down, block abusive keys, review limits |
| Sensitive data in telemetry | Restrict access, purge per retention policy, fix redaction, assess notification duty |

Use the [AI incident playbook template](../00-program/templates/ai-incident-playbook.md).

## Key concepts glossary

| Term | Meaning |
|---|---|
| **DevSecOps** | Building security checks into the normal development and delivery flow, so they run automatically on every change |
| **Shift left** | Finding problems earlier (in the pull request) where they are cheaper to fix |
| **IaC** (Infrastructure as Code) | Describing cloud resources in files (Terraform, Bicep, CloudFormation) instead of clicking in a console |
| **Policy as code** | Security rules written as code (Python, Rego, CEL) and run automatically against plans, manifests or requests |
| **Terraform plan JSON** | The machine-readable output of `terraform show -json`: what will be created or changed, with final values |
| **Waiver** | A recorded, approved exception to a rule, with an owner, a reason and an expiry date |
| **CMEK** | Customer-managed encryption key: you control the key policy, rotation and audit |
| **Private endpoint** | A private network address for a cloud service, so traffic never uses the public internet |
| **Distroless image** | A container base with only the runtime your app needs: no shell, no package manager |
| **Image digest** | The content hash of an image (`@sha256:…`). Unlike a tag, it can't change |
| **Multi-stage build** | A Dockerfile with a build stage and a smaller final stage; only selected files are copied across |
| **Pickle** | Python's object serialization format. Loading it can run code |
| **safetensors** | A data-only format for model weights: JSON header + raw bytes |
| **Pod Security Standards** | Kubernetes' three security levels for pods: privileged, baseline, restricted |
| **NetworkPolicy** | Kubernetes rules for which pods may talk to which, in and out |
| **Workload identity** | Giving a pod a short-lived cloud identity through its ServiceAccount instead of a stored key |
| **Admission control** | Checks inside the Kubernetes API server that accept or reject objects before they are stored |
| **OIDC federation** | A CI job proves its identity with a short-lived signed token and gets temporary cloud credentials |
| **SBOM** | Software bill of materials: the list of packages in an artifact |
| **AI-BOM / ML-BOM** | A bill of materials for models and datasets: digests, sources, licenses, model cards |
| **SLSA** | Supply-chain Levels for Software Artifacts: a framework for build integrity and provenance |
| **Provenance** | Signed metadata saying how, where and from what source an artifact was built |
| **Sigstore / cosign** | Tools for signing and verifying artifacts, including keyless signing with OIDC identities |
| **Release gate** | An automated step that approves or blocks a release based on evidence |
| **Pwn request** | A privileged CI workflow that runs untrusted pull-request code |

## How the lessons connect

All eight labs use the same fictional team, *support-llm*, so the pieces fit together:

1. **Terraform** builds the private platform: model bucket (CMEK, versioning), private model endpoint, private vector DB, and a CI role trusted through OIDC for *one* repo and environment (TF-AI-042).
2. **Docker** builds the model-server image that runs there. It only accepts safetensors weights (DF-011, `pickle_scan.py`) and runs non-root on a distroless base.
3. **Kubernetes** runs that image with PSS `restricted`, read-only FS, default-deny egress and workload identity, so the pod reads the model bucket from step 1 without a key (K8S-010).
4. **CI/CD** ties it together: the release workflow uses the OIDC role from step 1 (GHA-005), scans the model with the Docker lesson's scanner, re-runs the Module 02 prompt-injection suite, and the release gate checks that the eval ran on the exact model digest in the AI-BOM before the signed image is deployed by digest.
5. **Runtime security** runs in front of the deployed model: a gateway that authenticates each team's key, allows only entitled deployments, enforces token limits, reads the provider key from a vault at call time, and emits redacted spans that a monitor turns into alerts. Advisories for the components in the AI-BOM land in a vulnerability register with SLAs.
6. **AI-assisted remediation** closes the loop on the pull request: when CI's Checkov findings on the team's Terraform are handed to an AI agent (Kiro, Copilot, Amazon Q), FixGuard, a plan check and CODEOWNERS make sure the agent fixed them rather than suppressing them, deleting resources, widening IAM (TF-AI-040 again) or replacing the live database.
7. **AI quality monitoring** watches the same deployed assistant for failures that need no attacker: it samples 10% of conversations (redacted, like the runtime spans), grades them with a judge calibrated against humans, slices quality by user group, measures input drift, and runs a canary set against the provider. Its refreshed golden set is the eval evidence the CI/CD release gate checks before the fix ships, and a silent upstream model change becomes a recorded change in the AI-BOM.
8. **AI infrastructure and MLOps security** looks at the platform under all of this, lane by lane: the model in the registry is signed, pinned and promoted by a second person; the vLLM and Triton engines sit behind the runtime-security gateway with per-tenant token quotas and a bounded autoscaler, one engine per external customer; MLflow, notebooks and the fine-tuning pipeline get SSO and one identity per step; the GPU pools, Kueue quotas and RDMA fabric are split by trust domain; and the canary gate re-uses the CI/CD eval evidence (bound to the digest) to block a faster model that fails the security eval. The golden-path template makes all of it the default for the next team.

The same rule shows up at several layers on purpose: "no static cloud keys" is TF-AI-041, K8S-010 and GHA-005. Defense in depth means a mistake that slips past one checker is caught by the next.

## Module mini-project: the Phase 6 gate

**Goal:** a reproducible, gated delivery pipeline for your capstone (or for the prompt-injection app from Module 02).

Build, in your own repository:

1. **IaC** for the model store and endpoint (any cloud, or plan-only), checked by the Terraform policy checker in CI, with at least one documented waiver that expires.
2. **A Dockerfile** for the app that passes the Docker linter, with weights in safetensors and a model scan step.
3. **Kubernetes manifests** that pass the Kubernetes checker (PSS restricted, default deny, workload identity, limits).
4. **A release workflow** that passes the workflow linter in `--release` mode, runs your AI security suites (including the [red-team harness](../02-llm-security/security-testing/)), writes JUnit, and calls the release gate with an AI-BOM you maintain.
5. **A protected `production` environment** with required reviewers and self-review prevented, checked by `deploy_approval.py` (approval bound to the image digest).
6. **A gateway in front of your model** with per-team model entitlements, token limits, a vault-held provider key, redacted logs and spans, plus three detection rules from the [runtime security lab](runtime-security/).

**Prove it (record these in your journal):**

- Introduce a failing security test (for example, disable the tool policy) and show that the release is **blocked**.
- Change the model file (one byte) or the model version and show that the eval must re-run before release (GATE-001 / GATE-007).
- Show the dependency audit running, and the CI identity using OIDC with least privilege (no static cloud keys anywhere).

**Acceptance criteria:**

- [ ] CI runs security regressions on every PR and blocks on failure.
- [ ] Dependencies and model artifacts are inventoried (SBOM + AI-BOM).
- [ ] No static cloud keys where federation is available.
- [ ] Containers hardened (non-root, read-only FS, digest-pinned).
- [ ] Logs are attributable and redacted.
- [ ] All six Portfolio Project 6 capabilities are present: model scanning, dependency scanning, secrets detection, LLM security tests, policy gates, deployment approvals ([coverage table](cicd/)).
- [ ] A provider key rotation was rehearsed and the old key was proven denied.
- [ ] One incident playbook from the table above was tabletop-tested, with notes.

## Interview questions (system design, cross-cutting)

<details><summary><b>Q1. Design the end-to-end secure delivery pipeline for a company's first production LLM feature.</b></summary>

Start with ownership and risk tier (intake), then a threat model. The pipeline has five parts:

- **PR stage**: secret scan, SAST, dependency audit, IaC and manifest policy checks, workflow linting, unit and authorization tests, and the AI security regression suite (injection, leakage, tool authorization) against a deterministic mock.
- **Model stage**: an approved source, a safetensors-only format, a model scan, a digest and license in the AI-BOM, and evals bound to the digest.
- **Build stage**: a distroless, digest-pinned image, an SBOM, a keyless signature and SLSA provenance.
- **Deploy stage**: a protected environment with reviewers, OIDC credentials, signature verification at admission, and a private endpoint behind an AI gateway.
- **Runtime**: default-deny egress, quotas, redacted security telemetry and incident playbooks.

Everything fails closed, and exceptions have owners and expiry dates.
</details>

<details><summary><b>Q2. A team wants to use an open-weights model from a public hub. What is your process?</b></summary>

1. Check the publisher's reputation and **pin the exact revision** (commit hash).
2. Check the license for the intended use.
3. Download inside an isolated, network-less job and verify the hash.
4. Refuse pickle formats, or convert them in the sandbox with a restricted unpickler. Prefer safetensors.
5. Scan the files, and review any `trust_remote_code` code as normal code.
6. Run the AI security and quality eval suites on that digest.
7. Record everything in the AI-BOM, store it in the private model registry, sign it, and from then on serve only from the registry.

Re-evaluate on every upgrade.
</details>

<details><summary><b>Q3. How do you make sure the model running in production is the one you tested?</b></summary>

Bind everything to digests. The eval report names the model digest. The AI-BOM names the same digest. The release gate hashes the actual file and compares all three. The model is either baked into an image that is signed and deployed by digest, or pulled from a versioned, write-protected store and verified against the AI-BOM before loading. Admission control only runs signed images, and runtime logs record the model digest per request, so drift is visible.
</details>

<details><summary><b>Q4. Where would you put policy checks: CI, admission, cloud guardrails or runtime? Why?</b></summary>

All four, with different jobs:

- **CI** gives fast feedback on the PR and is cheap to fix.
- **Admission control** (Kubernetes) and **cloud guardrails** (SCPs, Azure Policy, Org Policy) enforce the rules even when CI is bypassed: manual changes, compromised pipelines, other tools.
- **Runtime detection** (CSPM, audit logs, Falco-style rules) catches drift and anything new.

Ideally the rules come from one source, so developers see in CI what production will reject. One layer alone always has a bypass.
</details>

<details><summary><b>Q5. How do you remove long-lived secrets from an AI platform?</b></summary>

- **CI → cloud**: OIDC federation with subject-bound trust.
- **Pods → cloud**: workload identity, one role per workload.
- **Service → service**: mTLS or platform identity.
- **Signing**: keyless Sigstore.
- **Third-party AI API keys that must exist**: a secrets manager, injected at runtime through the CSI driver or External Secrets, never in images, manifests or Git. Rotate them automatically, scope them per environment, and monitor their use.
- **Guardrails**: lint rules (DF-004, K8S-009/010, GHA-005, TF-AI-041) plus secret scanning with push protection, to stop new ones appearing.
</details>

<details><summary><b>Q6. What makes AI DevSecOps different from normal DevSecOps?</b></summary>

- New artifacts with supply chains: model weights (some formats execute code), adapters, datasets with licenses and personal data.
- Behavior that changes without code changes: model versions, prompts, tools, retrieval config, provider-side updates.
- Probabilistic testing: attack success rates, alongside deterministic tests of hard controls.
- New runtime risks: prompt injection with tools and egress, GPU cost abuse.
- New evidence: AI-BOMs, model cards and eval reports bound to digests.

The base practices (pinning, least privilege, signing, policy as code) are the same, applied to these new things.
</details>

<details><summary><b>Q7. Your GPU inference cluster is shared by three product teams. Design the isolation.</b></summary>

- **Per team**: a namespace with PSS restricted, a ResourceQuota on CPU, memory and `nvidia.com/gpu`, a LimitRange, a default-deny NetworkPolicy, its own ServiceAccounts and a workload-identity role.
- **Nodes**: dedicated tainted GPU node pools per sensitivity level. Notebooks and training that load third-party models never share nodes with production inference.
- **GPU sharing**: whole GPUs or MIG between teams; time-slicing only inside one team.
- **Ingress**: an AI gateway with per-team keys and quotas.
- **Runtime**: patched drivers and container toolkit, plus runtime detection.
- **Untrusted tenants** (external customers): separate clusters.
</details>

<details><summary><b>Q8. Which metrics would you report to show the AI delivery pipeline is working?</b></summary>

- **Coverage**: percentage of AI services behind the full gate set; percentage of models with complete AI-BOM entries; percentage of workflows passing the linter.
- **Effectiveness**: releases blocked by each gate (and how many were true positives); time from a new attack technique to a regression test.
- **Hygiene**: number of active waivers and how many expired; number of static credentials left; median time to patch critical CVEs in model-serving images.
- **Outcome**: AI security incidents and their root-cause stage (code, data, model, image, deploy, runtime).
</details>

<details><summary><b>Q9. Scenario: a critical vulnerability is announced in a popular inference runtime you use. Walk through your response.</b></summary>

1. Use the SBOMs and AI-BOMs to find every image and service running the affected version. This is why you need inventories.
2. Assess exploitability: is the vulnerable path reachable, and from where? Network policy and private endpoints may reduce urgency, but don't assume.
3. Patch through the normal pipeline: bump the version, re-run all gates including the AI eval suite (runtimes can change model behavior), sign and deploy by digest.
4. If there is no patch yet, mitigate: tighten ingress, add a WAF or gateway rule, or disable the feature.
5. Check logs for exploitation during the window.
6. Record the timeline and update the playbook.
</details>

<details><summary><b>Q10. Explain to a CTO why the AI release gate is worth the extra minutes in every pipeline run.</b></summary>

"Every release of our AI is a new piece of software we didn't fully write: a model trained on data we didn't fully see, built from packages and tools we don't control. The gate takes a few minutes to prove four things automatically: it's exactly the model we tested, it passed our security tests, we have the rights to use it, and it came from a trusted source. Without that, one bad file or one skipped test can leak customer data or take the product down, and we couldn't show auditors that we checked. A few minutes per release is cheap insurance, and it lets teams ship *faster* because approvals stop being manual."
</details>

## References

- NIST SP 800-218, *Secure Software Development Framework (SSDF)*: https://csrc.nist.gov/pubs/sp/800/218/final
- NIST SP 800-218A, *SSDF Community Profile for Generative AI and Dual-Use Foundation Models* (2024): https://csrc.nist.gov/pubs/sp/800/218/a/final
- NIST AI RMF 1.0 and the Generative AI Profile (NIST AI 600-1): https://www.nist.gov/itl/ai-risk-management-framework
- OWASP Top 10 for LLM Applications 2026 (renumbered from 2025; e.g. Supply Chain is now LLM04, Unbounded Consumption LLM06): https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications (ASI01–ASI10) and OWASP MCP Top 10 (beta): https://genai.owasp.org/ · https://owasp.org/www-project-mcp-top-10/
- CERT-In, *AI Security Auditing Guidelines* v1.0: https://www.cert-in.org.in/
- OWASP Top 10 CI/CD Security Risks: https://owasp.org/www-project-top-10-ci-cd-security-risks/
- SLSA: https://slsa.dev/ · Sigstore: https://www.sigstore.dev/ · CycloneDX ML-BOM: https://cyclonedx.org/capabilities/mlbom/
- NIST SP 800-190, *Application Container Security Guide*: https://csrc.nist.gov/pubs/sp/800/190/final
- Kubernetes Pod Security Standards: https://kubernetes.io/docs/concepts/security/pod-security-standards/
- MITRE ATLAS (AML.T0010 Supply Chain Compromise): https://atlas.mitre.org/
- Lesson-specific references are at the end of each lesson.


## Roadmap coverage

How the roadmap's Phase 6 topics (and the related capstone layers) map to this module:

| Roadmap topic | Where it is covered |
|---|---|
| Secure AI SDLC | This page ([lifecycle gates](#secure-ai-sdlc-the-lifecycle-gates)), [CI/CD §2.1](cicd/) |
| Model and dataset supply chain | [CI/CD §2.3–2.4](cicd/) (AI-BOM), [Docker](docker/) (model files) |
| Artifact integrity and provenance | [CI/CD](cicd/) GATE-001/007, SLSA, cosign; [Docker](docker/) digests |
| AI CI/CD security | [CI/CD](cicd/) GHA-001 … 011, release gate; AI agents fixing findings in the PR loop: [AI-assisted remediation](ai-assisted-remediation/) AIFIX-001 … 008 |
| Container and K8s security for AI | [Docker](docker/), [Kubernetes](kubernetes/); serving engines, MLOps tools, GPU sharing, Kueue and RDMA: [AI infrastructure and MLOps security](ai-infrastructure-and-mlops-security/) |
| Secrets management | [Runtime security §2.2](runtime-security/) (vault, rotation, never in prompts or logs); GHA-005, DF-004, K8S-009/010, TF-AI-041 |
| API gateway and rate limiting | [Runtime security §2.4](runtime-security/); full LLM gateway architecture in [Module 09](../09-enterprise-architecture/) |
| Model access control | [Runtime security §2.3](runtime-security/) (deployment entitlements, team quotas); model registry promotion RBAC: [AI infrastructure](ai-infrastructure-and-mlops-security/) AIINF-004 |
| Progressive delivery of models (canary, shadow) | [AI infrastructure and MLOps security](ai-infrastructure-and-mlops-security/) `rollout_gate.py` (security evals and shadow privacy, ROLL-001 … 010) |
| AI runtime monitoring | [Runtime security §2.5](runtime-security/) (telemetry, spans, RT-001 … 007); [Operate](#operate-telemetry-and-incident-response-week-24) below; model quality after launch (hallucination, bias, drift, online eval, canary set): [AI quality monitoring](ai-quality-monitoring/) |
| AI red teaming and adversarial testing | [02 security testing](../02-llm-security/security-testing/) (harness, N runs, CI gate), wired in by [CI/CD](cicd/) stage 5 and GATE-009 |
| AI vulnerability management | [Runtime security §2.6](runtime-security/) (`vuln_register.py`, SLAs, risk acceptance) |
| Infrastructure as code | [Terraform](terraform/) |
| Portfolio Project 6 (model scanning, dependency scanning, secrets detection, LLM security tests, policy gates, deployment approvals) | [CI/CD §2.8](cicd/) coverage table; approvals in `deploy_approval.py` |
| Skills matrix: "implement monitoring and incident response" | [Runtime security §2.5–2.7](runtime-security/), incident table on this page, [capstone incident exercise](../10-capstone-project/03-red-team-and-incident-exercise.md) |

## Further reading from your library

Read these by title in your `Documents/` folder (not committed to the repo):

- **CERT-In, *AI Security Auditing Guidelines* v1.0**: §8.6 (security, adversarial resilience, incident reporting), §10.3 and §10.3.1 (infrastructure hardening, secrets, patch SLAs, secure MLOps/LLMOps pipeline), §10.4 (AI-specific VAPT), §10.5 (SOC integration and AI detection rules). Best source for "what will an auditor ask for".
- **ISC2 AI Security pilot exam study guide** (a community guide, not an official ISC2 publication): Domain 5, *Secure AI Operations and Incident Response*: telemetry list, triage taxonomy, containment ladder, preserve-versus-contain, vulnerability prioritization by context.
- ***AI Cyber Incident Playbook*** (Izzmier Izzuddin): the stolen model gateway key case and the cloud-abuse-for-AI-workloads case; study how each detection is written as stages on one entity in a time window, and the "benign explanations to test" sections.
- ***SentriX AI SOC* project overview**: an AI-assisted SOC design that correlates before the model, applies deterministic policy after it, and leaves response to the analyst. A good portfolio-project pattern.
- ***API Security Testing Handbook*** (Yamini Yadav): the rate-limiting and authentication chapters (how limits are bypassed, what to test) and sensitive data exposure.
- ***End-to-End API Security***: the API gateway pattern, API key versus OAuth/OIDC, rate limiting, payload protection, data masking and security-context propagation with JWTs.
- ***Mastering AI-Powered DevSecOps*** (Brine Ketum): the chapters on securing AI/ML pipelines and on automated vulnerability remediation (automation levels). Skim; treat its statistics as marketing claims, not evidence.

---

**Courses for this module (KodeKloud / Udemy):** see [00-program/learning-resources.md](../00-program/learning-resources.md).
