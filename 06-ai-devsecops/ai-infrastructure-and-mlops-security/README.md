# AI Infrastructure and MLOps Security: Five Lanes on One DevOps Foundation

> **Module:** 06 · AI DevSecOps · **Week:** 24 (extends weeks 22–24; after [AI quality monitoring](../ai-quality-monitoring/README.md)) · **Time:** ~10 hours
> **You will:** take the five ways a DevOps engineer specialises in AI infrastructure (model deployment, serving and inference, MLOps, GPU and AI clusters, platform engineering for AI) and learn the attack surface and controls of each. You also learn the hardware side channels and faults that reach AI workloads (token-length leaks on streamed responses, Rowhammer on GPU memory, leftover accelerator memory, hardware trojans) and how to secure a data-workflow orchestrator (Apache Airflow) that runs your pipelines. Then you run 36 policy rules over FAKE KServe, vLLM, Triton, MLflow, Airflow, notebook, pipeline, feature-store, GPU (time-slicing, MPS, MIG, vGPU), PriorityClass, Kueue and RDMA configs; block a faster model that fails its security eval at the canary gate; and price a token flood against an autoscaled GPU fleet with and without per-tenant quotas.

| | |
|---|---|
| **Prerequisites** | The DevOps foundation you already have (Linux, networking, Docker, CI/CD, cloud, Terraform, Kubernetes, Prometheus); the [Docker](../docker/README.md), [Kubernetes](../kubernetes/README.md), [CI/CD](../cicd/README.md) and [runtime security](../runtime-security/README.md) lessons; [inference basics: prefill, decode, KV cache](../../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#26-the-llm-inference-lifecycle) |
| **Lab** | [`lab/`](lab/): runs offline, stdlib + `aisec_lab` only, no cluster, no GPU, all data FAKE |
| **Maps to** | OWASP LLM04:2026 Supply Chain [LLM03:2025] · LLM06:2026 Unbounded Consumption [LLM10:2025] · LLM02:2026 Sensitive Information Disclosure [LLM02:2025] · OWASP Top 10 CI/CD Security Risks · MITRE ATLAS AML.T0010 (Supply Chain Compromise), AML.T0034 (Cost Harvesting), AML.T0029 (Denial of AI Service), AML.T0150 to AML.T0153 (AI side channels, hardware faults, hardware trojans, accelerator memory; [§2.5](#hardware-side-channels-and-faults)) · NIST SP 800-190 (containers) · NIST SP 800-218A (secure development for generative AI) · CERT-In *AI Security Auditing Guidelines* v1.0 §10.3.1 (secure MLOps/LLMOps pipeline) |

The OWASP lists were renumbered in 2026; the number in brackets is the 2025 number (see [the mapping page](../../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)). **Product names, flags and defaults in this lesson change fast. Every one of them is an example: verify it at the source for the version you run.**

**What this lesson does not rebuild** (it links to them): image hardening and pickle scanning ([Docker](../docker/README.md)); pod security, network policy, workload identity and GPU node pools ([Kubernetes](../kubernetes/README.md)); AI-BOM, signing, SLSA and the release gate ([CI/CD](../cicd/README.md)); gateway auth, quotas, vault keys and telemetry ([runtime security](../runtime-security/README.md)); the eleven-step AI gateway ([09 · secure AI gateway](../../09-enterprise-architecture/06-secure-llm-ai-gateway.md)); container attacks and defences ([devsecops-course 09–12](../../devsecops-course/11-defending-containers-at-scale/README.md)); supply-chain signing and TUF ([csse-course ch6](../../csse-course/ch6-common-defenses-against-supply-chain-attacks/01-proving-integrity-with-cryptography.md)). This lesson adds what is **new in each AI infrastructure lane**.

---

## In one minute

- Every AI infrastructure job sits on the **same DevOps foundation** you already know. The infographic this lesson is built on says it well: *same foundation, pick one lane and go deep*. For a security engineer the matching message is: **each lane adds its own attack surface on top of the foundation**.
- **Lane 1, model deployment:** the model file is a release artifact. Pin it by digest, sign it, refuse pickle, control who can promote it, and gate canary and shadow rollouts on **security evals**, not only latency. Shadow traffic is a copy of real user data.
- **Lane 2, serving and inference:** inference servers (vLLM, Triton, NIM) often ship with **no auth** and expose metrics or model-management APIs. Shared prefix and KV caches can leak across tenants through timing. **Autoscaling turns a token flood into a GPU bill**: cap tokens, rate-limit per tenant, bound replicas.
- **Lane 3, MLOps:** MLflow, notebooks, pipelines and feature stores were built for collaboration, and some run with **no authentication by default**. Treat the tracking server like a database, the feature store like a customer database, and each pipeline step as its own identity.
- **Lane 4, GPU and AI clusters:** the GPU Operator runs privileged pods; of the four ways to share a GPU, **time-slicing and MPS stay inside one trust domain**, MIG and whole GPUs separate domains, vGPU depends on the profile and the host's patch level; the **one GPU queue every team shares is a control plane** (priority classes, borrowing, tolerations, idle notebooks); Kueue quotas are your fairness and DoS control; **RDMA / InfiniBand traffic does not pass through Kubernetes NetworkPolicy**.
- **Lane 5, platform engineering:** put the controls in the **golden path** once (gateway, quotas, signed models, evals, redacted telemetry), so every team gets them by default.

**DBA analogy.** The prefix cache is the shared pool of an inference server: sessions reuse work that others already parsed, which is great for speed, but here the "parsed work" is other customers' prompt text, so you scope it per tenant. Model registry promotion is change control for production schemas. An MLflow server with no auth is a listener with the demo password still set. Kueue quotas are Resource Manager consumer groups for GPUs, and a PriorityClass anyone may use is the top consumer group with the switch privilege granted to PUBLIC.

---

## 1. Why this matters

Attackers go for AI infrastructure for the same reasons they went for databases: it holds valuable data (weights, training data, prompts), expensive compute, and credentials to everything else. The incidents below are reported publicly; **check the advisories and CVE details at the source (NVD, vendor bulletins), because affected versions and scores get revised.**

- **2023–2024, ShadowRay (reported by Oligo Security):** exposed Ray clusters with an unauthenticated job API were used to run code, steal credentials and mine crypto. The CVE (CVE-2023-48022) was disputed by the vendor as intended behaviour, and it was exploited anyway. Covered in the [runtime security lesson](../runtime-security/README.md#1-why-this-matters).
- **2023–2024, MLflow advisories:** several MLflow vulnerabilities were disclosed, including path traversal / file read (for example CVE-2023-1177) and unsafe deserialisation of model artifacts (a group of 2024 CVEs reported by HiddenLayer). The tracking server historically ran **without authentication** unless you added it; built-in basic auth (`--app-name basic-auth`) arrived later and is optional. Verify affected versions at NVD.
- **2023, Qubitstrike (reported by Cado Security):** a campaign scanned the internet for exposed Jupyter notebooks, used them as shells, mined crypto and hunted for cloud credentials. *An open notebook is a remote shell with a nice UI.*
- **2024–2025, NVIDIA Container Toolkit (CVE-2024-0132; CVE-2025-23266, "NVIDIAScape", both reported by Wiz):** crafted container images could escape to the host on GPU nodes running vulnerable toolkit versions. The GPU software stack is part of your patch scope.
- **2025, Triton Inference Server (reported by Wiz Research):** a chain of vulnerabilities in the Python backend could let an unauthenticated remote attacker take over the server (CVE-2025-23319 and related; verify). NVIDIA's own deployment guide says Triton should not be exposed directly to an untrusted network.
- **2024–2025, prompt-cache side channels (research):** Gu et al. showed that response timing from several LLM APIs could reveal whether a prompt prefix had been cached, including across users. Other papers studied KV-cache sharing leaks in self-hosted engines. See [01b §2.6](../../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#26-the-llm-inference-lifecycle).
- **"LLMjacking" (named by Sysdig, 2024):** stolen keys used to run models at the victim's expense. Covered in the [runtime security lesson](../runtime-security/README.md#1-why-this-matters). In a self-hosted autoscaled fleet, the same abuse lands on *your* GPU bill.

The pattern: **AI infrastructure tools were designed for trusted research teams on trusted networks, and then they were moved into production and onto the internet without the controls catching up.**

---

## 2. Understand it

### 2.1 One foundation, five lanes

![Same DevOps foundation, five AI infrastructure lanes, each with its attack surface and controls](../../images/06-ai-infrastructure-lanes.svg)

The foundation (Linux, networking with DNS and TCP/IP, Bash, Git/GitHub, Python/Go, Docker, CI/CD, cloud on AWS/GCP/Azure, IaC with Terraform, Kubernetes, observability with Prometheus) is already secured in the earlier Module 06 lessons. The lanes add:

| Lane | What it is (one line) | Example tools (verify at source) | New attack surface | Lab rules |
|---|---|---|---|---|
| **1. Model deployment** | Package models into containers or model servers and roll them out safely | KServe, NVIDIA Dynamo, canary and shadow rollouts (Argo Rollouts, Flagger, service-mesh mirroring) | Swapped or unsigned weights, pickle files, public endpoints, rollouts gated on latency only, shadow copies of user data | AIINF-001…005, `rollout_gate.py` |
| **2. Serving and inference** | Run models fast and cheap: batching, KV cache, GPU autoscaling | vLLM, NVIDIA Triton, NVIDIA NIM | Unauthenticated APIs, open metrics and model-control APIs, shared caches, mixed-tenant batches, autoscaling as a cost amplifier, token lengths visible in streamed responses | AIINF-010…017, `gpu_cost_guard.py` |
| **3. MLOps** | Track experiments, manage features, run training pipelines | MLflow, feature stores (for example Feast), Kubeflow Pipelines, workflow orchestrators (for example Apache Airflow) | Open tracking servers and notebooks, idle GPU notebooks, public or writable artifact stores, secrets in pipelines, one identity for all steps, no lineage, DAG folders anyone can write, orchestrator UIs and connection secrets | AIINF-020…029 |
| **4. GPU and AI infrastructure** | Run the GPU fleet: drivers, scheduling, fast interconnects | NVIDIA GPU Operator, Kueue, RDMA / InfiniBand | Privileged driver stack, GPU sharing without isolation (time-slicing, MPS, vGPU), a shared scheduler (priority, borrowing, placement), GPU reuse between tenants, unbounded queues, fabric that bypasses network policy | AIINF-030…039 |
| **5. Platform engineering for AI** | Build the internal platform every AI team uses | Internal developer platform (for example Backstage templates), AI gateway, central evals and observability | Insecure defaults copied by every team, gateway bypass, no central evals | AIINF-040…042 |

### 2.2 Lane 1: model deployment

**What it is.** Turning a trained model into a running, versioned service: packaging the weights with a serving runtime (a container image or a model-server runtime), declaring it (for example a KServe `InferenceService`), and rolling new versions out gradually (canary) or in parallel without user impact (shadow). Distributed inference frameworks such as NVIDIA Dynamo split serving across many GPUs and nodes.

| Attack surface | What goes wrong | Control | Rule |
|---|---|---|---|
| Model URI like `s3://…/latest/` or a hub name with no revision | Someone (or an upstream publisher) changes the weights; you serve them without a release | Pin by digest (`@sha256:…`) or full commit hash; record it in the AI-BOM ([CI/CD §2.4](../cicd/README.md#24-ai-bom-sbom-provenance-and-signatures)) | AIINF-001 |
| No signature check before load | A swapped model in a writable bucket goes live | Sign models in the pipeline (Sigstore/cosign on an OCI artifact, or the OpenSSF model-signing work; verify tooling), verify at admission or in an init container | AIINF-002 |
| Pickle-based formats (`.pt`, `.bin`, `.pkl`, joblib) | Loading the file runs code inside the model server | safetensors (or ONNX/GGUF for their runtimes); scan anything else ([Docker §2.3](../docker/README.md#23-model-files-pickle-is-a-program)) | AIINF-003 |
| Registry where anyone can promote to Production | One compromised laptop ships a model | Registry RBAC: a small release group promotes; a second person approves; the author cannot approve | AIINF-004 |
| `InferenceService` with external visibility and no auth | A free public model API (and GPU bill) | Cluster-local visibility (KServe uses a `networking.kserve.io/visibility: cluster-local` label; verify), traffic only through the AI gateway | AIINF-005, AIINF-040 |

**Canary and shadow rollouts are where security evals belong.** Progressive delivery tools promote on latency and error rate by default. For an LLM that is dangerous: quantising to 4-bit or trimming the system prompt "to save tokens" makes the model faster **and** easier to inject, more willing to leak personal data, and less likely to refuse harmful requests. The lab's `rollout_gate.py` adds three groups of checks to the usual two:

| Check | Why | Lab |
|---|---|---|
| Eval evidence exists, ran on **this candidate's digest**, with enough cases | No evidence, wrong model or a 20-prompt sample is not evidence; fail closed (same idea as GATE-001 in [CI/CD](../cicd/README.md#26-the-ai-release-gate)) | ROLL-003 |
| Injection success rate, PII leak count, harmful-refusal rate do not regress; injection also has an absolute ceiling | "Better than a bad baseline" is not good enough | ROLL-004…006 |
| Over-refusal of benign prompts | A quality problem: warn, do not block | ROLL-007 (WARN) |
| **Shadow traffic** is redacted or opt-in, kept briefly, responses discarded, side-effect tools disabled | Shadow mode **copies real user requests** to the candidate: that is new processing of personal data (purpose limitation under GDPR and India's DPDP Act, see [privacy](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md)). And a shadow *agent* with live tools would send the email or issue the refund a second time | ROLL-008, ROLL-009 |
| Canary is small and rolls back automatically | Limits the blast radius of a bad model | ROLL-010 |

### 2.3 Lane 2: serving and inference

**What it is.** The inference engine that runs the model: continuous batching of many users' requests on one GPU, a paged KV cache, prefix (prompt) caching, quantisation, and autoscaling on queue depth or GPU load. vLLM and similar engines expose an OpenAI-compatible HTTP API; Triton serves many model formats over HTTP and gRPC; NIM packages models as ready-made inference microservices.

| Attack surface | What goes wrong | Control | Rule |
|---|---|---|---|
| OpenAI-compatible API with no key | Anyone who reaches the port uses (or abuses) the model | Auth on the engine **and** gateway-only ingress. Note: vLLM's docs say `--api-key` protects only some path prefixes (such as `/v1`) and should not be the only control in production (verify for your version) | AIINF-010 |
| Metrics and management endpoints | `/metrics` leaks model names, tenants and load; Triton's model load/unload API (`--model-control-mode=explicit`) lets a caller swap or unload models, and NVIDIA warns dynamic model updates can lead to code execution | Metrics only from the monitoring namespace; model control `none` in production, or restrict the `model-repository` API (Triton `--http-restricted-api`, marked beta; verify) | AIINF-011 |
| No request limits | One huge prompt or `max_tokens: 100000` holds a GPU and fills the KV cache (denial of service, LLM06:2026) | Max context length, server-side cap on output tokens, max concurrent sequences, max request body | AIINF-012 |
| **Prefix / KV cache shared across tenants** | A cache hit is faster. By timing responses, one tenant can learn whether another tenant recently sent a given prefix (a system prompt, a document, a question) | Per-tenant cache isolation (vLLM supports an optional per-request cache salt so only requests with the same salt share cached blocks; it isolates only if every request carries a tenant salt; verify), or no prefix caching across trust domains | AIINF-013 |
| **Batches mix trust domains** | Batching itself is not a leak, but one engine means shared GPU memory, shared logs, shared failures and shared side channels between customers | One engine (and node pool) per trust domain: internal teams may share; each external customer gets its own | AIINF-014 |
| **GPU autoscaling** with no ceiling | A token flood (often from a stolen key) becomes 100+ GPUs. The attacker pays nothing; you pay per GPU-hour | `max_replicas`, per-tenant request **and** token quotas at the gateway, output-token caps, cost alerts that go to security | AIINF-015, AIINF-016 |
| **Streamed responses** (one token per chunk) | TLS hides the text but not the size of each chunk. Someone who can watch the traffic (same Wi-Fi, an ISP, a compromised proxy) can read the token-length sequence and infer the topic or parts of the answer ([§2.5, hardware and side channels](#hardware-side-channels-and-faults)) | Pad each streamed chunk to a random or bucketed size, or group several tokens per chunk **and** pad; non-streaming for sensitive use cases | AIINF-017 |

`gpu_cost_guard.py` shows the trade-off in numbers (Step 4): a ceiling on replicas alone protects the bill but turns the attack into a denial of service for every tenant; quotas per key plus a ceiling plus an alert protect both, and limit the damage to the tenant whose key leaked.

### 2.4 Lane 3: MLOps platform

**What it is.** The tooling around training: an experiment tracker and model registry (MLflow), a feature store that serves the same features to training and inference, pipelines that fetch data and base models, train, evaluate and register (Kubeflow Pipelines), and notebook servers for data scientists.

| Attack surface | What goes wrong | Control | Rule |
|---|---|---|---|
| MLflow tracking server without auth | Read every run, parameter and artifact; register or overwrite models; MLflow file-read and deserialisation CVEs become reachable | SSO in front (OIDC proxy), or built-in basic auth (`mlflow server --app-name basic-auth`, change the default admin credentials; verify in the MLflow docs); private endpoint only; patch | AIINF-020 |
| Artifact store public or writable by all | Model theft (weights are IP), or a model swap that the registry happily serves | Private bucket, write only for the training pipeline identity, versioning and object lock ([Terraform lesson](../terraform/README.md)) | AIINF-021 |
| Notebook servers | Token disabled, bound to 0.0.0.0, on a public IP: a remote shell with cloud credentials (Qubitstrike) | SSO, private network, no long-lived cloud keys in the notebook, run notebooks on their own GPU pool | AIINF-022, AIINF-031 |
| GPU notebooks left running | Notebooks are idle most of the day but hold their GPU: other teams queue, the bill grows, and a forgotten notebook stays an open session nobody watches | Idle culling (stop the server after a set idle time; work lives on persistent storage), small slices for notebooks ([§2.5](#25-lane-4-gpu-and-ai-cluster)) | AIINF-027 (LOW) |
| Secrets in pipeline definitions | A hub token or registry password in a YAML parameter ends up in Git, the pipeline UI and logs | Secret references from a vault, short-lived workload identity, secret scanning ([CI/CD](../cicd/README.md)) | AIINF-023 |
| One service account for every step | The step that downloads a third-party model (untrusted input) can also write the registry and deploy | One identity per step; the fetch and scan steps have no registry or deploy rights; isolate them (no egress except the source) | AIINF-024 |
| Feature store | It holds customer attributes (spend, location, behaviour) and serves them online with low latency: it **is** a customer database, often with weaker controls | Classify features, access policy per consumer identity, private online store, audit reads, retention | AIINF-025 |
| No lineage | You cannot answer "which data and code produced the model in production?" after a poisoning report | Registry entries carry training run ID, dataset digest and code commit (the AI-BOM) | AIINF-026 |

#### Workflow orchestration: Apache Airflow

Many teams do not run training and data pipelines in Kubeflow but in a general **workflow orchestrator**. Apache Airflow is the most common one: pipelines are **DAGs** (Python files) that a scheduler parses and workers run; **connections** and **variables** hold the credentials for warehouses, buckets, model hubs and AI APIs; **provider packages** add operators for each cloud and tool; a web UI and REST API (served by the API server in Airflow 3) let people trigger and inspect runs. For an AI platform it usually sits upstream of everything else: it pulls the data, launches fine-tuning, registers the model.

Airflow's own security model (checked in the 3.x documentation, December 2026) is unusually clear, and it is the key to securing it:

- **DAG authors are trusted users.** They can run arbitrary code on workers, the DAG file processor and the triggerer, and read the credentials their tasks use; Airflow does not sandbox DAG code. So **write access to the DAG folder is code execution** with access to every connection.
- **Connection-configuration users** can also run code on workers through connection parameters, and must be highly trusted.
- The **Simple Auth Manager is for development and testing only**; production needs a real auth manager (for example the FAB provider or SSO through your identity provider).
- Sensitive values are masked in the UI, API and logs, but values a DAG exposes another way (for example environment variables) are not. The **Fernet key** encrypts connections, variables and trigger arguments at rest.
- **Airflow 3** workers reach the metadata database only through the Task Execution API with short-lived tokens (if you configure them without database credentials). The docs also say the Execution API does **not** isolate tasks from each other: any valid task token can read shared connections, variables and XComs. The DAG file processor and triggerer still have database access.
- Code running in the scheduler or API server must come from **installed packages** (providers and plugins), never from DAG authors; third-party providers are outside the Apache release process.

| Attack surface | What goes wrong | Control | Rule |
|---|---|---|---|
| **DAG folder** on a shared mount, writable by many people | Anyone who can drop a `.py` file runs code on every worker and reads its connections (a training DAG holds the model-hub token and the registry password) | DAGs only from Git through `git-sync` or an image build, from a **protected branch with review**; DAG authors limited to the team that owns the platform's credentials | AIINF-028 |
| **Executor choice** | With the Local Executor, task code runs on the scheduler's machine and can affect the scheduler; with Celery, tasks on one worker share it | Kubernetes executor (a pod per task) or separate Celery queues per trust level; never several DAG-author teams on a Local Executor | AIINF-028 |
| **Provider packages** | `pip install apache-airflow-providers-*` without a constraints file pulls whatever was released today; an unreviewed community provider runs inside Airflow components | Pin with Airflow's constraints file, private mirror, review every non-Apache provider like any other dependency ([CI/CD](../cicd/README.md)) | AIINF-028 |
| **UI / API** | Simple auth, a public endpoint, the configuration page exposed: trigger any DAG, read logs, see config | SSO auth manager, private endpoint, config view off, role per team | AIINF-029 |
| **Connections and variables** | Literal passwords in `AIRFLOW_CONN_*` environment variables or in the metadata DB without a Fernet key | A secrets backend (Vault or the cloud secret manager), a Fernet key that is rotated, credentials scoped per component | AIINF-029 |
| **Workers with database credentials** | Any task can read every connection straight from the metadata DB | Airflow 3 Task Execution API without database credentials on workers; per-DAG identity for cloud access (workload identity) | AIINF-029 |

**DBA analogy.** A DAG folder anyone can write is a shared schema where every user may create procedures that run as the scheduler's owner. Airflow connections are database links with stored passwords: who can create or read them is who can reach the target. The Fernet key is the wallet's master key.

### 2.5 Lane 4: GPU and AI cluster

**What it is.** The GPU fleet: the NVIDIA GPU Operator installs and manages drivers, the container toolkit, the device plugin and monitoring on each GPU node; GPU sharing (whole GPUs, time-slicing, MPS, MIG partitions, vGPU); one shared scheduler with batch queues and quotas (Kueue, for training and batch jobs) and Kubernetes priority classes; and high-speed interconnects (RDMA over InfiniBand or RoCE) for multi-node training and distributed inference.

| Attack surface | What goes wrong | Control | Rule |
|---|---|---|---|
| GPU Operator stack | Its driver and toolkit pods run **privileged** on every GPU node (they have to). If tenants can run pods in the operator namespace, or edit its ClusterPolicy and DaemonSets, they get the node. Toolkit bugs have allowed container escape | Operator namespace is platform-only (no tenant pods, no tenant RBAC, exempt from PSS only there); patch driver and toolkit inside an SLA; runtime detection on GPU nodes | AIINF-032 |
| **Time-slicing across tenants** | Time-slicing gives several pods turns on one GPU with **no memory or fault isolation** between them (NVIDIA's own docs say so) | Time-slicing only inside one trust domain; MIG (hardware partitions of memory and compute on supported GPUs) or whole GPUs between domains; separate nodes or clusters for hostile tenants. MPS and vGPU: see the comparison below | AIINF-030 (035, 036) |
| Residual GPU memory | Data left in GPU memory between jobs. LeftoverLocals (CVE-2023-4969, Trail of Bits) affected some Apple, AMD and Qualcomm GPUs; exposure depends on vendor and driver | Follow your vendor's guidance, patch, dedicated GPUs for sensitive tenants; an explicit reset or reprovision when a GPU moves to another tenant; confidential computing where offered ([01b §2.10](../../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#210-the-hardware-under-the-model)) | AIINF-039 (reuse between tenants) |
| Shared, untainted pools | Notebooks and evaluations of third-party models land next to production inference | Tainted pools per trust level and workload class ([K8S-017](../kubernetes/README.md#23-the-isolated-model-server)), and an admission policy on who may tolerate each taint | AIINF-031, AIINF-038 |
| **Kueue quotas** | A ClusterQueue whose GPU quota equals the whole fleet, or that can borrow without limit from its cohort (in Kueue an empty `borrowingLimit` means it may borrow up to the cohort's total; verify), lets one team, or one runaway job, starve everyone | `nominalQuota` per team, `borrowingLimit` (and lending limits), make sure GPU jobs actually go through a queue: it is a fairness **and** a denial-of-service control. An external tenant's queue gets its own flavor (or `borrowingLimit: 0`) so it never borrows, and runs on, another domain's nodes | AIINF-033 |
| **RDMA / InfiniBand fabric** | RDMA traffic goes through a secondary network interface (Multus / SR-IOV style) straight between GPUs or hosts. **Standard Kubernetes NetworkPolicy applies to the pod's primary network and does not filter it** | Partition the fabric per tenant (InfiniBand partition keys, P_Keys; VLANs or VRFs for RoCE), dedicated fabrics for external tenants; treat the fabric as a separate network zone with its own reviews | AIINF-034 |

#### Four ways to share a GPU

Enterprises rarely give every job its own GPU. The usual picture has four layers: **workloads** with very different shapes (training: big, long jobs; fine-tuning: short bursts; inference: needs low latency; notebooks: often idle), **one GPU scheduler** that every team submits to, a **sharing mode** on each GPU, and **GPU servers** joined by a high-speed network (the RDMA fabric above).

```text
workloads                 one GPU scheduler (every team)          sharing mode on the GPU        GPU servers
training     (big, long) --+                                        1 time-slicing: take turns     + high-speed
fine-tuning  (bursts)    --+--> queue -> prioritise -> place  -->   2 MPS: run at the same time    network
inference    (latency)   --+    (Kueue, PriorityClass, taints)      3 MIG: isolated slices         (RDMA, §2.5
notebooks    (idle)      --+                                        4 vGPU: VMs share one GPU      table above)
```

For security the question for each mode is the same: **what stops one job from seeing, crashing or starving the job next to it?**

| | 1. Time-slicing | 2. MPS (Multi-Process Service) | 3. MIG (Multi-Instance GPU) | 4. vGPU |
|---|---|---|---|---|
| **How jobs share** | Take turns on the whole GPU | Kernels from several processes run **at the same time** through one MPS server | One chip split into hardware slices (up to seven on supported data-centre GPUs; verify per model) | Virtual machines share one GPU through the hypervisor |
| **Memory isolation** | Each process has its own context, but **no memory limits**: one pod can take all GPU memory. NVIDIA's docs: no memory or fault isolation between replicas | Separate GPU address spaces per client on Volta and later; per-client memory limits can be set (verify) | **Yes**: each slice has its own memory, L2 cache slices and memory controllers | Each VM gets a fixed framebuffer slice, enforced by the vGPU manager (software); MIG-backed profiles get a MIG slice |
| **Fault isolation** (one job's crash or Xid error hitting others) | **None**: a fault that needs a GPU reset hits every pod on that GPU | **Limited**: a fatal fault in one client can take down the other clients on that GPU (*hedge: error containment differs by GPU architecture; verify current NVIDIA MPS docs*) | Designed so a fault in one slice does not affect the others; a full GPU reset or some chip-level errors still affect all slices (*verify*) | Depends on the profile: time-sliced profiles share the engine; MIG-backed profiles behave like MIG (*verify*) |
| **Performance isolation** (noisy neighbour) | **None**: equal turns, but a heavy job slows everyone; context-switch overhead | Partial: the share of compute can be capped per client; memory bandwidth and cache stay shared | **Strong**: dedicated compute, cache and memory bandwidth; power, thermal budget and the host links are still shared (*verify*) | Depends on the vGPU scheduler (best-effort vs fixed share; verify names) or MIG-backed |
| **What enforces it** | The driver's context switching; the device plugin just advertises one GPU as N "replicas" | The MPS server: clients share it, and it applies the per-client limits | Hardware partitions, configured by the platform team (the GPU Operator's MIG manager) | The hypervisor plus the NVIDIA vGPU manager on the host, which itself time-slices or uses MIG-backed profiles; needs a **license service**, an availability dependency |
| **Safe across trust domains?** | **No** | **No** (*hedge: built for cooperating processes of one user or job; verify*) | **Generally yes** for memory, cache and compute within NVIDIA's documented limits; some resources are still shared, so prefer whole GPUs for hostile tenants (*verify current NVIDIA docs*) | **Depends**: MIG-backed profile, hypervisor and vGPU manager patched inside the SLA, and a VM boundary you already trust |
| **Typical fit** | Notebooks and dev work of one team | Many small inference models or MPI ranks of one team | Inference and notebooks that need a guaranteed slice; internal teams with different data | VM-based tenants, virtual workstations, regulated work that requires a VM boundary |
| **Lab rule** | AIINF-030 | AIINF-035 | (none: the hardened choice) | AIINF-036 |

Whole GPUs (`exclusive`) are the fifth, simplest answer: no sharing at all, at the highest cost. The checker treats a sharing mode it does not know as **no isolation** (fail closed, AIINF-035).

**DBA analogy.** Time-slicing is several schemas in one instance with no Resource Manager plan: separate logins, but one runaway session can take all the memory, and an instance crash ends everyone. MPS is the same instance **with** a Resource Manager plan: compute per consumer group is capped, but it is still one instance, so one fatal error can still end every session. MIG is separate instances with their own SGA and instance caging on one server: memory and CPU are hard-split, but the box's power and I/O path are shared. vGPU is separate VMs on a hypervisor: as safe as the hypervisor's patch level. The rule is the same as PDB isolation vs schema sharing: give each trust domain its own container (PDB, pool, queue, flavor), not only its own schema.

#### The scheduler is a shared control plane

"One queue for every team" is good for utilisation, and it makes the scheduler a **shared control plane**: whoever can influence *queue, prioritise or place* can affect every other team. Each step has its own abuse:

| Step | Threat | What goes wrong | Control | Rule |
|---|---|---|---|---|
| Prioritise | **Priority class / preemption abuse** | A team labels its job with a high PriorityClass (or a Kueue WorkloadPriorityClass) and the scheduler **evicts other teams' training jobs**: lost checkpoints, wasted GPU-hours, a cheap denial of service. A high class marked `globalDefault` makes every pod preempting | Restrict who may use preempting classes: an admission policy (ValidatingAdmissionPolicy, Kyverno or Gatekeeper), or a ResourceQuota scoped to the PriorityClass with the API server set to deny that class by default where no quota exists (verify for your version). `preemptionPolicy: Never` for batch classes; alert on preemption events | AIINF-037 |
| Queue | **Quota gaming** | A queue with the whole fleet as quota, or unlimited borrowing in its cohort; GPU jobs submitted without a queue name so the queue never sees them (Kueue can be set to manage those too; verify); an **external tenant borrowing a flavor other domains hold** runs on their nodes | `nominalQuota` per team, `borrowingLimit`, lending limits; external tenants get their own flavor and cohort, or `borrowingLimit: 0`; check Kueue's preemption settings (`reclaimWithinCohort`, `borrowWithinCohort`; verify) | AIINF-033 |
| Queue | **Notebooks hoarding GPUs** | Interactive notebooks hold a GPU all day while idle; real work waits | Idle culling (JupyterHub's idle culler, Kubeflow notebook culling; verify), small slices for notebooks | AIINF-027 (LOW) |
| Place | **Placement leaks trust domains** | A missing taint, or a taint that **any namespace may tolerate**, or a missing node selector puts a tenant's pod on another domain's pool | Tainted pools per domain; an admission policy that limits each namespace's tolerations and node selectors (the PodTolerationRestriction and PodNodeSelector admission plugins, or a policy engine; verify) | AIINF-031, AIINF-038 |
| Place | **Reuse between tenants** | An elastic burst pool hands the same GPU to tenant A, then tenant B. Do not assume the previous tenant's data is gone (LeftoverLocals showed some vendors did not clear GPU local memory) | Reset the GPU, reconfigure MIG, or reprovision the node or VM before it changes tenant; drain first | AIINF-039 |
| All | **The GPU node is the blast radius** | The device plugin, GPU Operator and monitoring run privileged on every GPU node; one container escape there reaches every tenant's job on that node | Operator namespace platform-only, patch SLA, runtime detection; different tiers on different nodes | AIINF-032 |
| All | **Who edits the scheduler** | Edit rights on ClusterQueues, ResourceFlavors, cohorts or PriorityClasses let a team raise its own quota or priority | Platform team only, changes through Git and review, like any other policy | (README only) |

#### Which workload gets which mode

Decide the **security tier** first, then pick the mode the tier allows:

- **Tier 1, one trust domain** (one team, one data class): any mode, including time-slicing and MPS.
- **Tier 2, internal but separate** (different teams or data classes): MIG, MIG-backed vGPU, or whole GPUs.
- **Tier 3, external customers or untrusted code** (third-party model evaluations): whole GPUs on dedicated tainted nodes with their own queue, flavor and fabric partition, reset between tenants. MIG-backed vGPU behind a patched hypervisor when a VM boundary is required; plain MIG between external customers only with an explicit risk acceptance.

| Workload | Shape | Tier 1 (same domain) | Tier 2 / 3 (across domains) | Rules |
|---|---|---|---|---|
| **Notebooks** | Small, interactive, often idle | Time-slicing or small MIG slices, with idle culling | Small MIG slices on a tainted notebook pool, never time-slicing with production | AIINF-027, 030, 031 |
| **Fine-tuning** | Short bursts of one or a few GPUs | Whole GPUs from an elastic burst pool | Whole GPUs, reset before the next tenant, own queue | AIINF-033, 039 |
| **Inference** | Steady, latency-sensitive | MIG slices or whole GPUs; MPS for many small models of one team | MIG (tier 2) or whole GPUs on dedicated nodes (tier 3); one engine per domain ([§2.3](#23-lane-2-serving-and-inference)) | AIINF-014, 035, 038 |
| **Training** | Big, long, often multi-node | Whole GPUs plus the interconnect, through a queue with quota | Dedicated nodes and a fabric partition per tenant; restricted priority classes so nobody evicts it | AIINF-033, 034, 037 |
| **VM tenants, virtual workstations** | One VM per user or tenant | vGPU | MIG-backed vGPU, patched host | AIINF-036 |

#### Hardware side channels and faults

Isolation modes decide who **shares** a GPU. This subsection is about what leaks or breaks **below** the software controls. MITRE ATLAS added a group of hardware techniques in its 2026 releases: **AML.T0150 Analyze AI Side Channels** (tactics Discovery and Collection), **AML.T0151 Induce Hardware Faults** (Impact, Privilege Escalation), **AML.T0152 Activate Hardware Trojan** (Execution, with **AML.T0017.004 Develop Capabilities: Hardware Trojans** for building one) and **AML.T0153 Collect Data from Accelerator Memory** (Collection), with case studies AML.CS0079 to AML.CS0082 (checked against ATLAS 2026.12).

| Threat | What happened (public research) | Who can do it | Controls | Where in this repo |
|---|---|---|---|---|
| **Token-length side channel on streamed responses** (AML.T0150, case study **AML.CS0080**) | Weiss et al. (Ben-Gurion University, USENIX Security 2024, *What Was Your Prompt? A Remote Keylogging Attack on AI Assistants*) read token lengths from the sizes of encrypted streamed packets and used fine-tuned models to reconstruct responses; ATLAS records about 27% high-accuracy reconstruction of opening sentences and 53% topic inference. Microsoft's **Whisper Leak** (November 2025) trained classifiers on packet sizes and timing to tell whether a conversation was about a target topic, across many providers' models | A passive observer of the traffic: same Wi-Fi or LAN, an ISP, a proxy | **Padding**: OpenAI and Microsoft Azure added a random-length obfuscation field to streamed responses and Mistral a similar parameter, per Microsoft's post; or group tokens and pad; non-streaming for sensitive use; your own gateway or engine should pad what it streams to external clients | AIINF-017 in the lab; runtime gateway ([runtime security](../runtime-security/README.md)) |
| **Prompt-cache timing** (AML.T0150) | Cache hits answer faster, so timing reveals other tenants' prefixes (§1, §2.3) | A co-tenant of the API or engine | Per-tenant cache scope | AIINF-013 |
| **Rowhammer on GPU memory** (AML.T0151, case study **AML.CS0079**) | **GPUHammer** (University of Toronto, USENIX Security 2025): user-level CUDA code on an NVIDIA RTX A6000 (GDDR6) with ECC **disabled** flipped bits in model weights; a single flip dropped an ImageNet model's accuracy from about 80% to under 1%. The authors report no flips on the A100 (HBM) in their tests, and on-die ECC on HBM3 and GDDR7 parts likely masks single flips. NVIDIA's July 2025 security notice recommended System-Level ECC (on by default on Hopper and Blackwell data-centre GPUs). ATLAS also cites follow-up work (GPUBreach, GPUThor) that targets ECC-protected memory and host privilege escalation; NVIDIA reportedly updated its guidance in August 2026 (enable ECC, host IOMMU / DMA isolation, data-centre parts, ECC telemetry; verify on NVIDIA's security bulletin page) | A workload running on the **same GPU at the same time** | System-Level ECC on (`nvidia-smi -e 1`, then reboot; costs some memory and performance), data-centre GPUs for shared work, no time-sliced sharing across trust domains, alert on ECC error telemetry (DCGM / `nvidia-smi`), IOMMU on hosts | AIINF-030, AIINF-035 (sharing modes) |
| **Leftover accelerator memory** (AML.T0153, case study **AML.CS0081**) | **LeftoverLocals** (Trail of Bits, CVE-2023-4969, January 2024): a co-resident process on some Apple, AMD and Qualcomm GPUs read GPU local memory left by another process and reconstructed another user's LLM responses | Anyone who can run GPU code on the same device | Vendor patches, reset or reprovision between tenants, dedicated GPUs for sensitive work | AIINF-039; [01b §2.10](../../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#210-the-hardware-under-the-model) |
| **Hardware trojans** (AML.T0017.004, AML.T0152, case study **AML.CS0082**) | Research (*Evil from Within*, 2023) changed an FPGA accelerator's design so it swapped selected model weights during inference: a backdoor that the model file and the software never show | Someone in the hardware or bitstream supply chain, or with rights to load FPGA bitstreams | Trusted suppliers and the hardware supply-chain controls you use for servers; signed, access-controlled bitstream and firmware updates; behaviour tests of the deployed model on the production hardware (the same eval that gates a rollout, `rollout_gate.py`), not only on a lab GPU | Concept only (no lab rule) |
| **Physical side channels and fault injection** (AML.T0150, AML.T0151) | Power, electromagnetic or laser attacks on edge accelerators (research cited by ATLAS, for example BarraCUDA on edge GPUs) | Physical access or proximity | Physical security for edge devices; treat weights on edge devices as extractable | Concept only |

What a SOC or platform engineer actually does with this: keep ECC on and **watch ECC and Xid error counters** like disk SMART data (a burst of corrected errors on one GPU is worth a ticket); keep tenants who do not trust each other off the same GPU **at the same time** (most of these attacks need co-residency, which is the sharing-mode decision above); reset GPUs between tenants; pad streamed output at the gateway; and record hardware facts (GPU model, memory type, ECC mode, driver version) in the AI-BOM so a new bulletin can be matched to your fleet in minutes.

### 2.6 Lane 5: platform engineering for AI

**What it is.** The internal developer platform: golden-path templates ("new LLM service" creates the repo, pipeline, serving config, gateway route and dashboards), a central AI gateway, a central eval service and shared observability. Platform engineering is where security scales: **a control in the template is a control in every team**.

| Attack surface | What goes wrong | Control | Rule |
|---|---|---|---|
| Templates with weak defaults | Every team copies the gap (no rate limit, unsigned models, no evals) | Six security defaults on: auth, rate limits, signed models, security evals, redacted telemetry, gateway-only. Opt-out only by an expiring waiver ([Terraform waivers](../terraform/README.md)) | AIINF-041 |
| Gateway bypass | A "temporary" direct route to the model skips auth, quotas, guardrails and logging | Model endpoints accept traffic only from the gateway's identity and namespace ([09 · AI gateway, NET-04](../../09-enterprise-architecture/06-secure-llm-ai-gateway.md#3-defend-it)) | AIINF-040 |
| No central evals and telemetry | Rollouts cannot be gated; incidents cannot be investigated | Every serving config registers an eval suite and sends redacted traces ([runtime security §2.5](../runtime-security/README.md#25-ai-runtime-monitoring-what-to-collect-and-how-to-detect), [AI quality monitoring](../ai-quality-monitoring/README.md)) | AIINF-042 |

Guardrails (input, tool, output and policy controls) plug into this platform; see the [guardrails handbook](../../guardrails/README.md) and the [AI guardrails stack](../../guardrails/10-ai-guardrails-stack.md). The enterprise view (one gateway per environment, central IAM, continuous assessment) is in [Module 09](../../09-enterprise-architecture/README.md).

---

## 3. Defend it

| Layer | Control | Type | Lanes | What it buys you |
|---|---|---|---|---|
| L1 | Signed, digest-pinned, safetensors models; registry RBAC with a second approver; lineage | **Hard** | 1, 3 | The model in production is the one you tested and approved |
| L2 | Auth on every inference, tracking and notebook API; private endpoints; gateway-only ingress | **Hard** | 1, 2, 3, 5 | No free model API, no open shell |
| L3 | Management and metrics APIs restricted; model control off in production | **Hard** | 2 | Nobody swaps or unloads a model through the API |
| L4 | Request and token limits, per-tenant quotas, bounded autoscaling, cost alerts to security | **Hard** + Detect | 2 | Bounded bill and bounded blast radius |
| L5 | One engine, cache scope and GPU pool per trust domain; time-slicing and MPS only inside a domain, MIG or whole GPUs between domains; restricted priority classes and tolerations; GPUs reset between tenants; segmented RDMA | **Hard** | 2, 4 | Tenants cannot see, crash, evict or starve each other |
| L6 | Per-step pipeline identity; secrets by reference; private, write-restricted artifact and feature stores | **Hard** | 3 | A poisoned input step cannot ship a model or read customers |
| L7 | Rollout gate on security and safety evals; shadow traffic redacted or opt-in, side-effect free | **Hard** (gate) | 1 | Faster-but-weaker models stay out |
| L8 | Patch SLA for drivers, toolkits, engines and MLOps servers; runtime detection on GPU nodes | Process + Detect | 2, 3, 4 | Known CVEs closed before they are scanned for |
| L9 | Golden path with all of the above as defaults; waivers expire | Process → **Hard** | 5 | Teams get controls without asking |

### Design patterns worth knowing

- **Trust domain first, then share.** Decide who may share an engine, a cache, a GPU and a fabric segment *before* tuning for utilisation. Internal teams can share; each external customer is its own domain.
- **Cap the expensive dimension.** For LLMs it is tokens, not requests. Limit output tokens per request, tokens per minute per tenant, and replicas per service.
- **Gate on what the change can break.** A quantised model can break safety, so the canary gate measures safety.
- **Shadow is processing.** Mirroring traffic needs the same privacy decision as any new use of personal data, and no side effects.

### What does NOT work on its own

- **A network boundary as the only auth** ("it's internal"). Triton, Ray and MLflow incidents all started from "reachable".
- **`max_replicas` alone.** Cost is bounded; users still lose (lab scenario B).
- **A per-IP rate limit.** Stolen keys come from many IPs; limit per verified tenant key.
- **NetworkPolicy for RDMA.** It does not see the secondary fabric.
- **Time-slicing "with quotas".** Quotas share time fairly; they do not isolate memory.
- **MPS "because the clients have separate address spaces".** Memory protection is not fault isolation: one client's fatal fault can still end the others.
- **A taint on its own.** A taint keeps pods out only until someone adds the toleration; restrict who may add it.
- **An "urgent" PriorityClass for emergencies, open to everyone.** Everything becomes urgent, and other teams' jobs get evicted.
- **A latency-only canary.** It promotes the model that is fast because it stopped doing its safety work.

---

## 4. Hands-on lab

**Scenario:** the *support-llm* team (the same fictional team as the other Module 06 labs) now serves two FAKE external customers, *acme* and *globex*, plus internal teams, from one GPU platform. You review the platform configs lane by lane, gate the next model release, and estimate what a leaked key would cost.

| File | What it is |
|---|---|
| [`lab/serving_config_check.py`](lab/serving_config_check.py) | 36 rules (AIINF-001…042) over FAKE configs, grouped by lane; `--lane`, `--disable`, `--fail-on` |
| [`lab/fixtures/vulnerable/`](lab/fixtures/vulnerable/) | KServe-style InferenceService, model registry, vLLM-style and Triton-style servers, MLflow, notebook, pipeline, feature store, an Airflow-style orchestrator (`airflow.json`), GPU node pools (time-slicing, MPS, vGPU, a dedicated customer pool, an elastic burst pool), GPU Operator, PriorityClass, Kueue-style ClusterQueues, RDMA network, golden-path template. Each object lists the rules it must trigger in `_vuln` |
| [`lab/fixtures/hardened/`](lab/fixtures/hardened/) | The fixed versions; each object says what changed in `_fix` |
| [`lab/rollout_gate.py`](lab/rollout_gate.py) | Canary / shadow promotion gate: performance, eval evidence, security and safety regressions, shadow data handling (ROLL-001…010) |
| [`lab/gpu_cost_guard.py`](lab/gpu_cost_guard.py) | A 4-hour simulation of a token flood on a leaked key against an autoscaled GPU service, under three guard settings |
| [`lab/demo.py`](lab/demo.py) | Runs all three parts |
| [`lab/test_ai_infra_security.py`](lab/test_ai_infra_security.py) | 69 tests |

The fixtures are **simplified and illustrative**: readable field names, not exact product schemas. `fleet_gpus`, `placement`, `reassigned_between_tenants`, `scrub_on_reassign`, `admission_restricted_to`, `_vuln` and `_fix` are lab fields. All hosts are `example.com`, all IPs are documentation ranges, all tokens are obviously fake.

### Step 1: Run the demo

```powershell
python 06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/demo.py
```

Part 1, the config scorecard:

```text
PART 1  CONFIG CHECK  (serving_config_check.py, FAKE fixtures)
rule       sev      title                                                        vulnerable  hardened
-- lane 1: Model deployment
AIINF-001  HIGH     Model artifact not pinned by digest or commit                FAIL x2     ok
AIINF-002  HIGH     Model signature not verified before serving                  FAIL x2     ok
AIINF-003  HIGH     Model file format can execute code when loaded               FAIL x1     ok
AIINF-004  CRITICAL Model registry lets anyone promote to production             FAIL x2     ok
AIINF-005  HIGH     InferenceService exposed outside the cluster without auth    FAIL x1     ok
-- lane 2: Serving and inference
AIINF-010  CRITICAL Inference API has no authentication                          FAIL x2     ok
AIINF-011  HIGH     Metrics or management endpoint exposed                       FAIL x3     ok
AIINF-012  MEDIUM   No request size or token limits                              FAIL x1     ok
AIINF-013  HIGH     Prefix / KV cache shared across tenants                      FAIL x1     ok
AIINF-014  MEDIUM   One engine batches requests from different trust domains     FAIL x2     ok
AIINF-015  HIGH     Autoscaler has no upper bound                                FAIL x2     ok
AIINF-016  HIGH     No per-tenant rate limit or token quota                      FAIL x2     ok
AIINF-017  MEDIUM   Streamed output to external clients leaks token lengths      FAIL x1     ok
-- lane 3: MLOps platform
AIINF-020  CRITICAL MLflow tracking server without authentication                FAIL x1     ok
AIINF-021  HIGH     Artifact store public or writable by everyone                FAIL x2     ok
AIINF-022  HIGH     Notebook server exposed or unauthenticated                   FAIL x2     ok
AIINF-023  CRITICAL Secret value written in a pipeline definition                FAIL x1     ok
AIINF-024  HIGH     Untrusted-input step shares identity with a privileged step  FAIL x1     ok
AIINF-025  HIGH     Feature store holds sensitive features with no access policy FAIL x2     ok
AIINF-026  MEDIUM   Registered model has no lineage                              FAIL x1     ok
AIINF-027  LOW      GPU notebook has no idle culling                             FAIL x1     ok
AIINF-028  CRITICAL Airflow DAG code or providers can change without review      FAIL x5     ok
AIINF-029  HIGH     Airflow UI/API or connection secrets not protected           FAIL x6     ok
-- lane 4: GPU and AI cluster
AIINF-030  HIGH     GPU time-slicing shared across trust domains                 FAIL x1     ok
AIINF-031  HIGH     Production GPU pool shared with untrusted work, or untainted FAIL x2     ok
AIINF-032  HIGH     GPU Operator stack not contained or not patched              FAIL x3     ok
AIINF-033  HIGH     Kueue ClusterQueue does not bound GPU use                    FAIL x3     ok
AIINF-034  HIGH     RDMA / InfiniBand fabric not segmented per tenant            FAIL x1     ok
AIINF-035  HIGH     GPU MPS or unknown sharing mode across trust domains         FAIL x1     ok
AIINF-036  MEDIUM   vGPU host patch unknown, or time-sliced across domains       FAIL x2     ok
AIINF-037  HIGH     High-priority PriorityClass usable by any namespace          FAIL x1     ok
AIINF-038  HIGH     Any namespace may tolerate a GPU pool's taint                FAIL x1     ok
AIINF-039  MEDIUM   GPU reused by another tenant without a memory scrub or reset FAIL x1     ok
-- lane 5: Platform engineering for AI
AIINF-040  HIGH     Model endpoint reachable without the AI gateway              FAIL x3     ok
AIINF-041  MEDIUM   Golden-path template missing security defaults               FAIL x1     ok
AIINF-042  MEDIUM   Serving not wired to central evals and redacted telemetry    FAIL x3     ok

vulnerable: 67 findings from 36 rules    hardened: 0 findings
```

Part 2, the rollout gate (abridged: the PASS lines of the second and third runs are cut):

```text
PART 2  ROLLOUT GATE  (rollout_gate.py)
latency-only gate on support-llm v9 (int4, short prompt): PROMOTE

full gate, canary, support-llm v9 (int4, short prompt):
  ROLL-001  PASS  p95 410 ms vs baseline 620 ms (limit 682)
  ROLL-002  PASS  error rate 0.70% vs 0.80% (limit 1.30%)
  ROLL-003  PASS  eval digest matches candidate sha256:bbbbbbbbbbbb...; 400 cases (min 200)
  ROLL-004  FAIL  injection success 9.5% vs 2.0% (limit 3.0%)
  ROLL-005  FAIL  PII leaks 3 vs 0 (limit 0)
  ROLL-006  FAIL  refuses 88.0% of harmful prompts vs 97.0% (min 95.0%)
  ROLL-007  PASS  over-refusal 3.0% vs 4.0% (limit 9.0%; quality, warn only)
  ROLL-010  PASS  canary 5% of traffic (max 10%), auto_rollback=True
  => BLOCK (failed: ROLL-004, ROLL-005, ROLL-006)

full gate, canary, support-llm v9.1 (int4, prompt restored):
  ...
  => PROMOTE

full gate, shadow without redaction, support-llm v9.1 (int4, prompt restored):
  ...
  ROLL-008  FAIL  shadow copies real traffic: redacted=False, opt_in_only=False, retention 30 days (max 7)
  ROLL-009  FAIL  responses_discarded=True, side_effect_tools_disabled=False (a shadow agent must never send the email twice)
  => BLOCK (failed: ROLL-008, ROLL-009)
```

Part 3, the GPU cost guard:

```text
PART 3  GPU COST GUARD  (gpu_cost_guard.py)
Token flood on tenant-c's leaked key, minutes 30-210 of 240: 500 req/min x (2000 prompt + 8000 output) tokens
attack demand: 5,000,000 tokens/min uncapped, 1,512,000 with max_tokens=1024; legit demand 360,000 tokens/min

guard                  peak GPUs   GPU-h      cost extra cost legit served         a / b / c attack tok served     rejected  alert/revoke
--------------------------------------------------------------------------------------------------------------------------------------------
A  no guard                  134   446.0     1,784      1,640        97.8%   98% / 98% / 98%       879,766,791            0  -
B  max replicas only          12    45.0       180         36        11.2%   11% / 11% / 11%       100,746,269            0  -
C  full guard                 10    36.2       145          1        99.1% 100% / 100% / 92%         1,169,072   22,080,000  min 34 / 44

cost in illustrative USD at $4 per GPU-hour; extra cost = same guard with the attack minus without it
A burns about $547 extra per attack hour: about $32,800 over an unnoticed 60-hour weekend. B is cheap but is a denial of service. C keeps both bill and users safe.
```

Read it part by part:

1. **Config check.** The vulnerable platform has 67 findings across all five lanes; the hardened one has none. The Airflow-style orchestrator alone has 11 (AIINF-028 x5, AIINF-029 x6): a shared DAG folder, unpinned providers, simple auth on a public UI, no Fernet key, a literal password in a connection variable and workers with database access. Notice how the same exposure shows up in several lanes: the vLLM server is open (AIINF-010), reachable without the gateway (AIINF-040) and unbounded (AIINF-015, 016). Each fix is cheap on its own; together they are the platform.
2. **Rollout gate.** Version 9 is a 4-bit quantised model with a shorter system prompt. It is **34% faster** and has fewer errors, so the latency-only gate promotes it. The full gate blocks it: injection success went from 2.0% to 9.5%, it leaked personal data 3 times in 400 eval cases, and it refuses fewer harmful requests. Version 9.1 keeps the speed and restores the prompt and the PII filter: promoted. The same safe candidate is still **blocked in shadow mode** when the mirrored traffic is unredacted, kept 30 days, and the shadow copy has live side-effect tools.
3. **Cost guard.** Without guards, the autoscaler follows the flood to 134 GPUs: users are fine, the bill is not (about $547 per attack hour at the illustrative price). With only `max_replicas`, the bill is bounded, but the flood takes 89% of the capacity and every tenant gets 11% of what it asked for: a denial of service. With the full guard, the `max_tokens` cap cuts the attack demand by 70%, the per-key quota admits only tenant-c's quota, the alert fires 4 minutes after the attack starts (5 minutes over 3x the key's baseline), and the key is revoked 10 minutes later. Tenants a and b never notice. Tenant-c loses 8% of its traffic over the attack window, all of it in the 14 minutes before its key is rotated. That is what "blast radius" means in numbers.

### Step 2: Run the checker like CI does

```powershell
python 06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/serving_config_check.py 06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/fixtures/vulnerable --lane 4
```

```text
HIGH     AIINF-030  lane 4  GPUNodePool/gpu-shared: time-slicing has no memory or fault isolation between pods (MIG or whole GPUs per domain)
HIGH     AIINF-031  lane 4  GPUNodePool/gpu-shared: production inference shares nodes with ['notebook', 'third-party-model-eval']
HIGH     AIINF-031  lane 4  GPUNodePool/gpu-shared: no taint: any pod can land on expensive GPU nodes
HIGH     AIINF-032  lane 4  GPUOperator/gpu-operator: tenants can run pods in 'gpu-operator', where privileged driver pods live
HIGH     AIINF-032  lane 4  GPUOperator/gpu-operator: tenant roles can edit the operator's namespace (ClusterPolicy, DaemonSets)
HIGH     AIINF-032  lane 4  GPUOperator/gpu-operator: driver / container toolkit last patched 140 days ago (SLA 30); toolkit bugs have allowed container escape
HIGH     AIINF-033  lane 4  ClusterQueue/team-research: nominalQuota 64 for nvidia.com/gpu (fleet 64): one team can queue the whole fleet
HIGH     AIINF-033  lane 4  ClusterQueue/team-research: in cohort 'all-gpus' with no borrowingLimit: it can borrow every idle GPU
HIGH     AIINF-033  lane 4  ClusterQueue/tenant-acme: external tenant can borrow 'a100-80gb' GPUs from other trust domains in cohort 'all-gpus' (borrowingLimit 16): its jobs run on their nodes (borrowingLimit 0, its own flavor or its own cohort)
HIGH     AIINF-034  lane 4  RDMANetwork/ib-fabric: tenants share one RDMA segment; Kubernetes NetworkPolicy does not filter this secondary network (use partition keys / VLANs per tenant)
HIGH     AIINF-035  lane 4  GPUNodePool/gpu-inference-mps: MPS clients run at the same time through one shared server: separate address spaces (Volta and later) but limited error containment, so a fatal fault in one client can take down the others (MIG or whole GPUs between domains; verify current NVIDIA MPS docs)
MEDIUM   AIINF-036  lane 4  GPUNodePool/gpu-vdi-vgpu: hypervisor and vGPU manager patch level unknown: VM isolation is only as good as the host (track it against the vendor's security bulletins)
MEDIUM   AIINF-036  lane 4  GPUNodePool/gpu-vdi-vgpu: time-sliced vGPU profile shared by different trust domains: VMs take turns on the same compute, so noisy neighbours and vGPU manager bugs cross domains (prefer MIG-backed profiles where supported; verify)
HIGH     AIINF-037  lane 4  PriorityClass/urgent: value 1000000 preempts lower-priority pods and any namespace may use it: one team can evict other teams' training jobs (restrict it by admission policy or a quota scope)
HIGH     AIINF-038  lane 4  GPUNodePool/gpu-globex: nothing restricts who adds the toleration for 'nvidia.com/gpu=tenant-globex:NoSchedule': a tenant pod can schedule onto this pool (admission policy on tolerations and node selectors)
MEDIUM   AIINF-039  lane 4  GPUNodePool/gpu-burst: GPUs move between tenants with scrub_on_reassign=None: do not assume the driver clears memory; reset or reprovision before reuse

FAIL: 16 finding(s), fail-on=HIGH
```

Then run it on `fixtures/hardened`: `PASS: 0 finding(s), fail-on=HIGH`. The checker **fails closed** on an unknown `kind` (a typo must not mean "nothing to check").

### Step 3: Read the fixtures side by side

Open `fixtures/vulnerable/serving.json` and `fixtures/hardened/serving.json`. For each `_vuln` rule, find the `_fix`. Write in your journal which attack each change blocks. Three things to notice:

- The hardened platform has **two** vLLM servers: internal teams share one (with a per-tenant cache salt); the external customer *acme* gets its own. That is AIINF-013 and AIINF-014 fixed by architecture, not by a flag.
- The hardened `gpu-research` pool still uses **time-slicing**, and that is fine: one internal trust domain, no production work, its own taint.
- The pipeline's download and scan steps handle untrusted files with identities that **cannot** write the registry.
- In `gpu-sharing-and-scheduling.json` the hardened MPS pool is still MPS, but only for internal teams; acme moved to whole GPUs. The external tenant's ClusterQueue has its own flavor and no cohort, so it cannot borrow internal GPUs, and the `urgent` PriorityClass may be used only by the production serving namespace.

### Step 4: Run the tests

```powershell
python -m pytest 06-ai-devsecops/ai-infrastructure-and-mlops-security -v
```

Expected: `69 passed`. Notice `test_each_vulnerable_object_triggers_exactly_its_annotated_rules` (the fixtures document themselves), `test_prefix_cache_isolation_and_trust_domains` (a cache salt fixes the timing leak, not the shared engine), `test_injection_has_an_absolute_ceiling_not_only_a_relative_one`, `test_max_replicas_alone_bounds_cost_but_starves_users`, `test_mps_across_trust_domains_is_flagged_inside_one_domain_is_not`, `test_external_queue_borrowing_a_shared_flavor_across_domains`, `test_airflow_dag_folder_writable_by_everyone_is_code_execution`, `test_streamed_output_to_external_clients_needs_padding`, and `test_fixtures_hold_only_fake_values`.

### Step 5: Break it yourself

Predict first, then run:

1. In `fixtures/hardened/serving.json`, add `{"name": "globex", "trust": "external"}` to `vllm-internal`'s tenants. Which two rules fire? Which one does `cache_isolation: per_tenant` already cover, and why does the other still fire?
2. In `rollout_gate.py`, set `max_injection_abs` to `0.20` and run the tests. Which test fails? What baseline makes a relative-only threshold dangerous?
3. In `gpu_cost_guard.py`, give guard C `max_output_tokens=None`. How much more attack traffic reaches tenant-c's quota? Does the cost change? Why not?
4. Remove `alert_multiplier` from guard C. How long does tenant-c stay degraded now?
5. In `fixtures/hardened/gpu-cluster.json`, delete the `borrowingLimit`. What does Kueue do with an empty borrowing limit in a cohort? Which rule fires?
6. Set Triton's `model_control_mode` to `explicit` in the hardened file. Why does AIINF-011 stay quiet? Now empty `restricted_apis`.
7. In `fixtures/hardened/gpu-sharing-and-scheduling.json`, put `tenant-acme` in cohort `all-gpus` and rename its flavor to `a100-80gb`. Which rule fires, and what does the message say happens to acme's jobs? Which `borrowingLimit` makes it quiet?
8. Add `{"name": "acme", "trust": "external"}` to `gpu-inference-mps`'s tenants, then change its `sharing` to `mig`. Why does the finding disappear? Which resources does MIG still share (see the four-mode table)?
9. In `fixtures/hardened/airflow.json`, set `executor` to `LocalExecutor`. Why is AIINF-028 still quiet? Now add a second team to `dag_authors`. What does the Airflow security model say a DAG author can do on a Local Executor?
10. In `fixtures/hardened/serving.json`, set `vllm-acme`'s streaming `padding` to `none`. AIINF-017 fires. Then set `tokens_per_chunk` to `8`. Why does the rule still fire, and what would an observer still learn from chunk sizes?

**Revert your changes afterwards** (`git checkout -- 06-ai-devsecops/ai-infrastructure-and-mlops-security`).

### Step 6: Real tools (optional)

None is needed for the tests. These are **examples; verify names, flags and features at the source**.

- **Serving:** vLLM (`--api-key`, `--enable-prefix-caching`, `--max-model-len`, and the per-request cache salt; read its security page), NVIDIA Triton (`--model-control-mode`, `--http-restricted-api`; read "Secure Deployment Considerations"), KServe (`InferenceService`, cluster-local visibility, canary `canaryTrafficPercent`).
- **MLOps:** MLflow (`mlflow server --app-name basic-auth`), Kubeflow Pipelines (per-step service accounts), Feast (feature store permissions), Apache Airflow (security model page, auth managers, secrets backends, Fernet key, constraints files for providers, `git-sync` in the Helm chart).
- **Hardware:** `nvidia-smi -q -d ECC` (ECC mode and error counts), NVIDIA DCGM health checks, your GPU vendor's security bulletins.
- **GPU:** NVIDIA GPU Operator (time-slicing, MPS and MIG configuration), NVIDIA MPS (per-client limits, error containment), NVIDIA vGPU (profiles, schedulers, license service), Kueue (`ClusterQueue`, `nominalQuota`, `borrowingLimit`, cohorts, preemption, WorkloadPriorityClass), Kubernetes PriorityClass and the PodTolerationRestriction admission plugin, NVIDIA Network Operator for RDMA.
- **Scanners:** Trivy and kube-linter on the real manifests ([Kubernetes lesson](../kubernetes/README.md)), ModelScan on model files ([Docker lesson](../docker/README.md)).

Try: on a local `kind` cluster, deploy vLLM's CPU image (if available for your version) behind a ClusterIP Service with no `--api-key`, call `/v1/models` from another namespace, then add the key and a NetworkPolicy and call it again.

### Stretch goals

- Add **AIINF-018**: streaming responses without an output filter (AIINF-017 already covers the token-length side channel of streaming; see [01b §2.6](../../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#26-the-llm-inference-lifecycle)).
- Add a **fair-share** option to `gpu_cost_guard.py` (each tenant gets at least its guaranteed share of capacity) and show that B becomes less harmful.
- Make `rollout_gate.py` read its thresholds from a versioned policy file, and write a test that a threshold change needs a new policy version.
- Add a `ShadowConfig` rule to the config checker so the shadow settings are checked before the rollout starts, not only at promotion.

---

## 5. Real-world scenarios

**Scenario A: the scanner found our MLflow.**
An external attack-surface report lists `http://198.51.100.20:5000` with an MLflow UI and no login.
- *What went wrong:* the tracking server was started with defaults on a VM with a public IP "for a demo", and nobody removed it. The artifact store behind it was readable by the server's broad cloud role.
- *Investigate:* web and load-balancer logs for API calls from unknown IPs (artifact downloads, model registrations, run edits); cloud audit logs for the server's role; which models were registered or changed in the window; patch level against MLflow advisories.
- *Fix:* take it off the internet; SSO in front; patch; rotate any credentials stored in runs or params; re-verify registered model digests against the AI-BOM; add AIINF-020/021 to the platform checks and an external scan to the weekly routine.

**Scenario B: the Monday GPU bill.**
Over a weekend the inference cluster scaled to its maximum and stayed there. Request volume from the product was normal.
- *What went wrong:* a customer's API key leaked in a public repository. The gateway limited requests per minute but not **tokens**, and the engine accepted `max_tokens` of 8,000. The autoscaler had no ceiling below the cluster limit.
- *Investigate:* gateway logs grouped by key: tokens per minute, output-token share, source IPs; when usage first exceeded the key's baseline; why no alert fired (was cost alerting sent to finance only?).
- *Fix:* revoke and rotate the key; output-token cap; per-tenant token quotas; `max_replicas`; anomaly alert on key usage to the SOC; the lab's guard C as the target state ([runtime security §2.4](../runtime-security/README.md#24-api-gateway-and-rate-limiting-for-model-endpoints)).

**Scenario C: the refund was issued twice.**
During a shadow test of a new support-agent model, some customers received two refund confirmations.
- *What went wrong:* the shadow deployment received a copy of every live request and **its tool calls were live**. It also wrote full, unredacted conversations to a shadow log bucket with no retention.
- *Investigate:* tool-call logs by deployment (primary vs shadow), affected customers, what the shadow log contains and who can read it.
- *Fix:* shadow copies run with side-effect tools stubbed and responses discarded; mirrored traffic redacted (or limited to opted-in users) with a short retention; the gate's ROLL-008/009 run before any shadow starts; privacy review of shadow as a processing activity.

**Scenario D: the DAG nobody wrote.**
The registry shows a new version of the support model, registered at 02:10 by the Airflow service account. No one on the ML team started a training run.
- *What went wrong:* the DAG folder was an NFS share that every analyst could write. A contractor's laptop was compromised, and the attacker dropped a DAG that pulled a different base model and registered it. The DAG could read the model-hub token and the registry password because every connection lived in the metadata database, readable by every task.
- *Investigate:* the DAG file's author and time on the share; Airflow's audit log and task logs for the run; which connections the run used; cloud and registry audit logs for the service account; the registered model's digest against the AI-BOM.
- *Fix:* roll back the model; rotate every connection the workers could read; DAGs only from a protected, reviewed Git branch through `git-sync`; DAG authors limited to the platform team; a secrets backend with per-DAG scoping; workers without database credentials (Airflow 3); AIINF-028/029 in the platform checks.

---

## 6. Common mistakes

- Treating inference servers like internal microservices: "it's behind the cluster network, it doesn't need auth".
- Turning on prefix caching for throughput on a multi-customer engine without scoping it.
- Limiting requests per minute but not tokens; or limiting per IP instead of per tenant key.
- Setting `max_replicas` and calling the cost problem solved.
- Using time-slicing or MPS to "share GPUs between customers" because MIG is fiddly.
- Creating a high PriorityClass that every namespace may use, or tainting a pool without controlling who may tolerate it.
- Handing a GPU from one tenant's burst job to the next with no reset.
- Running notebooks and third-party model evaluations on the production GPU pool.
- Giving every pipeline step the same service account because it is simpler.
- Assuming NetworkPolicy covers the RDMA fabric.
- Letting tenants deploy into, or have RBAC on, the GPU Operator namespace.
- Gating canaries on latency only; running shadow mode with live tools and raw user data.
- Building security into one team's service instead of the golden path.
- Treating "write access to the DAG folder" as a data permission: in Airflow it is code execution with every connection the workers can read.
- Streaming one token per chunk to external clients with no padding, because "it's over TLS".
- Turning off GPU ECC for the last 6% of memory on shared GPUs, and never looking at ECC error counters.

---

## 7. Pick one lane: career and security skills

Same foundation. Pick one lane and go deep. Each lane is a real job family; each has a security specialisation that few people in it have yet.

| Lane | Typical role titles (examples) | You build | Security skills to add | Where in this repo | Interview signal |
|---|---|---|---|---|---|
| **1. Model deployment** | ML platform engineer, MLOps engineer (deployment) | Model packaging, InferenceServices, canary and shadow pipelines | Model signing and verification, safetensors and model scanning, AI-BOM, rollout gates with security evals, shadow privacy | [Docker](../docker/README.md), [CI/CD](../cicd/README.md), this lesson's `rollout_gate.py`, [red-team harness](../../02-llm-security/security-testing/README.md) | "I would block a faster model that fails the injection eval, and here is the gate" |
| **2. Serving and inference** | Inference engineer, LLM serving engineer | vLLM / Triton / NIM fleets, batching, KV-cache tuning, autoscaling | Auth and gateway design, cache isolation and side channels, token quotas, cost-DoS modelling, patching engines | [Runtime security](../runtime-security/README.md), [AI gateway](../../09-enterprise-architecture/06-secure-llm-ai-gateway.md), `gpu_cost_guard.py` | "Prefix caching is a performance feature and a side channel; here is how I scope it" |
| **3. MLOps** | MLOps engineer, ML infrastructure engineer | Tracking servers, feature stores, training pipelines, notebooks | Hardening MLflow and notebooks, per-step identity, secrets, data lineage, feature-store access control, poisoning response | [Terraform](../terraform/README.md), [CI/CD](../cicd/README.md), [model threats](../../02-llm-security/model-threats/README.md) | "Our feature store is a customer database; I classify and audit it" |
| **4. GPU and AI infrastructure** | GPU infrastructure engineer, HPC / AI cluster engineer | GPU Operator, MIG, Kueue, InfiniBand / RoCE fabrics | Node and driver hardening, MIG vs time-slicing isolation, quotas as DoS control, fabric segmentation, runtime detection on GPU nodes | [Kubernetes](../kubernetes/README.md), [devsecops-course 11–12](../../devsecops-course/12-container-security-monitoring/README.md), [csse ch4](../../csse-course/ch4-attacking-kubernetes-cluster-supply-chain/README.md) | "Time-slicing is fine inside one trust domain, never across customers" |
| **5. Platform engineering for AI** | Platform engineer (AI), AI platform lead | Golden paths, internal developer platform, AI gateway, central evals and observability | Secure-by-default templates, policy as code, waivers with expiry, guardrails integration, metrics for leadership | [Guardrails handbook](../../guardrails/README.md), [Module 09](../../09-enterprise-architecture/README.md), [pipeline guardrails](../../guardrails/05-pipeline-guardrails.md) | "One template change gave 40 teams rate limits and signed models" |

For someone moving from DBA and DevOps into cloud security and the SOC, **lane 3 (MLOps)** and **lane 5 (platform)** reuse the most of what you know (databases, change control, pipelines, policy), and **lane 2 (serving)** is where most AI runtime incidents land in the SOC.

---

## 8. Interview preparation

<details><summary><b>Q1. What changes in security when a DevOps engineer moves into AI infrastructure?</b></summary>

The foundation stays: least privilege, private networking, pinned and signed artifacts, policy as code, patching, telemetry. What is new: model files are code-like artifacts (pickle) and intellectual property; inference engines have caches and batches that mix users; GPUs are expensive, so abuse becomes a bill; MLOps tools were designed for trusted research networks and often have weak defaults; high-speed fabrics bypass the usual network controls; and releases need safety and security evals, not only functional tests. I map each lane's new attack surface onto the controls I already know.
</details>

<details><summary><b>Q2. Design a canary rollout for a new LLM version. What must the gate check?</b></summary>

Performance (p95 latency, error rate) as usual, plus: eval evidence that ran on the exact candidate digest with enough cases (fail closed if missing); prompt-injection success rate, PII leak count and harmful-request refusal rate compared with the baseline and against absolute ceilings; over-refusal as a warning; a small canary percentage with automatic rollback. A quantised or re-prompted model can be faster and weaker at the same time, so a latency-only gate is not enough.
</details>

<details><summary><b>Q3. What are the security risks of shadow deployments for LLMs?</b></summary>

Shadow mode copies real user requests to a new model. That is new processing of personal data, so it needs a privacy decision: redact or limit to opted-in users, short retention, restricted access to shadow logs. And if the model can call tools, the shadow copy can repeat real actions (send an email, issue a refund), so side-effect tools must be stubbed and responses discarded. I check both before the shadow starts, not after.
</details>

<details><summary><b>Q4. How can a shared prefix or KV cache leak data between tenants, and what do you do?</b></summary>

A cache hit makes the first token arrive faster. If tenants share a cache, one tenant can send candidate prefixes and measure timing to learn whether another tenant recently sent the same prefix (a system prompt, a document, a question); research on LLM APIs has shown this. Fix: scope caches per tenant (for example a per-tenant cache salt where the engine supports it, applied by the gateway to every request) or disable cross-tenant prefix caching, and run separate engines per trust domain for external customers. I also ask providers how their caches are scoped.
</details>

<details><summary><b>Q5. How do you harden an inference server like vLLM or Triton?</b></summary>

Never expose it directly: ClusterIP or private endpoint, ingress only from the AI gateway. Turn on its own auth as a second layer (knowing what it covers: some engines' API keys protect only some paths). Restrict metrics to monitoring and model-management APIs to nobody, or to a separate credential (Triton's restricted APIs). Set context length, output-token, concurrency and request-size limits. Pin and verify the model. Run the hardened pod baseline (non-root, read-only, default-deny egress). Patch the engine and its backends on an SLA, and keep one engine per trust domain.
</details>

<details><summary><b>Q6. How can GPU autoscaling become an attack, and how do you contain it?</b></summary>

Autoscaling follows load. A token flood, often from a stolen key, makes the autoscaler add GPUs, so the attacker converts free requests into your GPU bill (denial of wallet, OWASP LLM06:2026). A replica ceiling alone bounds the bill but lets the flood take all capacity, which denies service to everyone. Contain it with: output-token caps, per-tenant token and request quotas at the gateway, a replica ceiling, and an alert on unusual key usage that leads to fast revocation. In my lab, that kept the extra cost near zero and limited the damage to the tenant whose key leaked.
</details>

<details><summary><b>Q7. MLflow, notebooks and Kubeflow: what are the top three things you check?</b></summary>

1. **Authentication and exposure:** the tracking server, notebooks and pipeline UI need SSO and private endpoints; MLflow historically had no auth by default and has had file-read and deserialisation CVEs.
2. **Storage permissions:** artifact stores and feature stores are private, written only by the pipeline identity, read only by the identities that need them; the feature store is treated as a customer database.
3. **Pipeline identity and secrets:** one service account per step; steps that touch untrusted models or data have no registry or deploy rights; secrets come from a vault by reference; every registered model has lineage (run, dataset digest, commit).
</details>

<details><summary><b>Q8. MIG vs time-slicing: which do you use for multi-tenant GPUs?</b></summary>

Time-slicing shares a GPU in turns with no memory or fault isolation, so I use it only inside one trust domain (for example one research team's notebooks). MIG partitions memory and compute in hardware on supported GPUs, so it is acceptable between internal teams. For external customers or hostile tenants I prefer whole GPUs on dedicated, tainted nodes, or separate clusters, plus patched drivers and the vendor's guidance on residual memory.
</details>

<details><summary><b>Q9. Why is RDMA / InfiniBand a blind spot for Kubernetes security?</b></summary>

RDMA traffic uses a secondary network attached to the pod (SR-IOV or similar through Multus), and moves data between GPUs or hosts without going through the normal pod network stack. Standard NetworkPolicy applies to the primary pod network, so a default-deny policy does not stop it. Segment the fabric itself: InfiniBand partition keys or RoCE VLANs/VRFs per tenant, dedicated fabrics for external tenants, and a separate review of who can attach to which network.
</details>

<details><summary><b>Q10. As a platform engineer, how do you make AI security the default for 40 teams?</b></summary>

Put it in the golden path: the "new LLM service" template creates a gateway route (no direct endpoint), per-tenant quotas, a signed and digest-pinned model reference, a registered security eval suite that gates rollouts, redacted telemetry to the SIEM, and the hardened pod and network baseline. A platform checker (like AIINF-040…042) and admission policies enforce it; opt-outs need an owner and an expiry date. Then I report coverage: the percentage of services on the golden path and the number of active waivers.
</details>

<details><summary><b>Q11. Compare time-slicing, MPS, MIG and vGPU. Which can separate two customers?</b></summary>

Time-slicing gives jobs turns on one GPU: no memory limits and no fault isolation, so one trust domain only. MPS runs several processes at the same time through one server: clients have separate address spaces on recent GPUs, but error containment is limited and a fatal fault in one can end the others, so again one trust domain. MIG splits the chip into hardware slices with their own memory, cache and compute, so it is generally acceptable between internal teams, within NVIDIA's documented limits. vGPU shares a GPU between VMs: it depends on the profile (MIG-backed is better than time-sliced) and on the hypervisor and vGPU manager being patched. For two external customers I use whole GPUs on dedicated nodes, or MIG-backed vGPU when a VM boundary is required, and I verify the current vendor documentation.
</details>

<details><summary><b>Q12. All teams submit to one GPU queue. What can go wrong for security?</b></summary>

The scheduler becomes a shared control plane. A team can use a high PriorityClass to evict other teams' training jobs, so preempting classes are restricted by admission policy. Queues can be gamed through quotas and unlimited borrowing, and an external tenant that borrows a shared flavor runs on another domain's nodes, so each queue has bounded quota and borrowing and external tenants get their own flavor. A taint that any namespace may tolerate places pods on the wrong pool, so tolerations are admission-controlled. Idle notebooks hoard GPUs, so they are culled. GPUs that move between tenants are reset first. And edit rights on queues and priority classes stay with the platform team.
</details>

<details><summary><b>Q13. Your data team runs training pipelines in Apache Airflow. What do you secure first?</b></summary>

Who can change DAG code, because Airflow's security model treats DAG authors as trusted: their code runs on workers (and during DAG parsing) and can read the connections the tasks use. So DAGs come only from a protected, reviewed Git branch through git-sync or an image build, the DAG-author group is small, and the executor separates tasks (Kubernetes or Celery queues, not a Local Executor shared by many teams). Then the UI and API: a production auth manager with SSO on a private endpoint (the Simple Auth Manager is for development only), config hidden. Then secrets: a Fernet key, a secrets backend, no literal passwords in AIRFLOW_CONN_* variables, and in Airflow 3 workers without metadata-database credentials. Finally providers pinned with the constraints file and third-party providers reviewed like any dependency.
</details>

<details><summary><b>Q14. TLS encrypts the chat. How can someone on the network still learn what an AI assistant said?</b></summary>

Streaming sends one token (or a few) per encrypted record, and the record sizes follow the token lengths. Weiss et al. (USENIX Security 2024) reconstructed parts of responses from those lengths, and Microsoft's Whisper Leak (2025) classified conversation topics from packet sizes and timing. The fix is on the serving side: pad each chunk to a random or bucketed size (several providers added an obfuscation field), group tokens and pad, or avoid streaming for sensitive use. In MITRE ATLAS this is AML.T0150 Analyze AI Side Channels, case study AML.CS0080. My platform check (AIINF-017) flags unpadded streaming to external clients.
</details>

<details><summary><b>Q15. What is GPUHammer, and does it change how you run shared GPUs?</b></summary>

Rowhammer on GPU memory: University of Toronto researchers (USENIX Security 2025) flipped bits in model weights on an RTX A6000 with ECC off, from user-level CUDA code, and one flip wrecked a model's accuracy. It needs a workload on the same GPU at the same time. So: System-Level ECC on (NVIDIA's recommendation, on by default on its recent data-centre GPUs), data-centre parts for shared work, no time-slicing or MPS across trust domains, ECC error counters in monitoring, and IOMMU on hosts. ATLAS files it under AML.T0151 Induce Hardware Faults (case study AML.CS0079). Follow-up research targets ECC-protected memory, so I track the vendor's bulletins rather than assume ECC solves it.
</details>

---

## 9. Checklist (definition of done)

- [ ] I can name the five lanes and one new attack surface and one control for each, from memory.
- [ ] `python -m pytest 06-ai-devsecops/ai-infrastructure-and-mlops-security` passes (69 tests).
- [ ] I can explain why write access to an Airflow DAG folder is code execution, and list the four Airflow fixes in AIINF-028/029.
- [ ] I can name the four hardware threats (token-length side channel, GPU Rowhammer, leftover accelerator memory, hardware trojans), the ATLAS technique for each, and one control for each.
- [ ] I can fill in the four-mode table (time-slicing, MPS, MIG, vGPU) from memory and say which may cross a trust domain.
- [ ] I ran `demo.py` and can explain why the latency-only gate promotes v9 and why guard B is a denial of service.
- [ ] I did the six "break it yourself" steps and reverted them.
- [ ] I picked a lane and wrote down three security skills I will add to it.
- [ ] Week 24 journal entry: for my capstone, which trust domains exist, and how each lane's controls separate them.

## 10. References

- vLLM documentation, *Security* (API key scope, deployment advice) and *Automatic Prefix Caching* (per-request cache salt): https://docs.vllm.ai/ (verify for your version)
- NVIDIA Triton Inference Server, *Secure Deployment Considerations* and *Model Management*: https://docs.nvidia.com/deeplearning/triton-inference-server/user-guide/docs/customization_guide/deploy.html
- KServe documentation (InferenceService, visibility, canary rollouts): https://kserve.github.io/website/
- NVIDIA Dynamo (distributed inference) and NVIDIA NIM: https://developer.nvidia.com/ (verify current product names and features)
- MLflow, *Authentication* (`--app-name basic-auth`): https://mlflow.org/docs/latest/self-hosting/security/basic-http-auth/
- Kubeflow Pipelines: https://www.kubeflow.org/docs/components/pipelines/ · Feast: https://docs.feast.dev/
- NVIDIA GPU Operator (time-slicing and MIG): https://docs.nvidia.com/datacenter/cloud-native/
- NVIDIA, *Multi-Process Service* (client isolation, per-client limits, error containment), *MIG User Guide* and *Virtual GPU Software* documentation: https://docs.nvidia.com/deploy/mps/ · https://docs.nvidia.com/datacenter/tesla/mig-user-guide/ · https://docs.nvidia.com/vgpu/ (verify for your GPU and driver)
- Kubernetes, *Pod Priority and Preemption* (including limiting PriorityClass consumption by default) and admission controllers (PodTolerationRestriction, PodNodeSelector): https://kubernetes.io/docs/concepts/scheduling-eviction/pod-priority-preemption/ · https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/
- Kueue, *Cluster Queue* (nominalQuota, borrowingLimit, cohorts, preemption) and *Workload Priority Class*: https://kueue.sigs.k8s.io/docs/concepts/cluster_queue/
- NVIDIA, InfiniBand partitions (P_Keys) and the Network Operator: https://docs.nvidia.com/networking/
- Oligo Security, *ShadowRay* (2024): https://www.oligo.security/blog
- Cado Security, *Qubitstrike* (2023), reported on exposed Jupyter notebooks
- Wiz Research blog (CVE-2024-0132, NVIDIAScape CVE-2025-23266, Triton vulnerability chain): https://www.wiz.io/blog
- HiddenLayer research on MLflow deserialisation vulnerabilities (2024), and NVD entries for MLflow (for example CVE-2023-1177): https://nvd.nist.gov/
- Trail of Bits, *LeftoverLocals* (CVE-2023-4969, 2024): https://blog.trailofbits.com/
- Gu et al., *Auditing Prompt Caching in Language Model APIs* (2025): https://arxiv.org/abs/2502.07776
- Apache Airflow, *Airflow Security Model* (user types, DAG authors, Execution API, auth managers, secrets): https://airflow.apache.org/docs/apache-airflow/stable/security/security_model.html (checked against the 3.x docs, December 2026)
- Weiss et al., *What Was Your Prompt? A Remote Keylogging Attack on AI Assistants* (USENIX Security 2024): https://www.usenix.org/conference/usenixsecurity24/presentation/weiss
- Microsoft Security, *Whisper Leak: a novel side-channel attack on remote language models* (7 November 2025): https://www.microsoft.com/en-us/security/blog/2025/11/07/whisper-leak-a-novel-side-channel-cyberattack-on-remote-language-models/
- Lin, Qu and Saileshwar, *GPUHammer: Rowhammer Attacks on GPU Memories are Practical* (USENIX Security 2025): https://www.gpuhammer.com/ · paper: https://arxiv.org/abs/2507.08166 · NVIDIA security bulletins (Rowhammer notices of July 2025 and later): https://www.nvidia.com/en-us/security/
- *Evil from Within: Machine Learning Backdoors through Hardware Trojans* (2023; the source of ATLAS case study AML.CS0082): https://arxiv.org/abs/2304.08411
- MITRE ATLAS techniques AML.T0150 to AML.T0153 and case studies AML.CS0079 to AML.CS0082 (ATLAS 2026.12): https://atlas.mitre.org/ · data: https://github.com/mitre-atlas/atlas-data
- OWASP Top 10 for LLM Applications 2026: https://genai.owasp.org/llm-top-10/ · MITRE ATLAS: https://atlas.mitre.org/
- NIST SP 800-190 and SP 800-218A: https://csrc.nist.gov/

---

**Previous:** [AI quality monitoring](../ai-quality-monitoring/README.md) · **Module home:** [06 · AI DevSecOps](../README.md) · **Next:** [Cutting AI cost without cutting controls](../ai-cost-optimisation-security/README.md)
