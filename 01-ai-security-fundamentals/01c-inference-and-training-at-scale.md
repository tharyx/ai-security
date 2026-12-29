# Lesson 01c: Inference and Training at Scale, Through a Security Lens

> **Module:** 01 · AI Security Fundamentals · **Weeks:** 1–2 (deep dive after [lesson 01b](01b-inside-the-llm-transformers-inference-and-training.md)) · **Time:** ~5 hours
> **You will:** explain how serving engines make inference fast (KV cache, continuous batching, paged and flash attention, speculative decoding, quantization, distillation, mixture of experts) and how large models are trained across many GPUs (data, tensor and pipeline parallelism, ZeRO and FSDP, mixed precision, checkpointing, NCCL over NVLink and InfiniBand). For each one you will know what it shares, what can leak or be tampered with, and which control follows. You will do the GPU memory maths by hand and check it with a small calculator.

| | |
|---|---|
| **Prerequisites** | [Lesson 01b](01b-inside-the-llm-transformers-inference-and-training.md) §2.3 (transformer), §2.6 (prefill, decode, KV cache), §2.7 (training stages, quantization, LoRA) |
| **Lab** | [`lab/scale_calculator.py`](lab/scale_calculator.py) and [`lab/test_scale_calculator.py`](lab/test_scale_calculator.py): memory, KV cache, ZeRO, checkpoint and cost maths. Offline, stdlib only. |
| **Operational controls** | This lesson explains the concepts. The configs, policy rules and lab for running this infrastructure securely are in [06 · AI infrastructure and MLOps security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md) (lesson 8 of Module 06). |
| **Maps to** | OWASP Top 10 for LLM Applications 2026: LLM02:2026 Sensitive Information Disclosure, LLM04:2026 Supply Chain (was LLM03:2025), LLM05:2026 Data and Model Poisoning (was LLM04:2025), LLM06:2026 Unbounded Consumption (was LLM10:2025) · MITRE ATLAS: AML.T0010 Supply Chain Compromise, AML.T0024 Exfiltration via AI Inference API (checked against ATLAS 2026.12) · ISC2 AI Security Domain 1 |

**Product names, defaults and research results in this lesson change fast. Treat each as an example and verify it at the source for the version you run.**

---

## In one minute

- **Inference is made fast by sharing.** The KV cache keeps each conversation's attention state in GPU memory; prefix caching shares it between requests; continuous batching runs many users' requests together; paged attention packs everyone's cache into one memory pool. **Shared memory and shared caches are cross-tenant boundaries**: scope them per tenant and watch for timing side channels.
- **Some speed-ups add a component or change the model.** Speculative decoding adds a draft model you must pin and trust. Quantization and distillation change behaviour, including safety behaviour: **re-run your evals on the exact file you deploy**. Distillation through someone's API is a way to steal their model.
- **Mixture of experts (MoE)** routes each token to a few expert sub-networks. All experts must sit in memory. Research has shown that the routing of one user's tokens can be affected by other tokens in the same batch, and has explored expert-level backdoors (early research; hedge it in interviews).
- **Training at scale splits the work** across GPUs and nodes (data, tensor and pipeline parallelism; ZeRO or FSDP sharding). Weights and gradients then move over NVLink, InfiniBand or RoCE with NCCL, usually **unencrypted** and outside Kubernetes NetworkPolicy. Every node in the job is in scope.
- **Checkpoints are the crown jewels.** A training checkpoint holds the weights plus optimizer state, can be copied in minutes, and in pickle-based formats can run code when loaded. Protect integrity, confidentiality and access like a production database backup.
- **GPU memory can outlive the job.** Scrub it, patch drivers, and do not let untrusted tenants share a GPU without hardware partitioning.
- **Memory maths:** weights = parameters × bytes per parameter; KV cache = 2 × layers × KV heads × head size × tokens × users × bytes; mixed-precision Adam training ≈ 16 bytes per parameter before activations.

**DBA analogy.** The KV cache is the buffer cache and the prefix cache is the shared pool: sessions reuse work others already did, which is great for speed, but here the cached "blocks" are other customers' prompts. Continuous batching is a connection pool. A training checkpoint is a full RMAN backup including undo: whoever restores it has everything. NCCL traffic between GPU nodes is like Data Guard redo shipping without native network encryption: fast, trusted by design, and readable by anyone on that wire.

---

## 1. Why this matters

Security reviews often stop at the API and the prompt. The expensive, interesting parts are below: the serving engine and the training cluster. Public work shows they leak:

- **2024–2025, prompt-cache timing (Gu et al., *Auditing Prompt Caching in Language Model APIs*):** response timing revealed whether a prompt prefix was cached, in some APIs across users. Other papers studied KV-cache sharing leaks in self-hosted engines. Already introduced in [01b §2.6](01b-inside-the-llm-transformers-inference-and-training.md#26-the-llm-inference-lifecycle).
- **2024, MoE batch effects (Hayes et al., *Buffer Overflow in Mixture of Experts*; Yona et al., *Stealing User Prompts from Mixture of Experts*):** with some routing strategies and expert capacity limits, an attacker's tokens in the same batch could change, or reveal, how another user's tokens were processed. These are research demonstrations under specific conditions; verify the details before citing them.
- **2024, quantization-triggered behaviour (Egashira et al., *Exploiting LLM Quantization*):** a model can be built to look benign in full precision and behave maliciously once quantized.
- **January 2024, LeftoverLocals (CVE-2023-4969, Trail of Bits):** on some GPUs, leftover local memory from one process could be read by another, including parts of LLM output.
- **2023–2025, distillation and model extraction:** model providers' terms of service prohibit training competing models on their outputs, and providers have publicly accused others of large-scale distillation through APIs (check the specific claims at the source). Distillation is a business and security risk, not only a training trick.
- **Pickle in checkpoints:** PyTorch's classic `torch.save` format uses Python pickle, which can execute code when loaded. PyTorch changed the default of `torch.load` to `weights_only=True` in version 2.6 (verify for your version), and the safetensors format exists because of this risk ([Docker lesson](../06-ai-devsecops/docker/README.md#23-model-files-pickle-is-a-program)).

The pattern: **performance work shares memory, caches, batches and networks between parties who do not trust each other, and produces large files worth stealing.**

---

## 2. Understand it

![Inference and training at scale: every speed-up shares something](../images/01-inference-training-at-scale.svg)

### 2.1 GPU memory maths (do it on a whiteboard)

| What | Formula | 8B-class model | 70B-class model |
|---|---|---|---|
| **Weights** | parameters × bytes per parameter (fp32 4, bf16/fp16 2, int8/fp8 1, int4 0.5) | 16 GB bf16, 4 GB int4 | 140 GB bf16, 35 GB int4 |
| **KV cache** | 2 (K and V) × layers × KV heads × head size × tokens × sequences × bytes | ≈1.1 GB per 8,192-token sequence | ≈2.7 GB per 8,192-token sequence |
| **Training state** (mixed precision, Adam) | ≈16 bytes per parameter: 2 weights + 2 gradients + 12 optimizer (fp32 master copy, momentum, variance) | 128 GB | 1,120 GB |
| **Activations** | depends on batch, sequence length and checkpointing | varies | varies |

The model shapes are illustrative (32 or 80 layers, 8 KV heads of size 128, as in recent grouped-query-attention models; check the real model card). Two numbers to remember for security:

- **The KV cache of a busy server is bigger than the model.** 32 users with 8,192 tokens each need about 34 GB of KV cache for an 8B-class model, more than twice its 16 GB of weights. That is 34 GB of *other people's prompts and documents* in GPU memory.
- **A training checkpoint is about seven times the weights** (weights plus optimizer state), and both are valuable. The weights of a 70B-class model (140 GB) leave over a 1 Gbps link in about 19 minutes. Your egress monitoring has less time than you think.

### 2.2 Inference speed-ups and their security notes

| Technique | What it does (plain words) | What it shares or changes | Security note |
|---|---|---|---|
| **KV cache** | Stores each token's keys and values so decode only computes the new token | Prompt-derived state in GPU memory for the life of the request | Treat GPU memory like the prompt itself: tenant isolation, no dumps to shared storage, scrub on release |
| **Prefix (prompt) caching** | Reuses the KV cache of an identical prompt prefix (system prompt, shared document) across requests | Cache blocks between requests, possibly between users | **Timing side channel:** a fast response means "someone sent this prefix recently". Scope caches per tenant (for example a per-request cache salt in vLLM; verify) or disable cross-tenant sharing |
| **Continuous batching** | Adds and removes requests from the running batch at every step, so the GPU stays busy (Orca, 2022) | One engine and GPU for many users at once | Not a leak by itself, but one engine means shared memory, logs, failures and side channels. One engine per trust domain |
| **Paged attention** | Stores the KV cache in fixed-size pages, like OS virtual memory, so memory is not wasted (vLLM, 2023) | One memory pool, pages reused between requests | Page reuse must not expose old contents; engine bugs here become cross-tenant leaks. Patch the engine |
| **Flash attention** | Computes attention in tiles inside fast on-chip memory, so it is faster and uses less memory (Dao et al., 2022) | Nothing new across users | Mostly a performance change. Custom GPU kernels are still third-party native code in your supply chain |
| **Speculative decoding** | A small draft model guesses several tokens; the big model checks them in one pass and keeps the ones it agrees with | **A second model** in the serving path | Pin, sign and scan the draft model like the main one. With exact verification the output distribution should match the target model, so a bad draft mainly hurts speed; with lossy or "relaxed" acceptance variants it can change outputs. Monitor acceptance rate: a sudden drop is a signal |
| **Quantization** (int8, int4, fp8) | Stores weights in fewer bits (for example GPTQ, AWQ) | The model's numbers, slightly | **Safety behaviour can change**, and attacks that activate only after quantization exist. Evaluate the exact quantized artefact; get quantized files from trusted sources with hashes |
| **Distillation** | Trains a small student model on a large teacher's outputs | A new model built from another's behaviour | Your own distilled model needs its own safety evals. Someone distilling **your** model through your API is model extraction: rate limits, usage analytics, terms of service, watermarking research |
| **Mixture of experts (MoE)** | A router sends each token to the top-k of many expert sub-networks, so only part of the model runs per token | All experts in memory; routing decisions per batch | Research shows batch-level interference and prompt leakage under some routing designs; research has also explored backdoors tied to specific experts (hedge: early work). Evaluate the routed model as a whole; avoid cross-tenant batches for sensitive workloads |

Two numbers from the calculator: with 4 draft tokens, speculative decoding produces about **2.3** tokens per big-model pass at 60% acceptance and **3.4** at 80% (formula from Leviathan et al., 2023). An MoE with 16 experts of 5B and a 10B shared part holds **90B** parameters in memory but uses **20B** per token with top-2 routing.

### 2.3 Training at scale

| Technique | What it does | What moves or is shared | Security note |
|---|---|---|---|
| **Data parallelism** | Every GPU has a full copy of the model and its own slice of the batch; gradients are averaged with an all-reduce | Gradients, every step, between all workers | One compromised worker can send poisoned gradients that every replica applies. Worker identity, image integrity and isolation of the job matter |
| **Tensor parallelism** | Splits each layer's matrices across GPUs (Megatron-LM style), usually inside one node over NVLink | Activations, every layer | Very chatty; keeps to the fast intra-node links. A node is a trust unit |
| **Pipeline parallelism** | Puts different layers on different GPUs or nodes; micro-batches flow through the stages (GPipe style) | Activations between stages, often across nodes | Activations reveal information about the training data; the links between stages carry them |
| **ZeRO / FSDP** | Shards optimizer state, gradients and finally weights across data-parallel workers (ZeRO stages 1–3; PyTorch FSDP is similar to stage 3) | Model state spread over many nodes; gathered on demand | No single node holds the whole model, yet together they do. Every node, its disk and its memory dumps are in scope |
| **Mixed precision** | Computes in bf16/fp16 (or fp8) while keeping an fp32 master copy | Nothing new | Mostly a performance change. Sudden loss spikes or NaNs can be a sign of bad or poisoned data: monitor them as an integrity signal |
| **Activation (gradient) checkpointing** | Saves memory by recomputing activations in the backward pass | Nothing new | Performance only |
| **Training checkpoints** | Saves weights, optimizer state and data-loader position every N steps so training can resume | Huge files on shared storage | **High-value asset**: integrity (signed or hashed; a swapped checkpoint is a backdoored model), confidentiality (it *is* the model), safe format (safetensors, not pickle), least-privilege storage, versioning and object lock |
| **NCCL over NVLink, InfiniBand, RoCE** | NVIDIA's collective library moves tensors between GPUs: NVLink inside a node, RDMA over InfiniBand or RoCE between nodes, often with GPUDirect RDMA straight to GPU memory | Weights, gradients and activations across the fabric | **Usually unencrypted** inside the fabric (verify for your stack), and RDMA traffic bypasses the host TCP stack and **Kubernetes NetworkPolicy**. Partition the fabric per tenant (InfiniBand P_Keys, VLANs or VRFs for RoCE), dedicate fabrics to sensitive jobs, restrict who can attach. See [06 lesson 8, lane 4](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md#25-lane-4-gpu-and-ai-cluster) |

The ZeRO arithmetic for an 8B-class model on 8 GPUs (16 bytes per parameter, no activations):

| ZeRO stage | What is sharded | Per GPU |
|---|---|---|
| 0 (plain data parallel) | Nothing | 128 GB |
| 1 | Optimizer state | 44 GB |
| 2 | + gradients | 30 GB |
| 3 (≈ FSDP full shard) | + weights | 16 GB |

### 2.4 The hardware under the job

| Layer | Fact | Security note |
|---|---|---|
| **GPU memory (HBM)** | Large, fast, and not always cleared between processes or jobs | **Remanence:** scrub on release, follow vendor guidance and patch drivers (LeftoverLocals affected some Apple, AMD and Qualcomm GPUs); do not let hostile tenants share a GPU in time-slicing mode |
| **Partitioning** | NVIDIA MIG splits supported GPUs into isolated slices of memory and compute; time-slicing does not isolate memory | MIG or whole GPUs between trust domains ([06 lesson 8](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md#25-lane-4-gpu-and-ai-cluster)) |
| **Confidential computing** | Some recent GPUs offer a confidential-computing mode that encrypts data in use and on some links (verify your GPU and provider) | Protects prompts and weights from the host operator; check performance cost and attestation |
| **Interconnects** | NVLink (inside a node), InfiniBand and RoCE (between nodes), GPUDirect RDMA | A separate network zone with its own reviews, monitoring and access control |

---

## 3. Defend it

| Layer | Control | Type | Why it follows |
|---|---|---|---|
| L1 | One serving engine, cache scope and GPU pool per trust domain; per-tenant prefix-cache keys or no cross-tenant sharing | **Hard** | KV and prefix caches hold prompts and leak through timing |
| L2 | Pin, sign and scan every model in the path: main, draft, quantized, distilled, adapters | **Hard** | Each is a separate artefact that can be swapped |
| L3 | Re-run safety and security evals on the exact quantized, distilled or MoE build you deploy | Process → **Hard** gate | These techniques change behaviour in ways you cannot read from the weights |
| L4 | Checkpoints in safetensors; hashed or signed; least-privilege, versioned, object-locked storage; egress alerts sized to the transfer time | **Hard** + Detect | A checkpoint is the model; pickle runs code |
| L5 | Fabric segmentation (P_Keys, VLANs/VRFs), dedicated fabrics or encryption for sensitive jobs, attach rights limited to the platform team | **Hard** | NCCL and RDMA traffic is outside NetworkPolicy and often clear text |
| L6 | MIG or whole GPUs between trust domains; memory scrubbing; driver patch SLA | **Hard** + Process | Remanence and driver bugs cross tenants |
| L7 | Job identity per training worker; image integrity; loss and gradient-norm monitoring | **Hard** + Detect | A single bad worker poisons all replicas |
| L8 | Token and rate limits, extraction analytics on the public API | **Hard** + Detect | Distillation and extraction need volume |

The operational versions of these controls (vLLM cache salt, Triton model control, Kueue quotas, RDMA segmentation, rollout gates that block a faster but less safe model) are built and tested in [06 · AI infrastructure and MLOps security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md#3-defend-it).

### What does NOT work on its own

- "The cache is inside our engine, so it is private." Timing is observable from outside.
- Evaluating the bf16 model and serving the int4 one.
- Trusting the draft model because "the big model checks it". It still runs in your process and can carry a malicious file format.
- Kubernetes NetworkPolicy for GPU-to-GPU traffic.
- Time-slicing "with quotas" between hostile tenants: quotas share time, not memory isolation.
- Encrypting the checkpoint bucket but letting every training job's identity read and write it.

---

## 4. Worked examples (the calculator)

```powershell
python 01-ai-security-fundamentals/lab/scale_calculator.py
```

Real output:

```text
INFERENCE MEMORY
  8B-class  weights at bf16:   16.0 GB
  8B-class  weights at int8:    8.0 GB
  8B-class  weights at int4:    4.0 GB
  70B-class weights at bf16:  140.0 GB
  70B-class weights at int8:   70.0 GB
  70B-class weights at int4:   35.0 GB
  8B-class KV cache, one 8,192-token sequence: 1.1 GB
  8B-class KV cache, 32 users x 8,192 tokens: 34.4 GB  (other users' prompts in GPU memory)
  70B-class bf16 + KV for 16 x 8,192 tokens: 182.9 GB -> 3 x 80 GB GPUs
  MoE 16 experts, top-2: 90B in memory, 20B active per token
  speculative decoding, 4 draft tokens, acceptance 0.6: 2.31 tokens per target pass
  speculative decoding, 4 draft tokens, acceptance 0.8: 3.36 tokens per target pass
TRAINING MEMORY (weights + gradients + Adam, no activations)
  8B-class full fine-tune: 128.0 GB
  8B-class on 8 GPUs, ZeRO stage 0: 128.0 GB per GPU
  8B-class on 8 GPUs, ZeRO stage 1: 44.0 GB per GPU
  8B-class on 8 GPUs, ZeRO stage 2: 30.0 GB per GPU
  8B-class on 8 GPUs, ZeRO stage 3: 16.0 GB per GPU
CHECKPOINTS AS ASSETS
  8B-class  weights-only   16.0 GB, with optimizer   112.0 GB; weights leave over 1 Gbps in 2.1 min, 10 Gbps in 0.2 min
  70B-class weights-only  140.0 GB, with optimizer   980.0 GB; weights leave over 1 Gbps in 18.7 min, 10 Gbps in 1.9 min
COST (FAKE price 2.50 per GPU-hour)
  64 GPUs x 72 h training run: 11,520; a hijacked 8-GPU node for a weekend (60 h): 1,200
```

Check one line by hand. KV cache for one 8,192-token sequence of the 8B-class model: 2 × 32 × 8 × 128 × 8,192 × 2 bytes = 1,073,741,824 bytes, exactly 1 GiB, which is 1.07 GB in decimal units.

Run the tests (19 of them):

```powershell
python -m pytest 01-ai-security-fundamentals/lab/test_scale_calculator.py -v
```

Try these (predict first):

1. How many 80 GB GPUs does the 70B-class model need at int4 with 64 users of 8,192 tokens each? What fraction of that memory is other people's data?
2. Change `kv_heads` of the 8B-class model to 32 (no grouped-query attention). What happens to the KV cache, and so to the amount of user data per GPU?
3. With 16 GPUs instead of 8, what does ZeRO stage 3 need per GPU? How many nodes now hold a piece of the model?
4. Your egress alert fires after 15 minutes of unusual transfer. Which of the four checkpoint sizes leave before it fires on a 10 Gbps link?

---

## 5. Real-world scenarios

**Scenario A: the shared prefix cache.** *(hypothetical)*
A platform team serves two external customers from one inference engine to save GPUs, with prefix caching on. A security researcher shows that by timing responses to guessed system prompts, they can tell when the other customer's assistant starts using a new policy document.
- *What went wrong:* cache scope was the whole engine; two trust domains shared it.
- *Investigate:* engine configuration (prefix caching, cache salting), latency logs per tenant, whether responses expose timing at fine resolution.
- *Fix:* one engine per external customer, or per-tenant cache salts on every request; add the side channel to the threat model ([06 lesson 8, AIINF-013](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md#23-lane-2-serving-and-inference)).

**Scenario B: the int4 model that stopped refusing.** *(hypothetical, in line with Egashira et al. 2024)*
To cut cost, a team swaps the bf16 model for a community int4 build downloaded from a model hub. Latency halves. Two weeks later, the red team finds it follows harmful instructions the original refused.
- *What went wrong:* the canary promoted on latency and error rate; the quantized file was a new, unevaluated model from an unverified source.
- *Investigate:* provenance and hash of the int4 file; eval results for the exact digest; who approved the swap.
- *Fix:* quantize in-house from a pinned base, or pin a trusted build by hash; security evals on the exact artefact as a rollout gate.

**Scenario C: the checkpoint on the shared filesystem.** *(hypothetical)*
A research cluster writes training checkpoints in a pickle-based format to a filesystem every team can read and write. A contractor's notebook job, running on the same cluster, replaces the latest checkpoint.
- *What went wrong:* no integrity check; shared write access; unsafe format; no separation of research and training identities.
- *Investigate:* file history and hashes; which identity wrote the file; whether any job loaded it (code may have run); which models were built from it.
- *Fix:* safetensors; hash each checkpoint and verify before resume; write access only for the training job identity; versioning and object lock; separate storage per project.

---

## 6. Common mistakes

- Threat-modelling the API but not the serving engine's caches and batches.
- Assuming "the draft model is only a helper", so it skips signing and scanning.
- Treating quantization as a packaging step instead of a new model version.
- Saying MoE "isolates" anything: routing is learned, and experts share the batch.
- Forgetting that ZeRO and FSDP spread the model across every node in the job.
- Assuming NCCL or RDMA traffic is protected by the cluster's network policy or service mesh.
- Storing training checkpoints with optimizer state on general-purpose shared storage.
- Mixing up activation checkpointing (a memory trick) with training checkpoints (files on disk).

---

## 7. Interview preparation

<details><summary><b>Q1. What is the KV cache and prefix caching, and what security issues do they create in a multi-tenant service?</b></summary>

The KV cache stores keys and values for every processed token so each decode step only computes the new token. Prefix caching reuses those blocks when a new request starts with the same tokens. Both hold prompt-derived data in GPU memory, and a cache hit returns faster than a miss, so response timing can reveal whether a prefix was recently sent by someone else (Gu et al. 2025 showed this on real APIs). Controls: scope caches per tenant (per-request cache salts or one engine per trust domain), no cross-tenant prefix sharing for sensitive workloads, scrubbed memory, and restricted engine logs.
</details>

<details><summary><b>Q2. Calculate the memory to serve a 70B-parameter model in bf16 with 16 concurrent 8K-token conversations.</b></summary>

Weights: 70 billion × 2 bytes = 140 GB. KV cache with 80 layers, 8 KV heads of size 128: 2 × 80 × 8 × 128 × 8,192 × 2 bytes ≈ 2.7 GB per conversation, so about 43 GB for 16. Total about 183 GB, which needs three 80 GB GPUs once you leave headroom. The security point: 43 GB of that is other users' conversations, so the GPU pool must be treated as a store of sensitive data.
</details>

<details><summary><b>Q3. Does quantization or distillation change your security posture?</b></summary>

Yes. Both produce a new model with slightly different behaviour, and safety behaviour is part of that; research has shown models crafted to behave well in full precision and badly once quantized. So evaluate the exact quantized or distilled artefact, pin and hash it, and treat the change as a new release. Distillation also has an external side: someone can distil your model by querying your API at scale, which is model extraction. Rate limits, account verification, usage analytics and terms of service are the controls.
</details>

<details><summary><b>Q4. What does speculative decoding add to the attack surface?</b></summary>

A second model, the draft, runs in the serving path. It is a separate file with its own supply chain, so it needs the same pinning, signing and safe-format rules as the main model. With exact verification the big model's output distribution should be preserved, so a weak draft mostly costs speed, but relaxed acceptance variants can change outputs, and any model file can carry malicious code in an unsafe format. Monitor the acceptance rate: a sudden drop after an update is a signal.
</details>

<details><summary><b>Q5. Explain data, tensor and pipeline parallelism and ZeRO, and the security implication of each.</b></summary>

Data parallelism copies the model to every GPU and averages gradients, so one compromised worker can poison every replica. Tensor parallelism splits each layer across GPUs in a node; pipeline parallelism places layers on different GPUs or nodes; both move activations, which reveal information about the data, across links. ZeRO and FSDP shard optimizer state, gradients and weights so no single GPU holds everything, but every node, disk and memory dump now holds part of the model. All of it moves through NCCL over NVLink and InfiniBand or RoCE, often unencrypted and invisible to Kubernetes NetworkPolicy, so the fabric must be segmented and access-controlled.
</details>

<details><summary><b>Q6. Why are training checkpoints high-value assets, and how do you protect them?</b></summary>

A checkpoint is the model, often with optimizer state, so stealing it is stealing months of compute; replacing it is planting a backdoor; and pickle-based formats can run code when loaded. A 70B-class model's weights are 140 GB and leave a 1 Gbps link in about 19 minutes. Protect them like database backups: safetensors, hashes or signatures checked before resume or deploy, write access only for the training job identity, encryption, versioning and object lock, egress monitoring sized to the transfer time, and lineage so you know which models came from which checkpoint.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can compute weight memory, KV cache and training memory for a model from its shape, without the calculator.
- [ ] For each of the nine inference techniques and eight training techniques I can say what is shared or changed and one control.
- [ ] I can explain why MoE and speculative decoding add components to trust, and hedge the research claims correctly.
- [ ] `python -m pytest 01-ai-security-fundamentals/lab/test_scale_calculator.py` passes, and I did the four "try these" questions.
- [ ] I read the operational controls in [06 lesson 8](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md) and can map L1–L8 above to its AIINF rules.

## 9. References

- Kwon et al., *Efficient Memory Management for Large Language Model Serving with PagedAttention* (vLLM, 2023): https://arxiv.org/abs/2309.06180
- Yu et al., *Orca: A Distributed Serving System for Transformer-Based Generative Models* (OSDI 2022), continuous batching: https://www.usenix.org/conference/osdi22/presentation/yu
- Dao et al., *FlashAttention* (2022): https://arxiv.org/abs/2205.14135
- Leviathan, Kalman and Matias, *Fast Inference from Transformers via Speculative Decoding* (2023): https://arxiv.org/abs/2211.17192 · Chen et al., *Accelerating Large Language Model Decoding with Speculative Sampling* (2023): https://arxiv.org/abs/2302.01318
- Frantar et al., *GPTQ* (2022): https://arxiv.org/abs/2210.17323 · Lin et al., *AWQ* (2023): https://arxiv.org/abs/2306.00978
- Egashira et al., *Exploiting LLM Quantization* (2024): https://arxiv.org/abs/2405.18137
- Hinton, Vinyals and Dean, *Distilling the Knowledge in a Neural Network* (2015): https://arxiv.org/abs/1503.02531
- Shazeer et al., *Outrageously Large Neural Networks: The Sparsely-Gated Mixture-of-Experts Layer* (2017): https://arxiv.org/abs/1701.06538
- Hayes et al., *Buffer Overflow in Mixture of Experts* (2024): https://arxiv.org/abs/2402.05526 · Yona et al., *Stealing User Prompts from Mixture of Experts* (2024): https://arxiv.org/abs/2410.22884 (verify details at the source)
- Gu et al., *Auditing Prompt Caching in Language Model APIs* (2025): https://arxiv.org/abs/2502.07776
- Shoeybi et al., *Megatron-LM* (2019): https://arxiv.org/abs/1909.08053 · Huang et al., *GPipe* (2018): https://arxiv.org/abs/1811.06965
- Rajbhandari et al., *ZeRO: Memory Optimizations Toward Training Trillion Parameter Models* (2019): https://arxiv.org/abs/1910.02054 · Zhao et al., *PyTorch FSDP* (2023): https://arxiv.org/abs/2304.11277
- Micikevicius et al., *Mixed Precision Training* (2017): https://arxiv.org/abs/1710.03740 · Chen et al., *Training Deep Nets with Sublinear Memory Cost* (activation checkpointing, 2016): https://arxiv.org/abs/1604.06174
- NVIDIA NCCL documentation and NVIDIA MIG user guide: https://docs.nvidia.com/ (verify encryption and isolation features for your versions)
- PyTorch, `torch.load` and `weights_only` (serialization semantics): https://pytorch.org/docs/stable/notes/serialization.html · safetensors: https://huggingface.co/docs/safetensors
- Trail of Bits, *LeftoverLocals* (2024): https://blog.trailofbits.com/2024/01/16/leftoverlocals-listening-to-llm-responses-through-leaked-gpu-local-memory/
- OWASP Top 10 for LLM Applications 2026 (verify the current edition at the source): https://genai.owasp.org/llm-top-10/ · MITRE ATLAS: https://atlas.mitre.org/

---

**Previous:** [01b · Inside the LLM](01b-inside-the-llm-transformers-inference-and-training.md) · **Module home:** [Module 01](README.md) · **Next:** [02 · AI system architecture and trust boundaries](02-ai-system-architecture-and-trust-boundaries.md)
