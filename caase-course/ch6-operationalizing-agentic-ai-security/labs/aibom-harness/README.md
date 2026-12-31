# Lab: Generating an AI/Agent Bill of Materials (AIBOM) for a Harness

**Syllabus exercise:** Generating an AI/Agent Bill of Materials (AIBOM) for a Harness · **Lesson:** [05](../../05-aibom-provenance-and-signing.md) · **Offline, 18 tests** (7 AIBOM + 11 [recall drill and pedigree walk](#poisoned-dataset-recall-drill-and-pedigree-walk)). Builds on [CAISP sbom-and-mlbom](../../../../caisp-course/ch6-supply-chain-attacks-in-ai/labs/sbom-and-mlbom).

`harness/harness.json` describes a fictional support harness: model and provider, two tools, an MCP server, a skill, a prompt, and two libraries. `aibom.py` builds a **CycloneDX 1.6-shaped** JSON document (bomFormat, specVersion, serialNumber, components with `bom-ref`, type, version, hashes, licenses, properties, and a dependency graph), computes SHA-256 hashes of the prompt and skill files, validates structure, and diffs two AIBOMs.

> The validator is structural. For real use, validate against the official CycloneDX JSON schema and check the current spec version at cyclonedx.org.

## Run

```text
.venv/Scripts/python -m pytest caase-course/ch6-operationalizing-agentic-ai-security/labs/aibom-harness
.venv/Scripts/python caase-course/ch6-operationalizing-agentic-ai-security/labs/aibom-harness/demo.py
```

Real output (the demo also writes `aibom.cdx.json`):

```text
serial: urn:uuid:00000000-0000-4000-8000-0bb1d998557f
  model       qwen3-4b-instruct    2025-07-01   sha256=aaaaaaaaaaaa
  tool        search_kb            1.0.0        sha256=1a2b938d64d7
  tool        draft_reply          1.0.0        sha256=3404a469d3ed
  mcp-server  tickets-mcp          0.3.2        sha256=bbbbbbbbbbbb
  skill       triage               1.0.0        sha256=f5ea2be313de
  prompt      system               7            sha256=fb3317215884
  library     pydantic             2.9.2        sha256=-
  library     httpx                0.27.2       sha256=-
validation problems: []
after pinning removed: ["search_kb: floating version 'latest' (pin it)"]
```

(The model and MCP hashes are placeholders `aaa...` and `bbb...` in the fixture. In real use, hash the actual files.)

## What the validator checks

Required fields, `latest`/`*`/`^` floating versions, 64-hex SHA-256 hashes, model licence present, duplicate `bom-ref`, dependencies pointing to unknown refs, and that a model component exists. `diff()` reports added, removed and changed components, so a silent prompt edit or model version swap shows up in review.

## Break it yourself

1. Edit `harness/prompts/system.md` and re-run: the prompt hash and serial change.
2. Add an MCP server with `"version": "latest"`. Predict the validator output.
3. Stretch: add dataset components and a `modelCard` block (CycloneDX supports it; check the spec).

## Poisoned-dataset recall drill and pedigree walk

**Why:** an AIBOM earns its keep on the day a supplier writes "dataset D, versions 3.1 and 3.2, contained poisoned records". Within hours you must say which models, adapters, indexes and endpoints are affected, who owns each one, and what happens to it. The models trained straight on D are the easy part. The drill exists for the **indirect** paths that people forget: the adapter built on top of an affected model, the quantised copy that is actually serving, the small model **distilled** from it, the **merged** model with one bad parent, the **synthetic dataset** the affected model wrote and the model trained on that, and the RAG index built from the same files.

`recall_drill.py` holds a FAKE lineage graph (`sample_lineage()`: datasets, models, adapters, an index and endpoints; every edge is one derivation hop with the parent hash, child hash, recipe hash and a hop hash) and two functions:

| Function | What it does |
|---|---|
| `recall_list(lineage, dataset, versions)` | Breadth-first walk from the poisoned versions. Returns the endpoints to **isolate** first, the **recall list** (node, hops from the poison, path, relation, owner, endpoints, action, last clean version to roll back to), the **direct** and **indirect** sets, and what you **cannot rule out** (models with no lineage at all) |
| `pedigree(lineage, node)` and `verify_pedigree(lineage, node, held_files)` | Walk from a deployed model back to its roots; re-hash every hop and compare the record with the files you hold. An edited hop, a swapped file or a model with no recorded pedigree is a problem, never a pass |

```text
.venv/Scripts/python caase-course/ch6-operationalizing-agentic-ai-security/labs/aibom-harness/recall_drill.py
```

Real output:

```text
Supplier notice: ds:vendor-intent versions 3.1 and 3.2 are poisoned
  1. isolate endpoints: ['endpoint:faq', 'endpoint:hr-assistant', 'endpoint:kb-search', 'endpoint:support-chat', 'endpoint:triage-api']
  2. recall list (8 artefacts, 2 direct, 6 indirect):
     hop 1  index:kb-index@4            indexed               owner=search-team re-index from a clean source
     hop 1  model:support-ft@2          fine_tune             owner=support-ml  retrain on a clean dataset version (or roll back)  roll back to model:support-ft@1
     hop 2  adapter:support-lora-hi@1   adapter               owner=support-ml  rebuild the adapter on a clean base
     hop 2  ds:synthetic-faq@1          generated             owner=support-ml  quarantine the dataset: it was written by an affected model
     hop 2  model:merged-helpdesk@1     merged                owner=support-ml  re-merge without the affected parent
     hop 2  model:support-ft-q4@2       quantised             owner=platform    re-quantise from the rebuilt clean model
     hop 2  model:triage-small@1        distilled             owner=soc-ml      re-distil from a clean teacher
     hop 3  model:faq-bot@1             trained_on_generated  owner=support-ml  retrain without the affected synthetic dataset
  3. cannot rule out (no lineage recorded): ['model:mystery-ft@1']

Pedigree walk for model:triage-small@1 (deployed on endpoint:triage-api)
  model:support-ft@2      --distilled --> model:triage-small@1   hop=ed809c31352b
  ds:vendor-intent@3.1    --fine_tune --> model:support-ft@2     hop=1cb3accd7964
  model:base-llm@1        --fine_tune --> model:support-ft@2     hop=d739af8e1cd2
  verify with the files we hold: chain OK
  after the teacher file is swapped: ['model:support-ft@2: file hash differs from the pedigree record']
```

How to read it:

- Only two artefacts were built straight from the poisoned files. Six more are affected through one or two further hops, and the FAQ bot is three hops away, through a synthetic dataset. A drill that stops at "models trained on D" recalls a quarter of the list.
- `endpoint:legacy-chat` is **not** on the isolate list: it serves `support-ft@1`, trained on clean version 3.0, which is also the rollback target. Recall by **version**, not by dataset name, or you take down a healthy service.
- `model:mystery-ft@1` has no recorded parents. You cannot prove it is clean, so it goes to its (unknown) owner as "cannot rule out": find out what it is, or switch it off.
- The SOC triage model (`triage-small@1`) never touched the dataset, yet its pedigree walk ends at `ds:vendor-intent@3.1` through distillation. Its owner would not have known without the graph.

**The drill, as a runbook (what the output feeds):**

1. **Isolate:** route the listed endpoints to a fallback (a previous clean version, a rule-based path or "human handles it"); keep the affected artefacts, do not delete them yet (they are evidence).
2. **Walk:** run the recall query over the AI-BOM/lineage store for the exact poisoned **versions**; include adapters, quantised copies, distilled students, merges, generated datasets and indexes.
3. **Recall:** send each owner their rows with the action; record who confirmed and when.
4. **Rebuild and verify:** rebuild from clean data, re-run the evaluation and red-team sets, check the new pedigree, then release.
5. **Close:** the "cannot rule out" list is empty, every endpoint is back on a verified artefact, lessons learned include the supplier contract (notice period, version-level notices, hashes).

**Checking someone else's recall list** (a colleague's, a vendor's, or an AI assistant's): ask for the query and the lineage snapshot it ran on, not only the list; check it includes the non-obvious relations (distilled, merged, generated, indexed); check that clean versions were excluded by version, not by guesswork; and check the "cannot rule out" bucket exists. An empty "unknown" bucket in a real estate usually means nobody looked.

**Break it yourself (recall drill):**

1. Add an edge `("model:triage-small@1", "endpoint:soc-copilot", "serves")` to `sample_lineage()`. Which list grows?
2. Change the notice to version `3.0` only. Which endpoint is now isolated, and what is the rollback target for `support-ft@1`?
3. In a copy of the lineage, change one hop's `relation` from `distilled` to `fine_tune` and run `verify_pedigree`. Why does the hop hash catch an edit to a field that is not itself a hash?
4. Stretch: add a `deployed_at` time to each endpoint edge and a `poisoned_since` date to the notice, and list only the decisions made while the poisoned artefact was live (the "scope the impact" step of incident response).
