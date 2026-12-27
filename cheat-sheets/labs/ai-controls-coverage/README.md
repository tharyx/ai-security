# Lab: AI controls coverage (which of the 14 controls do we really have?)

> **Cheat sheet:** [05 The enterprise AI controls ecosystem](../../05-enterprise-ai-controls-ecosystem.md). This lab turns its 14 controls into a coverage check you can run on a tool inventory.
> **Builds on (linked, not rebuilt):** [guardrails 07 risk tiers](../../../guardrails/07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set) (which controls each tier needs) · [guardrails 09 rollout](../../../guardrails/09-roles-raci-and-operating-model.md) (shadow, warn, block) · [09 multi-cloud control matrix](../../../09-enterprise-architecture/05-multi-cloud-control-matrix-and-shared-responsibility.md) (outcome first, product second) · [07 AI system register](../../../07-ai-governance/01-ai-inventory-and-system-register.md) (where the app list and tiers come from)

**Time:** 30-45 minutes. **Tests:** 26, all offline. Stdlib + `aisec_lab` only. Deterministic.

All companies, apps and inventories are **FAKE** (`FAKE-Nimbus Labs`, `FAKE-Northwind Insurance`, `FAKE-Orbit Retail`). Product names are **examples, not endorsements**, and their capabilities are simplified to one or more control IDs. Preview and GA status changes fast: verify at source before you copy a status into a real report.

## Goal

A security architect is asked: "We bought a lot of AI security tools. Are we covered?" The honest answer is never yes or no. It is a matrix. This lab builds that matrix from a tool inventory and answers four questions:

1. **Coverage:** for each of the 14 controls and each AI app, is it covered, partial, missing, or not applicable?
2. **Gaps:** which gaps matter most, ranked by the app's risk tier?
3. **Overlaps:** where are two tools doing the same job for the same app (paying twice, or deliberate layering)?
4. **Next step:** what can we fix by configuration alone, and what is the **minimum next purchase or build**?

## The input

```json
{
  "name": "FAKE-Northwind Insurance", "size": "enterprise", "clouds": ["azure"],
  "buys_vendors": true, "prefer": ["native", "oss", "vendor"],
  "apps": [
    {"id": "claims-agent", "tier": 3, "cloud": "azure", "has_tools": true, "self_hosted_models": false}
  ],
  "tools": [
    {"name": "Purview Endpoint DLP + Defender for Cloud Apps", "capabilities": ["C09"],
     "scope": "all", "mode": "monitor", "status": "ga"}
  ]
}
```

| Field | Meaning |
|---|---|
| `tier` | 1, 2 or 3, as defined in [guardrails 07](../../../guardrails/07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set). In real life it comes from the [AI system register](../../../07-ai-governance/01-ai-inventory-and-system-register.md). |
| `has_tools`, `self_hosted_models` | Decide whether C04/C05 (tools) and C13 (model files) apply at all |
| `capabilities` | Which of C01-C14 the tool provides. One product can cover several. |
| `scope` | `"all"` or a list of app IDs the tool is actually rolled out to |
| `mode` | `enforce` (blocks), `monitor` (logs only), `manual` (a person does it, now and then) |
| `status` | `ga` or `preview` |
| `cloud` (optional, on a tool) | Pins the tool to one cloud, so it cannot be "rolled out" to an app elsewhere |

## The scoring rules

| Rule | Why |
|---|---|
| A control is **required** from its tier upwards (C01, C03, C07, C09, C10, C13, C14 from Tier 1; the rest from Tier 2) and only if it applies | Matches the minimum sets in guardrails 07. Not-yet-required cells show in lower case and are not gaps. |
| **Monitor-only** on a preventive control is **partial at Tier 2 and 3**, covered at Tier 1 | Tier 1 soft guardrails may log or warn; from Tier 2 they block after a shadow period ([09 rollout](../../../guardrails/09-roles-raci-and-operating-model.md)) |
| **Monitor** is fine for detective controls (C08 DSPM, C10 observability, C12 red teaming, C14 governance) | Monitoring is their job |
| **Manual** is partial at Tier 2 and 3 on any control | A spreadsheet register or a one-off red team gives no repeatable evidence |
| **Preview** is partial at **Tier 3**, covered with a note at Tier 1-2 | Tier 3 needs supported, fail-closed controls; previews have no SLA and can change |
| Tool owned but **not rolled out** to this app = **partial** ("extend scope"); nothing owned = **missing** ("buy or build"). A tool pinned to one cloud (optional `cloud` field) cannot be extended to an app on another cloud | Extending a tool you have is a configuration change; filling a hole is a project. A GCP search index's ACL filter does nothing for an AWS app |
| Gap weight: Tier 3 missing 9 (critical), Tier 3 partial or Tier 2 missing 6 (high), Tier 2 partial or Tier 1 missing 3 (medium), Tier 1 partial 1 (low) | Gaps are ranked by the app's risk tier first |
| Overlap verdict: **layering is normal** for C06 prompt injection and C12 red teaming (different detectors catch different attacks); **consolidate** for everything else | Two PII redactors or three tracing tools on one app is cost and confusion, not defence in depth |
| Next purchase: greedy, over **missing** gaps only. A cloud-native candidate only closes gaps on apps that run on that cloud. Ties go to the company's preferred kind | Multi-cloud companies are often better served by one cloud-neutral tool than by one native tool per cloud |

## The three companies

| Fixture | Story | What it teaches |
|---|---|---|
| `startup.json` | FAKE-Nimbus Labs: 3 apps on AWS, only a LiteLLM gateway | A gateway is a choke point, not a control set: 1 of 14 controls. One native service (Bedrock Guardrails) closes three controls at once. |
| `azure_enterprise.json` | FAKE-Northwind Insurance: 14 Microsoft tools, many in **monitor-only** or **preview** | "We have a tool for that" is not coverage: most gaps are configuration (switch to block, roll out, wait for GA), and the only real purchase is a model scanner. |
| `multicloud.json` | FAKE-Orbit Retail: AWS + GCP, three teams each bought their own tools | 7 overlaps (two gateways, three PII redactors, three tracing tools) **and** holes nobody owns (C02, C08, C09). Cloud-neutral tools win the next purchase. |

## Steps

1. **Run the demo** (below). Read the startup matrix first: one `OK` row, and every other row `MISS`. Note which cells are lower case (not yet required at that tier).
2. **Azure enterprise: find the monitor-only trap.** C09 is `OK` for the Tier 1 app and `PART` for the others, with the same tool. Change `"mode": "monitor"` to `"enforce"` for the DLP tool in a copy of the fixture and re-run: the C09 gaps disappear (`test_switching_dlp_to_enforce_closes_the_c09_gaps`). In real life you do this after a shadow period, with a false-positive budget, not overnight.
3. **Azure enterprise: the preview question.** C05 (Entra Agent ID) is `OK` for the Tier 2 HR agent and `PART` for the Tier 3 claims agent. Discuss: what would you need before relying on a preview feature for an agent that starts payments? (A GA fallback such as scoped managed identities, or a written risk acceptance with an expiry.)
4. **Multi-cloud: read the overlaps.** Which overlaps would you keep, and which would you consolidate? Why is C06 "layering is normal" but C07 "consolidate"?
5. **Multi-cloud: compare the two framings.** The 6-layer view says "Monitoring & observability 3/3": looks fine. The 14-control matrix shows C02, C08 and C09 missing for every app. The 6-layer view has no row for C02, C12 or C13 at all.
6. **Make your own company.** Copy a fixture, describe your employer's (or a past employer's) AI apps and tools with FAKE names, and run `cov.render(cov.load_company(path))`. This is a good portfolio artefact: a one-page coverage matrix with a ranked gap list.

## Run

```text
.venv/Scripts/python cheat-sheets/labs/ai-controls-coverage/demo.py
.venv/Scripts/python -m pytest cheat-sheets/labs/ai-controls-coverage -q -p no:cacheprovider
```

## Real demo output

```text
== FAKE-Nimbus Labs (startup, clouds: aws) ==
  apps: docs-qa T1 aws | support-bot T2 aws | sales-agent T3 aws
  tools: 1

  control                            docs-qa support-bot sales-agent   org
  C01 BUILD  Data sources               MISS        MISS        MISS   missing
  C02 BUILD  AI builders                miss        MISS        MISS   missing
  C03 GATE   AI gateway                   OK          OK          OK   covered
  C04 GATE   MCP gateway                 n/a         n/a        MISS   missing
  C05 GUARD  Agent permissions           n/a         n/a        MISS   missing
  C06 GUARD  Prompt injection           miss        MISS        MISS   missing
  C07 GUARD  PII redaction              MISS        MISS        MISS   missing
  C08 GUARD  DSPM                       miss        MISS        MISS   missing
  C09 GUARD  AI usage & endpoint        MISS        MISS        MISS   missing
  C10 ASSURE AI observability           MISS        MISS        MISS   missing
  C11 ASSURE Responsible AI             miss        MISS        MISS   missing
  C12 ASSURE Red teaming                miss        MISS        MISS   missing
  C13 ASSURE Model scanning              n/a         n/a         n/a   n/a
  C14 GOVERN AI governance              MISS        MISS        MISS   missing
  (UPPER = required at the app's tier, lower = not yet required, n/a = does not apply)
  required controls covered: docs-qa 1/6 | support-bot 1/11 | sales-agent 1/13

  gaps ranked by risk (27):
    [critical] T3 sales-agent     C01 Data sources        missing no tool for this control
    [critical] T3 sales-agent     C02 AI builders         missing no tool for this control
    [critical] T3 sales-agent     C04 MCP gateway         missing no tool for this control
    [critical] T3 sales-agent     C05 Agent permissions   missing no tool for this control
    [critical] T3 sales-agent     C06 Prompt injection    missing no tool for this control
    [critical] T3 sales-agent     C07 PII redaction       missing no tool for this control
    [critical] T3 sales-agent     C08 DSPM                missing no tool for this control
    [critical] T3 sales-agent     C09 AI usage & endpoint missing no tool for this control
    [critical] T3 sales-agent     C10 AI observability    missing no tool for this control
    [critical] T3 sales-agent     C11 Responsible AI      missing no tool for this control
    ... and 17 more

  overlaps (0):
    none

  6-layer view of the same coverage (required cells covered):
    Identity & access            3/5  (C03, C04, C05)
    Data protection              0/11 (C01, C07, C08, C09)
    Prompt & input security      0/2  (C06)
    Governance & compliance      0/3  (C14)
    Output validation            0/2  (C11)
    Monitoring & observability   0/3  (C10)
    not in the 6-layer view      0/4  (C02, C12, C13)

  configure first (no purchase):
    none
  minimum next purchase/build:
    1. Amazon Bedrock Guardrails [native] closes C06, C07, C11 on 3 app(s), score 48; alternatives: Fairlearn + LLM-judge evals, Microsoft Presidio, NeMo Guardrails + Llama Prompt Guard 2
    2. Amazon Bedrock AgentCore (Gateway, Identity, Observability) [native] closes C04, C05, C10 on 3 app(s), score 36; alternatives: Langfuse (self-hosted), OpenFGA, agentgateway
    3. ACL-preserving retrieval (build) [oss] closes C01 on 3 app(s), score 18; alternatives: -

== FAKE-Northwind Insurance (enterprise, clouds: azure) ==
  apps: staff-copilot T1 azure | hr-helpdesk T2 azure | claims-agent T3 azure | fraud-model T3 azure
  tools: 14

  control                        staff-copilot   hr-helpdesk  claims-agent   fraud-model   org
  C01 BUILD  Data sources                   OK            OK            OK            OK   covered
  C02 BUILD  AI builders                    ok            OK            OK            OK   covered
  C03 GATE   AI gateway                     OK            OK            OK            OK   covered
  C04 GATE   MCP gateway                   n/a          PART          PART           n/a   partial
  C05 GUARD  Agent permissions             n/a            OK          PART           n/a   partial
  C06 GUARD  Prompt injection             part          PART            OK          PART   partial
  C07 GUARD  PII redaction                  OK          PART          PART          PART   partial
  C08 GUARD  DSPM                           ok            OK            OK            OK   covered
  C09 GUARD  AI usage & endpoint            OK          PART          PART          PART   partial
  C10 ASSURE AI observability               OK            OK            OK            OK   covered
  C11 ASSURE Responsible AI                 ok            OK            OK            OK   covered
  C12 ASSURE Red teaming                  part          PART          PART          PART   partial
  C13 ASSURE Model scanning                n/a           n/a           n/a          MISS   missing
  C14 GOVERN AI governance                  OK            OK          PART          PART   partial
  (UPPER = required at the app's tier, lower = not yet required, n/a = does not apply)
  required controls covered: staff-copilot 6/6 | hr-helpdesk 8/13 | claims-agent 7/13 | fraud-model 6/12

  gaps ranked by risk (17):
    [critical] T3 fraud-model     C13 Model scanning      missing no tool for this control
    [high    ] T3 claims-agent    C04 MCP gateway         partial APIM MCP gateway: preview feature on a Tier 3 app (no SLA)
    [high    ] T3 claims-agent    C05 Agent permissions   partial Entra Agent ID + Conditional Access: preview feature on a Tier 3 app (no SLA)
    [high    ] T3 fraud-model     C06 Prompt injection    partial owned (Prompt Shields, Prompt Shields spotlighting) but not rolled out to this a
    [high    ] T3 claims-agent    C07 PII redaction       partial Content Safety PII detection: monitor-only, nothing is blocked
    [high    ] T3 fraud-model     C07 PII redaction       partial Content Safety PII detection: monitor-only, nothing is blocked
    [high    ] T3 claims-agent    C09 AI usage & endpoint partial Purview Endpoint DLP + Defender for Cloud Apps: monitor-only, nothing is blocked
    [high    ] T3 fraud-model     C09 AI usage & endpoint partial Purview Endpoint DLP + Defender for Cloud Apps: monitor-only, nothing is blocked
    [high    ] T3 claims-agent    C12 Red teaming         partial Foundry AI Red Teaming Agent: manual process, no repeatable evidence
    [high    ] T3 fraud-model     C12 Red teaming         partial owned (Foundry AI Red Teaming Agent) but not rolled out to this app
    ... and 7 more

  overlaps (1):
    C06 Prompt injection: Prompt Shields + Prompt Shields spotlighting on claims-agent -> layering is normal here

  6-layer view of the same coverage (required cells covered):
    Identity & access            5/8  (C03, C04, C05)
    Data protection              9/15 (C01, C07, C08, C09)
    Prompt & input security      1/3  (C06)
    Governance & compliance      2/4  (C14)
    Output validation            3/3  (C11)
    Monitoring & observability   4/4  (C10)
    not in the 6-layer view      3/7  (C02, C12, C13)

  configure first (no purchase):
    C07 PII redaction: switch from monitor to block after a shadow period (claims-agent, fraud-model, hr-helpdesk)
    C09 AI usage & endpoint: switch from monitor to block after a shadow period (claims-agent, fraud-model, hr-helpdesk)
    C14 AI governance: wait for GA, add a GA fallback, or accept the risk in writing (claims-agent, fraud-model)
    C12 Red teaming: roll the existing tool out to this app (fraud-model, hr-helpdesk)
    C04 MCP gateway: wait for GA, add a GA fallback, or accept the risk in writing (claims-agent)
  minimum next purchase/build:
    1. ModelScan in CI [oss] closes C13 on 1 app(s), score 9; alternatives: HiddenLayer, Prisma AIRS

== FAKE-Orbit Retail (enterprise, clouds: aws, gcp) ==
  apps: shop-assistant T2 gcp | returns-agent T3 aws | merch-forecast T2 gcp
  tools: 16

  control                        shop-assistant  returns-agent merch-forecast   org
  C01 BUILD  Data sources                    OK           MISS           PART   partial
  C02 BUILD  AI builders                   MISS           MISS           MISS   missing
  C03 GATE   AI gateway                      OK             OK             OK   covered
  C04 GATE   MCP gateway                   PART             OK            n/a   partial
  C05 GUARD  Agent permissions               OK             OK            n/a   covered
  C06 GUARD  Prompt injection                OK             OK           PART   partial
  C07 GUARD  PII redaction                   OK             OK             OK   covered
  C08 GUARD  DSPM                          MISS           MISS           MISS   missing
  C09 GUARD  AI usage & endpoint           MISS           MISS           MISS   missing
  C10 ASSURE AI observability                OK             OK             OK   covered
  C11 ASSURE Responsible AI                  OK             OK           PART   partial
  C12 ASSURE Red teaming                     OK             OK           PART   partial
  C13 ASSURE Model scanning                 n/a            n/a             OK   covered
  C14 GOVERN AI governance                 PART           PART           PART   partial
  (UPPER = required at the app's tier, lower = not yet required, n/a = does not apply)
  required controls covered: shop-assistant 8/13 | returns-agent 8/13 | merch-forecast 4/12

  gaps ranked by risk (18):
    [critical] T3 returns-agent   C01 Data sources        missing owned (Vertex AI Search ACL filters) only on another cloud
    [critical] T3 returns-agent   C02 AI builders         missing no tool for this control
    [critical] T3 returns-agent   C08 DSPM                missing no tool for this control
    [critical] T3 returns-agent   C09 AI usage & endpoint missing no tool for this control
    [high    ] T3 returns-agent   C14 AI governance       partial AI register spreadsheet: manual process, no repeatable evidence
    [high    ] T2 merch-forecast  C02 AI builders         missing no tool for this control
    [high    ] T2 shop-assistant  C02 AI builders         missing no tool for this control
    [high    ] T2 merch-forecast  C08 DSPM                missing no tool for this control
    [high    ] T2 shop-assistant  C08 DSPM                missing no tool for this control
    [high    ] T2 merch-forecast  C09 AI usage & endpoint missing no tool for this control
    ... and 8 more

  overlaps (7):
    C03 AI gateway: Kong AI Gateway + LiteLLM proxy on shop-assistant, returns-agent -> consolidate
    C06 Prompt injection: Bedrock Guardrails + Lakera Guard + Model Armor on returns-agent -> layering is normal here
    C06 Prompt injection: Lakera Guard + Model Armor on shop-assistant -> layering is normal here
    C07 PII redaction: Bedrock Guardrails + Model Armor + Presidio on returns-agent -> consolidate
    C07 PII redaction: Model Armor + Presidio on shop-assistant -> consolidate
    C10 AI observability: Cloud Trace + LangSmith + Langfuse on shop-assistant -> consolidate
    C11 Responsible AI: Bedrock Guardrails + Model Armor on returns-agent -> consolidate

  6-layer view of the same coverage (required cells covered):
    Identity & access            6/7  (C03, C04, C05)
    Data protection              4/12 (C01, C07, C08, C09)
    Prompt & input security      2/3  (C06)
    Governance & compliance      0/3  (C14)
    Output validation            2/3  (C11)
    Monitoring & observability   3/3  (C10)
    not in the 6-layer view      3/7  (C02, C12, C13)

  configure first (no purchase):
    C14 AI governance: turn the manual process into a repeatable, evidenced one (returns-agent, merch-forecast, shop-assistant)
    C01 Data sources: roll the existing tool out to this app (merch-forecast)
    C04 MCP gateway: roll the existing tool out to this app (shop-assistant)
    C06 Prompt injection: switch from monitor to block after a shadow period (merch-forecast)
    C11 Responsible AI: roll the existing tool out to this app (merch-forecast)
  minimum next purchase/build:
    1. Cyera [vendor] closes C08 on 3 app(s), score 21; alternatives: Amazon Macie, Security Command Center DSPM
    2. Nightfall [vendor] closes C09 on 3 app(s), score 21; alternatives: -
    3. OPA / Conftest policy on AI infra [oss] closes C02 on 3 app(s), score 21; alternatives: Org Policy constraints for Vertex AI, SCP baseline for Bedrock and SageMaker
```

## Files

| File | What it holds |
|---|---|
| `coverage.py` | `CONTROLS` (14, with stage, tier, layer), `CANDIDATES` (example options), `evaluate_cell`, `coverage_matrix`, `gaps`, `overlaps`, `layer_view`, `config_fixes`, `next_buys`, `render` |
| `fixtures/*.json` | The three FAKE companies |
| `demo.py` | Prints the report for all three |
| `test_cs_ai_controls_coverage.py` | 26 tests |

## What this lab does not do

- It trusts the inventory. Real coverage needs **evidence that the control works** (one attack per control, on a schedule): see the [agent-threat-gaps defence harness](../agent-threat-gaps/README.md) and the [red-team scorecard](../red-team-scorecard/README.md).
- It does not price anything. "Minimum next purchase" means the fewest new tools that close the most risk-weighted missing gaps, not the cheapest.
- One product's capabilities are simplified to control IDs. Real products cover a control partly (for example a DSPM that sees one cloud's storage only). Write that down as `scope`, or split the tool into two rows.

## Stretch goals

- Add a `last_tested` date per tool and treat a control not tested in 90 days as partial (see [agent-threat-gaps (e)](../agent-threat-gaps/README.md)).
- Add a cost field to `CANDIDATES` and change `next_buys` to maximise risk closed per unit of cost.
- Export the matrix to CSV for people who live in spreadsheets, as the [09 control matrix lab](../../../09-enterprise-architecture/05-multi-cloud-control-matrix-and-shared-responsibility.md#4-hands-on-lab) does.
