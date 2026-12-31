# Lab: guardrail budget (twelve controls, a risk target, three budgets) + fallback parity

> **Handbook:** [07 §5.1 Every control has a price](../../07-which-guardrail-when.md#51-every-control-has-a-price-twelve-enterprise-controls) (the table this lab turns into numbers) · [07 §5.2 Fallback paths](../../07-which-guardrail-when.md#52-fallback-paths-the-backup-route-needs-the-same-guardrails) · [07 §5.3 Citations as a control](../../07-which-guardrail-when.md#53-citations-as-a-control-claim-to-source-checking) · [09 §8.1 The request pipeline and its owners](../../09-roles-raci-and-operating-model.md#81-the-eight-stage-request-pipeline-owners-and-logs) · Other labs: [guardrail-selector](../guardrail-selector/README.md), [guardrail-policy-engine](../guardrail-policy-engine/README.md), [guardrails-stack](../guardrails-stack/README.md)

**Time:** 45-60 minutes. **Tests:** 25, all offline. Stdlib + `aisec_lab` only. Every workload, price, model name, region and number is **fake and illustrative**: the point is the method, not the values.

## Goal

1. Describe a workload: requests and actions per month, which risks matter how much (exposure 0-10), what it has (RAG, tools), what is mandatory, and three budgets: added latency, monthly cost, false-block rate.
2. Price the **twelve enterprise controls** (grounding, citations, PII redaction, access control, audit logs, offline evals, red teaming, human approval, rate limits, model cards, fallback paths, kill switch) in money, latency, false blocks and staff hours.
3. Pick the **cheapest set** that meets the risk target inside every budget. Show what each chosen control buys (drop one), why each other control is out (add one), and the **cost-vs-risk frontier**.
4. When no set meets the target, say **which constraint binds**, and show that the fix is often to cut exposure (smaller refund cap, templated replies) rather than to buy more guardrails.
5. Check every **fallback route** against its primary: same guardrails, same or stronger modes, data stays where it may be, the fallback model passed the same evals, it was tested recently, and the chain ends in a **safe answer**.

## Concept

**DBA analogy.** This is capacity planning plus a Data Guard readiness check. You never turned on every audit option, every index and every trigger "because security": each one costs I/O, CPU and DBA hours, so you sized them against the SLA. And a standby that has not had the same patches, the same audit policy and the same TDE keys as the primary is not a standby, it is a second, weaker database waiting for the day you fail over.

### The model (deliberately simple; `guardrail_budget.py`)

| Quantity | How it is computed |
|---|---|
| Residual risk | For each risk: `exposure × Π(1 − reduction)` over the chosen controls that apply; then summed |
| Applies | A control applies only if the workload has what it needs (`needs`: grounding and citations need `rag`, human approval needs `tools`) |
| Monthly cost (INR) | `fixed + per_1k × requests/1000 + staff_hours × staff_hour_inr`; human approval adds `actions × minutes_per_action / 60` staff hours |
| Added latency | Sum of `latency_ms` of the **inline** controls (worst case: run in sequence). Offline controls (evals, red team, model cards) add none |
| False-block rate | `1 − Π(1 − false_block_rate)`: the chance a benign request is stopped by at least one control |
| Valid set | All `must_have` controls in, every `requires` satisfied (red teaming needs offline evals so findings become regression tests; the kill switch needs audit logs so you know when to pull it) |
| Choice | Exhaustive search (2^12 = 4,096 sets at most), cheapest first, then lowest risk, then fewest controls |

The six risks (`fixtures/controls.json`): `data_leak`, `wrong_answer`, `unsafe_action`, `abuse_cost`, `outage`, `unaccountable`.

### The parity checks (`check_fallback_parity`)

| Code | Severity | What it means |
|---|---|---|
| `FB-MISSING-GUARDRAIL` | critical for PII, access control, audit logs, output DLP; high otherwise | A guardrail the primary has is missing on the fallback |
| `FB-WEAKER-MODE` | high if a stop (block / redact / escalate) became a warning; medium otherwise | Same guardrail, weaker mode |
| `FB-RESIDENCY` | critical | The fallback accepts a data class in a region that class may not go to |
| `FB-NOT-EVALUATED` / `FB-EVAL-GAP` | high | The fallback model has no result on the app's eval suite, or is more than `eval_tolerance` below the primary |
| `FB-NEVER-TESTED` / `FB-STALE-TEST` | high / medium | No failover test on record, or older than `max_days_since_test` |
| `FB-EMERGENCY-NO-EXPIRY` | high | An "emergency" route with no expiry or approval record (the outage-weekend pattern from the [gateway lesson](../../../09-enterprise-architecture/06-secure-llm-ai-gateway.md)) |
| `FB-NO-SAFE-ANSWER` | high | The chain does not end in a static, degrade-to-safe answer |

## Steps

1. **Run the demo** (below). Read section 2: the IT FAQ bot needs two controls, the support assistant seven, and the refund agent cannot reach its target at all.
2. **Read one plan in full.** Run the CLI for the support assistant (command below). In "add one", grounding is out because it **breaks the false-block budget**, and the cheaper claim-to-source citation check does most of the job. Ask yourself whether 2 % false blocks from an LLM judge is a real measurement or a guess. Then go and measure it.
3. **Move a budget, then check the tool's answer.** In `support-reply-assistant.json` set `"false_block_rate": 0.04`. Grounding comes in and the plan gets *cheaper* (INR 87,400, residual 7.82): it now drops offline evals and model cards. On risk points that is a fair trade, but the model does not know that offline evals are also your only regression test when the provider changes the model version. That is a judgement the optimiser cannot make, so put `offline_evals` in `must_have` and re-run: you are back to the original seven controls. Then set `"monthly_inr": 60000`: the plan becomes infeasible and `monthly_inr` is named as the binding constraint.
4. **Cut exposure, not corners.** Section 4 of the demo lowers the refund agent's `unsafe_action` and `wrong_answer` exposure (a lower refund cap, refunds only to the original payment method, templated replies) and halves the human approvals. Now a plan meets the target. That is the honest answer to "we can't afford the guardrails": change the design.
5. **Break the parity.** In `fixtures/routes.json` delete `citations` from the support assistant's `secondary-region` fallback. Run with `--parity`: a new `high` finding, "citations (block) on the primary route is missing on this fallback". Change the region to `us-east` instead and you get two `critical` residency findings.
6. **Fix the refund agent's chain** as section 6 of the demo does: copy the primary's guardrails to `cheap-model`, re-run its evals, delete the public emergency route and end with a safe answer. Zero findings.

## Run

```text
.venv/Scripts/python guardrails/labs/guardrail-budget/demo.py
.venv/Scripts/python guardrails/labs/guardrail-budget/guardrail_budget.py guardrails/labs/guardrail-budget/fixtures/workloads/support-reply-assistant.json
.venv/Scripts/python guardrails/labs/guardrail-budget/guardrail_budget.py --parity
.venv/Scripts/python -m pytest guardrails/labs/guardrail-budget -q -p no:cacheprovider
```

The CLI exits 1 when a workload is not feasible or a parity finding is critical, so you can put it in CI.

## Real demo output

```text
== 1. Control catalog ==
12 controls, problems: 0

== 2. Pick the cheapest set that meets the target, per workload ==
internal-it-faq: feasible
  risk 8.0 -> 5.23 (target 6.0), INR 19,740/month, +42 ms, false blocks 1.00%
  controls: audit_logs, citations
support-reply-assistant: feasible
  risk 27.0 -> 7.99 (target 8.0), INR 121,600/month, +78 ms, false blocks 1.69%
  controls: access_control, audit_logs, citations, model_cards, offline_evals, pii_redaction, rate_limits
refund-agent: NOT feasible (risk_target (no combination reaches it even with one budget lifted))
  risk 41.0 -> 6.95 (target 6.0), INR 512,800/month, +338 ms, false blocks 2.69%
  controls: access_control, audit_logs, fallback_paths, grounding, human_approval, kill_switch, model_cards, offline_evals, pii_redaction, rate_limits, red_teaming

== 3. Why the support assistant uses citations, not an LLM grounding judge ==
  + grounding: costs INR 16,800, cuts risk 1.51, breaks false blocks
  false-block budget 3%; with grounding the set would block 3.66%

== 4. The refund agent cannot buy its way to the target: cut exposure instead ==
  unsafe_action 10 -> 5, wrong_answer 6 -> 3, human approvals 4,000 -> 2,000/month: feasible
  risk 5.71, INR 386,200/month, controls: access_control, audit_logs, citations, fallback_paths, human_approval, kill_switch, model_cards, offline_evals, pii_redaction, rate_limits, red_teaming

== 5. Fallback parity check ==
  14 findings: critical 7, high 6, medium 1
  [critical] refund-agent / cheap-model: FB-MISSING-GUARDRAIL: output_dlp (block) on the primary route is missing on this fallback
  [critical] refund-agent / public-api-emergency: FB-MISSING-GUARDRAIL: access_control (block) on the primary route is missing on this fallback
  [critical] refund-agent / public-api-emergency: FB-MISSING-GUARDRAIL: audit_logs (log) on the primary route is missing on this fallback
  [critical] refund-agent / public-api-emergency: FB-MISSING-GUARDRAIL: output_dlp (block) on the primary route is missing on this fallback
  [critical] refund-agent / public-api-emergency: FB-MISSING-GUARDRAIL: pii_redaction (redact) on the primary route is missing on this fallback
  [critical] refund-agent / public-api-emergency: FB-RESIDENCY: confidential data may go to us-east, allowed only in india-central, india-south
  [critical] refund-agent / public-api-emergency: FB-RESIDENCY: restricted data may go to us-east, allowed only in india-central, india-south
  [high    ] refund-agent / (chain): FB-NO-SAFE-ANSWER: the fallback chain does not end in a degrade-to-safe answer
  [high    ] refund-agent / cheap-model: FB-EVAL-GAP: eval pass rate 0.81 vs primary 0.95
  [high    ] refund-agent / cheap-model: FB-WEAKER-MODE: human_approval is warn here but escalate on the primary
  [high    ] refund-agent / public-api-emergency: FB-EMERGENCY-NO-EXPIRY: emergency route with no expiry date or approval record
  [high    ] refund-agent / public-api-emergency: FB-MISSING-GUARDRAIL: human_approval (escalate) on the primary route is missing on this fallback
  [high    ] refund-agent / public-api-emergency: FB-NOT-EVALUATED: model model-c-public has no result on the app's eval suite
  [medium  ] refund-agent / public-api-emergency: FB-STALE-TEST: last failover test 2026-05-01, more than 90 days ago

== 6. Fix the refund agent's fallback chain and re-check ==
  findings after the fix: 0
no parity findings
```

The CLI for one workload also prints the drop-one and add-one tables and the frontier. For the support assistant:

```text
  drop one (what comes back if you remove it):
    - access_control  saves INR  29,600  risk +2.52 
    - audit_logs      saves INR  17,800  risk +1.76   [must-have]
    - citations       saves INR   3,900  risk +1.8  
    - model_cards     saves INR   7,200  risk +0.6  
    - offline_evals   saves INR  49,200  risk +1.61 
    - pii_redaction   saves INR  10,700  risk +1.08 
    - rate_limits     saves INR   3,200  risk +3.06 
  add one (why it is not in the set):
    + grounding       costs INR  16,800  risk -1.51  breaks false blocks
    + red_teaming     costs INR  88,800  risk -0.21  not needed to meet the target
    + fallback_paths  costs INR  44,800  risk -1.29  not needed to meet the target
    + kill_switch     costs INR   5,400  risk -0.21  not needed to meet the target
```

## How to check the numbers (yours, a vendor's or an AI's)

A model like this is only as good as its inputs. When someone (a colleague, a vendor deck, or an AI assistant) hands you a "guardrail cost" table, check:

| Claim | How you check it |
|---|---|
| "Adds 30 ms" | Ask for the **p95**, not the average, measured on your traffic and region. Look at the gateway or APM trace: the span for the guardrail call, not the vendor's benchmark |
| "False-positive rate 0.5 %" | Ask which data set. Label 100-200 of your own blocked requests from shadow mode ([09 §5](../../09-roles-raci-and-operating-model.md#5-rollout-lifecycle-shadow--warn--block)) and count |
| "Cuts injection risk by 90 %" | Run your red-team set with the control on and off (see the [red-team scorecard](../../../cheat-sheets/labs/red-team-scorecard/README.md)). The reduction you measured is the number to use |
| "Costs INR X per month" | Rebuild it from the price page and your request volume, and add people: approvals, triage of false positives, red-team days |
| "We don't need control Y" | Look at the add-one row: is Y out because it breaks a budget, or because the target is too loose? A loose target is a risk acceptance and needs an approver ([09 §4](../../09-roles-raci-and-operating-model.md#4-exception-process)) |
| "The fallback is the same" | Diff the guardrail configuration of both routes, not the architecture diagram. Run `--parity` |

## What you learned

- Every control has a price in money, latency, false blocks and staff time. "Turn everything on" is not a design; it usually breaks a latency or false-block budget first, not the money budget.
- The cheapest control that does the job wins: a deterministic claim-to-source check can beat an LLM judge when latency and false blocks matter.
- Human approval is often the most expensive control, because people's minutes scale with volume. Reduce what needs approving (caps, deterministic rules) instead of dropping approval.
- When no combination reaches the target, the honest fix is to **lower exposure** (smaller blast radius, less data, structured outputs), or to have the right person accept the risk in writing.
- A fallback route is a second production system. It needs the **same guardrails**, the same evals, residency-safe placement, a recent test and, at the end of the chain, a static safe answer.

## Interview questions

<details><summary><b>Q1. The business says the guardrails make the assistant too slow. What do you do?</b></summary>
Measure first: p95 added latency per guardrail from traces, not vendor numbers. Then reorder (cheap deterministic checks first, so attacks stop early), run independent checks in parallel, and swap expensive checks for cheaper ones that do the same job: a claim-to-source citation check instead of an LLM grounding judge for simple answers, a small classifier instead of a guard LLM. Move what can move offline (evals, red teaming). If it is still too slow, lower exposure (fewer tools, less data) or get a written risk acceptance from the right approver. Never quietly remove a control.
</details>

<details><summary><b>Q2. What is fallback parity and why does it matter?</b></summary>
The backup model or route must enforce the same guardrails, in the same or stronger modes, keep data in allowed regions, and pass the same evals as the primary. Attackers and outages both push traffic to the fallback. If the fallback skips PII redaction or output DLP, an outage turns into a data leak. Test failover regularly, diff the guardrail configuration, and end the chain with a static safe answer so "everything is down" never means "send it to any model that answers".
</details>

<details><summary><b>Q3. How do you decide that a control is not worth it for a workload?</b></summary>
It does not apply (no tools, so no human approval), its risk is already low (exposure near zero), or a cheaper control already covers the same risk inside the budgets. The decision is written down with the numbers (cost, latency, false blocks, risk reduction), and reviewed when the workload changes, for example when a tool is added.
</details>

## Files

| File | What it is |
|---|---|
| `guardrail_budget.py` | The model, the selector, the frontier, drop-one / add-one, the parity checker and the CLI |
| `fixtures/controls.json` | The twelve controls with fake costs, latency, false-block rates, staff hours and risk reductions; each maps to rule IDs in [`rules/catalog.json`](../../rules/catalog.json) |
| `fixtures/workloads/*.json` | Three workloads: an internal IT FAQ bot (Tier 1), a support-reply assistant (Tier 2), a refund agent (Tier 3) |
| `fixtures/routes.json` | Primary and fallback routes for two apps, with residency rules |
| `demo.py` | The walk-through above |
| `test_gr_budget.py` | 25 tests |
