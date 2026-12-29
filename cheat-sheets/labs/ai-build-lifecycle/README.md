# Lab: Enterprise AI build lifecycle (which gates has this project really passed?)

> **Cheat sheet:** [08 How enterprises build AI](../../08-enterprise-ai-build-lifecycle.md). This lab turns its 18 gates, its phase rule and its three loops into a checker.
> **Builds on (linked, not rebuilt):** [governance lesson 06 lifecycle gates](../../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#21-lifecycle-governance-gates-from-idea-to-retirement) · [guardrails 09 roles](../../../guardrails/09-roles-raci-and-operating-model.md#1-role-cards) (the owner of each gate) · [ai-security-decision-tree](../ai-security-decision-tree/README.md) (which controls, how proven) · [ai-quality-monitoring](../../../06-ai-devsecops/ai-quality-monitoring/README.md#29-keeping-the-golden-eval-set-fresh) (where step 17's tests live)

**Time:** 30-45 minutes. **Tests:** 52 (39 test functions, some parametrised), all offline. Stdlib + `pytest` + `aisec_lab` only. Deterministic: the review date is always passed in.

All projects, teams and evidence references are **FAKE** (`FAKE-Kite`, `FAKE-Atlas`).

## Goal

The question behind every "we're in production" slide: **which gates has this project really passed, and what phase is it actually in?** `lifecycle.py` takes a project's evidence record and a review date and reports:

1. **Per phase** (Plan, Build, Prove, Run): which gates pass, which have no evidence, which fail their required field, which are stale.
2. **The first blocking gate**, in step order, and the phase it sits in: the phase the project has **earned**. A project that claims a later phase is **BLOCKED**. You cannot be "in Run" with gaps in Prove.
3. **Loop health, by date:** did every failed eval get a Build fix before the passing retest (10 → 07)? Did every live failure from monitoring become a test within 14 days, dated after it was seen (16 → 17 → 10)? Was the brief revised after the last business report (18 → 01)?

## The input

**A project** (`fixtures/projects/*.json`):

```json
{
  "id": "kite-hr-poc", "name": "FAKE-Kite HR helpdesk (PoC now serving staff)",
  "claimed_phase": "RUN",
  "evidence": {
    "LC-02": [{"ref": "FAKE council minutes: approved as a 4-week pilot, tier 2", "date": "2026-08-20", "decision": "approved"}],
    "LC-10": [
      {"ref": "FAKE eval run 1: grounding 0.71, threshold 0.90", "date": "2026-10-05", "result": "fail"},
      {"ref": "FAKE eval run 2: grounding 0.72, threshold lowered to 0.70", "date": "2026-10-07", "result": "pass"}
    ]
  },
  "live_failures": [
    {"id": "KITE-LF-1", "seen": "2026-11-03", "what": "quoted another employee's salary band"},
    {"id": "KITE-LF-3", "seen": "2026-12-20", "test": {"ref": "eval case hr-v2-014", "added": "2026-12-22"}}
  ]
}
```

| Field | Rule |
|---|---|
| `claimed_phase` | `PLAN`, `BUILD`, `PROVE` or `RUN`: where the team says it is |
| `evidence["LC-nn"]` | A list of records, each with a non-empty `ref` and a `date` (YYYY-MM-DD). The **latest** record dated on or before `today` decides the gate |
| Required fields | `LC-02` `decision: approved` · `LC-03` `pinned: true` · `LC-06`, `LC-10`, `LC-11`, `LC-12`, `LC-13` `result: pass` · `LC-14` `rollback_tested: true` (`must_have` in [lifecycle.json](lifecycle.json)) |
| Freshness | `LC-16` monitoring: 30 days or less. `LC-18` business report: 90 days or less (`fresh_days`) |
| `live_failures` | (The second entry above shows the shape once a test exists; it is not in the fixture.) Each has an `id` and the `seen` date. Once a test exists, `test` has its `ref` and the `added` date |

## The rules

| Rule | Result |
|---|---|
| No record dated on or before today | `missing` (future-dated records are ignored and named in the warnings) |
| Latest record lacks a required field value | `failing` |
| Latest record older than `fresh_days` | `stale` |
| First non-passing step, in order | **first blocking gate**; its phase is the **earned** phase |
| Claimed phase later than earned phase | verdict **BLOCKED** |
| No gate open | verdict **READY** |
| Otherwise | verdict **GATES_OPEN**, with the next gate |
| A failed eval run followed by a pass with no Build record (LC-05 to LC-09) dated between them | gate `LC-10` **failing**: was the eval or the threshold changed instead? |
| A live failure older than `LIVE_FAILURE_SLA_DAYS` (14) with no test, a test added more than 14 days later, or a test dated before the failure or after today | loop broken; gate `LC-17` **failing** even if it has a changelog record |
| `claimed_phase` is RUN and no live failures are recorded | warning: is monitoring looking? |

## Steps

1. **Run the demo** (below). In Part 2, read FAKE-Kite first: find the first blocking gate, then count how many gates in Build and Prove are open although the team says "Run".
2. **Predict, then check.** Before you look at the code: which gate blocks FAKE-Kite if you add a passing `LC-06` record? (Answer: `LC-08`, still in Build.) Add it to a copy of the fixture and run `lifecycle.py <path> --today 2026-12-29`.
3. **Judge FAKE-Atlas later.** Run `lifecycle.py atlas-claims-assistant --today 2027-02-15`. A project that was READY in December has a stale monitoring gate and an overdue live failure six weeks later.
4. **Fix FAKE-Kite on paper.** For each open gate, write the evidence artifact you would ask for (the cheat sheet's "Evidence" column) and the owner who signs it.
5. **Do the break-it exercises** below, then write the evidence record of a project you know (with FAKE names) and check it.

## Run

```text
.venv/Scripts/python cheat-sheets/labs/ai-build-lifecycle/demo.py
.venv/Scripts/python cheat-sheets/labs/ai-build-lifecycle/lifecycle.py kite-hr-poc --today 2026-12-29
.venv/Scripts/python cheat-sheets/labs/ai-build-lifecycle/lifecycle.py atlas-claims-assistant --today 2027-02-15 --json
.venv/Scripts/python -m pytest cheat-sheets/labs/ai-build-lifecycle -q -p no:cacheprovider
```

## Real demo output

```text
PART 1: the model is one box: 18 steps, 1 of them the model (LC-03)
  security-critical gates (14): LC-02, LC-03, LC-04, LC-05, LC-06, LC-07, LC-08, LC-09, LC-10, LC-12, LC-13, LC-15, LC-16, LC-17
  a typical PoC skips (9): LC-02, LC-04, LC-06, LC-08, LC-11, LC-12, LC-13, LC-15, LC-17

PART 2: which gates has each project really passed?

== FAKE-Kite HR helpdesk (PoC now serving staff) (kite-hr-poc) judged on 2026-12-29 ==
verdict: BLOCKED: claims RUN but the evidence stops at LC-06 Fetch only what the user may see (BUILD): missing
claimed phase: RUN | earned phase: BUILD
first blocking gate: LC-06 Fetch only what the user may see [missing] owner: AI/ML Engineer
    no evidence
  PLAN   complete  pass 4/4
  BUILD  open      pass 3/5 | missing LC-06, LC-08
  PROVE  open      pass 1/4 | missing LC-11, LC-12 | failing LC-10
  RUN    open      pass 4/5 | missing LC-17
loops:
  10->07 fix and retest: PROBLEM (1 failed eval run(s))
      2026-10-05 FAKE eval run 1: grounding 0.71, threshold 0.90: pass after fail with no recorded fix
  17->10 live failures to tests: PROBLEM (0 converted, 0 pending, 2 overdue, 0 invalid of 2)
      overdue: KITE-LF-1: seen 56 days ago, no test yet (limit 14)
      overdue: KITE-LF-2: seen 27 days ago, no test yet (limit 14)
  18->01 report to brief: open: brief not revised since the last report
warnings (2):
  - claims RUN with 5 open gates in earlier phases (BUILD, PROVE): LC-06, LC-08, LC-10, LC-11, LC-12
  - security-critical gates open: LC-06, LC-08, LC-10, LC-12, LC-17

== FAKE-Atlas claims assistant (production) (atlas-claims-assistant) judged on 2026-12-29 ==
verdict: READY: all 18 gates pass
claimed phase: RUN | earned phase: RUN
  PLAN   complete  pass 4/4
  BUILD  complete  pass 5/5
  PROVE  complete  pass 4/4
  RUN    complete  pass 5/5
loops:
  10->07 fix and retest: ok (1 failed eval run(s))
      2026-09-14 FAKE eval run 1: grounding 0.82, threshold 0.90: fixed and retested
  17->10 live failures to tests: ok (2 converted, 1 pending, 0 overdue, 0 invalid of 3)
      pending: ATLAS-LF-3: seen 6 days ago, test due within 8 days
  18->01 report to brief: closed
warnings (0):
  - none

FAKE-Kite: claims RUN, has earned BUILD; first blocking gate LC-06 (AI/ML Engineer); 2 live failures never became tests.
```

And FAKE-Atlas, six weeks later (`lifecycle.py atlas-claims-assistant --today 2027-02-15`):

```text
== FAKE-Atlas claims assistant (production) (atlas-claims-assistant) judged on 2027-02-15 ==
verdict: GATES_OPEN: in RUN; next gate LC-16 Monitoring: quality, speed, cost
claimed phase: RUN | earned phase: RUN
first blocking gate: LC-16 Monitoring: quality, speed, cost [stale] owner: SOC Analyst
    latest record is 55 days old, gate needs 30 or less
  PLAN   complete  pass 4/4
  BUILD  complete  pass 5/5
  PROVE  complete  pass 4/4
  RUN    open      pass 3/5 | failing LC-17 | stale LC-16
loops:
  10->07 fix and retest: ok (1 failed eval run(s))
      2026-09-14 FAKE eval run 1: grounding 0.82, threshold 0.90: fixed and retested
  17->10 live failures to tests: PROBLEM (2 converted, 0 pending, 1 overdue, 0 invalid of 3)
      overdue: ATLAS-LF-3: seen 54 days ago, no test yet (limit 14)
  18->01 report to brief: closed
warnings (1):
  - security-critical gates open: LC-16, LC-17
```

## Break it yourself (predict first)

| # | Change | What you should see | Test that guards it |
|---|---|---|---|
| 1 | In `assess`, make `first` look only at the steps of the claimed phase (`steps_in(claimed)` instead of `STEP_ORDER`) | FAKE-Kite's first blocking gate becomes `LC-17`, the verdict is no longer BLOCKED, and the Build and Prove gaps disappear from the headline | `test_cannot_be_in_run_with_prove_gaps` |
| 2 | Delete the block in `assess` that turns `LC-10` red when `fix_and_retest` finds an unexplained pass | The eval that passed after the threshold was lowered counts as a pass | `test_unexplained_pass_after_fail_turns_the_eval_gate_red` |
| 3 | Set `LIVE_FAILURE_SLA_DAYS = 60` | FAKE-Kite's two live failures become "pending" and the loop reports ok | `test_live_failure_sla_boundary` |
| 4 | In `live_failures_to_tests`, delete the `added < seen` check | A test dated before its failure was seen counts as converted: backdating works | `test_backdated_and_future_dates_are_invalid` |
| 5 | In `check_step`, use the first record instead of the latest (`usable[0]` for `usable[-1]`) | A guardrail that passed in September and failed last week still passes | `test_latest_record_decides_not_the_best_one` |
| 6 | In `lifecycle.json`, set `LC-16` `fresh_days` to `null` | FAKE-Atlas judged on 2027-02-15 is blocked at `LC-17` instead of `LC-16`: two-month-old monitoring counts as current | `test_production_fixture_judged_later_needs_fresh_monitoring_and_tests` |
| 7 | Rename a step in `lifecycle.json` without changing the cheat sheet | The sync test names the step | `test_cheat_sheet_lists_every_step_with_its_name_and_owner` |

Undo each change before the next (`git checkout -- <file>`).

## Files

| File | What it holds |
|---|---|
| `lifecycle.json` | 4 phases, 18 steps (what happens, tool examples, gate, evidence, if skipped, owner, security-critical, PoC often skips, required fields, freshness, repo links) and the 3 loops |
| `lifecycle.py` | `check_step`, `fix_and_retest`, `live_failures_to_tests`, `report_to_brief`, `assess`, `render`, `to_json`, `main` (CLI), `LIVE_FAILURE_SLA_DAYS` |
| `fixtures/projects/*.json` | FAKE-Kite (a PoC serving staff) and FAKE-Atlas (production-ready) |
| `demo.py` | Part 1 "the model is one box" summary, Part 2 both projects |
| `test_cs_ai_build_lifecycle.py` | 52 tests: catalog shape, owners from guardrails 09, every link and anchor, gate statuses and boundaries, phase blocking, both fixtures, the three loops with dates, input checks, determinism, CLI, demo, sheet in sync |

## What this lab does not do

- It trusts the label on each record. A real reviewer opens the eval report and checks it was run on this build and this eval-set version.
- It does not decide the risk tier or which guardrails the tier needs. Step 02 records the tier; use the [guardrail-selector](../../../guardrails/labs/guardrail-selector/) to work it out.
- It does not score control maturity. Use the [decision-tree scorecard](../ai-security-decision-tree/README.md) for "is this control enforced, monitored and tested?".
- Its windows (14, 30 and 90 days) are this repo's choice. Set them per tier.

## Interview questions

<details><summary><b>Why does the first blocking gate decide the phase, and not the latest gate with evidence?</b></summary>

Because later evidence does not make up for an earlier gap. A deployment record (14) proves the system is live; it does not prove the retriever filters by user (06). Judging by the furthest gate with evidence rewards teams for shipping first and proving later, which is exactly how a PoC ends up serving staff. The first blocking gate tells you what users are actually exposed to.
</details>

<details><summary><b>Why does the lab fail the eval gate when a pass follows a fail with no fix?</b></summary>

Because the only honest ways to go from fail to pass are a change to the system or a change to the test. A change to the system leaves a Build record (prompt version, retrieval config, tool scope). If there is none, the likely change is to the test: a lower threshold or removed cases. The lab cannot see which, so it asks the question by failing the gate. A real reviewer would diff the two eval runs.
</details>

<details><summary><b>Why check the dates on live-failure tests, not just that a test exists?</b></summary>

Dates show the loop is running. A test added months after the failure means the same failure could have happened again in between. A test dated before the failure was seen is not possible, so either the record is wrong or it was backdated to pass a review. Both are findings. The 14-day window turns "we learn from incidents" into something you can check.
</details>

<details><summary><b>How does this lab fit with the decision-tree scorecard?</b></summary>

They answer different questions. The decision tree asks, for each asset: which starter controls, and how proven are they (level 0 to 3)? This lab asks, for the delivery: which lifecycle gates have evidence, in which order, and is the feedback loop running? A project can pass every lifecycle gate with weak controls (the gate evidence exists, but the control is only level 2). Or it can have strong controls and still be blocked here because nobody signed the council decision. Run both before go-live.
</details>

## References

- [Cheat sheet 08](../../08-enterprise-ai-build-lifecycle.md) · [Cheat sheet 07](../../07-ai-security-decision-tree-by-asset.md) · [Governance lesson 06](../../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md) · [Guardrails 09](../../../guardrails/09-roles-raci-and-operating-model.md)
- NIST AI RMF 1.0: https://www.nist.gov/itl/ai-risk-management-framework · ISO/IEC 42001:2023: https://www.iso.org/standard/81230.html
