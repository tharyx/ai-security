# Lab: AI security decision tree (which branches, which starter controls, and how real are they?)

> **Cheat sheet:** [07 The AI security decision tree by asset](../../07-ai-security-decision-tree-by-asset.md). This lab turns its tree into a picker and its four proof levels into a scorecard.
> **Builds on (linked, not rebuilt):** [guardrails 07 risk tiers](../../../guardrails/07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set) (how strong each control must be) · [ai-controls-coverage](../ai-controls-coverage/README.md) (do we own a tool for it?) · [agent-threat-gaps (e)](../agent-threat-gaps/README.md) (where dated test records come from) · [07 agent controls and audit evidence](../../../07-ai-governance/08-agent-controls-and-audit-evidence.md#25-evidence-quality-what-makes-an-auditor-say-yes) (what makes evidence good)

**Time:** 30-45 minutes. **Tests:** 55 (37 test functions, some parametrised), all offline. Stdlib + `pytest` + `aisec_lab` only. Deterministic: the review date is always passed in.

All systems, teams and evidence references are **FAKE** (`FAKE-Orbit`, `FAKE-Quill`, `FAKE-Harbor`, `FAKE-Ledger`).

## Goal

Two questions a security architect gets in every design review:

1. **"Where do we start?"** Describe the system with the assets it touches and eight yes/no flags. `tree.py` returns the branches that fire, **why** each fired (including the two implications people forget), the starter controls with duplicates removed, a reading list of repo pages, and warnings where the description and the flags disagree.
2. **"How mature is our design, really?"** `scorecard.py` scores each applicable control 0-3 **only as far as the evidence supports**, caps unproven claims at level 1, ignores records older than 90 days, and prints a weakest-first gap list with the next step for each control.

## The input

**A system** (`fixtures/systems/*.json`):

```json
{
  "id": "orbit-hr-rag-bot", "name": "FAKE-Orbit HR RAG bot",
  "assets": ["DATA", "MODELS", "AGENTS", "USERS"],
  "flags": {"staff_prompts": true, "rag": true, "vendor_model": true,
            "agent_reads": true, "human_users": true}
}
```

| Flag | Asset | Case | Set it when |
|---|---|---|---|
| `staff_prompts` | DATA | Staff paste it into prompts | People type or paste company data into prompts or uploads |
| `rag` | DATA | The AI searches your documents | It retrieves from your documents or a vector index |
| `vendor_model` | MODELS | A vendor hosts it | The model runs on a vendor's service |
| `self_hosted` | MODELS | You host or fine-tune it | You load model files or train on your own data |
| `agent_reads` | AGENTS | It only reads | It reads content it did not write (pages, mail, tickets, tool results) |
| `agent_acts` | AGENTS | It takes actions | It can write, send, pay, delete or run code |
| `human_users` | USERS | A person | People sign in to use it |
| `machine_identities` | USERS | An agent or app | A service calls it, or it calls tools, with its own credentials |

Implications: `agent_acts` → `agent_reads`; `agent_reads` or `agent_acts` → `machine_identities`. Unset flags are false.

**A design** (`fixtures/designs/*.json`): one claim per control, with evidence.

```json
"DT-DATA-04": {"claimed_level": 3, "evidence": [
  {"kind": "doc", "ref": "design/retrieval-acl.md"},
  {"kind": "test_output", "ref": "ci: cross-user retrieval test output"},
  {"kind": "monitoring", "ref": "acl-drift job report", "date": "2026-06-15"},
  {"kind": "test_record", "ref": "pentest: cross-user leak retest", "date": "2026-06-15", "result": "pass"}
]}
```

| Evidence kind | Supports | Notes |
|---|---|---|
| `doc` | level 1 | A standard, policy, design note, runbook |
| `config`, `policy_as_code`, `test_output` | level 2 | An enforcement artifact |
| `monitoring` | level 3 (with a test record) | Needs a `date` within 90 days of `today`, not in the future |
| `test_record` | level 3 (with monitoring) | Needs a `date` as above **and** `"result": "pass"` |

## The scoring rules

| Rule | Why |
|---|---|
| Proven level = the highest level the evidence supports, **never above the claim** | The team scores itself; review only lowers the score |
| No evidence at all → capped at 1, noted "taken on trust" | A claim is at most a statement that something is written down |
| Level 2 needs an enforcement artifact; a document does not count | "The policy says we block it" is not "it is blocked" |
| Level 3 needs level 2 **and** a fresh monitoring record **and** a fresh passing test record | Monitored without enforcement watches the leak; enforced without a test is a hope |
| Fresh = 0-90 days before `today`; future-dated records are ignored | The review date is injected, so the same pack gives the same score |
| Only the controls the tree says apply are scored; other claims are listed as "not applicable" | A vendor chatbot neither gains nor loses points for "signed models" |
| Percent = sum of proven levels / (3 × applicable controls), half rounded up | Per asset and overall |
| Gaps: every applicable control below 3, sorted by proven level, then asset order, then ID | Fix the weakest first |

## The fixtures

| Fixture | Story | What it teaches |
|---|---|---|
| `systems/orbit-hr-rag-bot.json` | HR RAG bot, vendor model | Six of eight branches; USERS/agent fires by implication |
| `systems/quill-coding-agent.json` | Coding agent that opens pull requests | "It acts" implies "it reads": injection controls apply |
| `systems/harbor-vendor-chatbot.json` | "Just a vendor chatbot", described with MODELS and USERS only | The DATA branch fires anyway; the picker warns |
| `systems/ledger-fraud-model.json` | Fine-tuned open-weight fraud model called by a service | No person signs in, but the service is an identity; training data is covered by dataset checks |
| `designs/orbit-hr-self-assessed.json` | The Orbit team ticked **level 3 for all 24** | Claimed 100%, proven 50%: stale records, a failed eval, a future-dated test, documents only |
| `designs/quill-agent-design.json` | A mostly honest quarterly review | Claims close to the evidence; one stale escape test; one claim for a control that does not apply |

## Steps

1. **Run the demo** (below). Read Part 1 first: for each system, count the branches, then find the reasons that start with `implied by`.
2. **Predict, then check.** Before you look, write down the branches for "a customer-service agent that reads tickets and issues refunds, on a vendor model". Then build it with `tree.pick({...})`.
3. **Read the Orbit scorecard.** Which three controls are really level 3? For each level-1 control, what single artifact would raise it to 2?
4. **Change the review date.** Run `scorecard.py orbit-hr-self-assessed --today 2027-04-30`. The level-3 controls fall to 2 because their records are older than 90 days. This is why level 3 is a habit, not a state.
5. **Do the break-it exercises** below, then score a design of your own (a past employer's system, with FAKE names).

## Run

```text
.venv/Scripts/python cheat-sheets/labs/ai-security-decision-tree/demo.py
.venv/Scripts/python cheat-sheets/labs/ai-security-decision-tree/tree.py quill-coding-agent --links
.venv/Scripts/python cheat-sheets/labs/ai-security-decision-tree/scorecard.py orbit-hr-self-assessed --today 2026-12-29 --json
.venv/Scripts/python -m pytest cheat-sheets/labs/ai-security-decision-tree -q -p no:cacheprovider
```

## Real demo output

```text
PART 1: which branches does each system hit?

== FAKE-Orbit HR RAG bot (orbit-hr-rag-bot) ==
branches hit: 6 of 8
  DATA   staff_prompts      Staff paste it into prompts -> Sensitive data disclosure
      why: staff_prompts=true: people type or paste company data into prompts or uploads
      start with: DT-DATA-01 Data redaction before sending, DT-DATA-02 Approved AI tools, DT-DATA-03 Retention limits
  DATA   rag                The AI searches your documents -> Vector and retrieval weaknesses
      why: rag=true: the AI retrieves from your documents or a vector index
      start with: DT-DATA-04 Permission check, DT-DATA-05 Source vetting, DT-DATA-06 Vector encryption
  MODELS vendor_model       A vendor hosts it -> AI supply chain
      why: vendor_model=true: the model runs on a vendor's service, under their versions and terms
      start with: DT-MODEL-01 Vendor review, DT-MODEL-02 Version pinning, DT-MODEL-03 Two-way filters
  AGENTS agent_reads        It only reads -> Prompt injection
      why: agent_reads=true: the AI reads content it did not write (pages, mail, tickets, tool results)
      start with: DT-AGENT-01 Injection testing, DT-AGENT-02 Read-only tools, DT-AGENT-03 Outbound limits
  USERS  human_users        A person -> Account misuse and shadow AI
      why: human_users=true: people sign in to use it
      start with: DT-USER-01 SSO and MFA, DT-USER-02 Role-based access, DT-USER-03 Shadow AI scans
  USERS  machine_identities An agent or app -> Identity and privilege abuse
      why: implied by agent_reads: an agent calls tools with its own credentials, so it is a machine identity
      start with: DT-USER-04 Unique agent ID, DT-USER-05 Short-lived tokens, DT-USER-06 Activity logs
starter controls: 18 (deduplicated) | reading list: 44 links on 31 pages
warnings (0):
  - none

== FAKE-Quill coding agent (quill-coding-agent) ==
branches hit: 6 of 8
  DATA   staff_prompts      Staff paste it into prompts -> Sensitive data disclosure
      why: staff_prompts=true: people type or paste company data into prompts or uploads
      start with: DT-DATA-01 Data redaction before sending, DT-DATA-02 Approved AI tools, DT-DATA-03 Retention limits
  MODELS vendor_model       A vendor hosts it -> AI supply chain
      why: vendor_model=true: the model runs on a vendor's service, under their versions and terms
      start with: DT-MODEL-01 Vendor review, DT-MODEL-02 Version pinning, DT-MODEL-03 Two-way filters
  AGENTS agent_reads        It only reads -> Prompt injection
      why: implied by agent_acts: an agent that acts also reads tool results and documents; injected text there is how it gets steered
      start with: DT-AGENT-01 Injection testing, DT-AGENT-02 Read-only tools, DT-AGENT-03 Outbound limits
  AGENTS agent_acts         It takes actions -> Excessive agency
      why: agent_acts=true: the AI can change things: write, send, pay, delete, run code
      start with: DT-AGENT-04 Human approval for risky steps, DT-AGENT-05 Sandboxing, DT-AGENT-06 Kill switch
  USERS  human_users        A person -> Account misuse and shadow AI
      why: human_users=true: people sign in to use it
      start with: DT-USER-01 SSO and MFA, DT-USER-02 Role-based access, DT-USER-03 Shadow AI scans
  USERS  machine_identities An agent or app -> Identity and privilege abuse
      why: implied by agent_reads: an agent calls tools with its own credentials, so it is a machine identity
      why: implied by agent_acts: an agent calls tools with its own credentials, so it is a machine identity
      start with: DT-USER-04 Unique agent ID, DT-USER-05 Short-lived tokens, DT-USER-06 Activity logs
starter controls: 18 (deduplicated) | reading list: 43 links on 26 pages
warnings (0):
  - none

== FAKE-Harbor vendor chatbot (harbor-vendor-chatbot) ==
branches hit: 3 of 8
  DATA   staff_prompts      Staff paste it into prompts -> Sensitive data disclosure
      why: staff_prompts=true: people type or paste company data into prompts or uploads
      start with: DT-DATA-01 Data redaction before sending, DT-DATA-02 Approved AI tools, DT-DATA-03 Retention limits
  MODELS vendor_model       A vendor hosts it -> AI supply chain
      why: vendor_model=true: the model runs on a vendor's service, under their versions and terms
      start with: DT-MODEL-01 Vendor review, DT-MODEL-02 Version pinning, DT-MODEL-03 Two-way filters
  USERS  human_users        A person -> Account misuse and shadow AI
      why: human_users=true: people sign in to use it
      start with: DT-USER-01 SSO and MFA, DT-USER-02 Role-based access, DT-USER-03 Shadow AI scans
starter controls: 9 (deduplicated) | reading list: 21 links on 14 pages
warnings (1):
  - DATA not in assets, but staff_prompts fired: add DATA to the description

== FAKE-Ledger fine-tuned fraud model (ledger-fraud-model) ==
branches hit: 2 of 8
  MODELS self_hosted        You host or fine-tune it -> Data and model poisoning
      why: self_hosted=true: you load, host or fine-tune model files and training data yourself
      start with: DT-MODEL-04 Signed models, DT-MODEL-05 Dataset checks, DT-MODEL-06 Locked weights
  USERS  machine_identities An agent or app -> Identity and privilege abuse
      why: machine_identities=true: an agent, app or service calls it, or it calls tools, with its own credentials
      start with: DT-USER-04 Unique agent ID, DT-USER-05 Short-lived tokens, DT-USER-06 Activity logs
starter controls: 6 (deduplicated) | reading list: 15 links on 12 pages
warnings (1):
  - DATA declared but no case fired: answer 'How could it leak?' (staff_prompts or rag); if the data only feeds training, the MODELS dataset checks cover it

PART 2: how mature is our design, with proof?

== Scorecard: FAKE-Orbit HR RAG bot | design orbit-hr-self-assessed | today 2026-12-29 ==
applicable controls: 18 of 24 (branches: DATA/staff_prompts, DATA/rag, MODELS/vendor_model, AGENTS/agent_reads, USERS/human_users, USERS/machine_identities)
overall: claimed 100% -> proven 50% | proven levels 0/1/2/3: 0/12/3/3
per asset:            claimed  proven
  DATA      6 controls  100%    50%
  MODELS    3 controls  100%    67%
  AGENTS    3 controls  100%    44%
  USERS     6 controls  100%    44%
controls:              claimed proven
  DT-DATA-01  Data redaction before sending   3   3
  DT-DATA-02  Approved AI tools               3   1  claimed, not proven
  DT-DATA-03  Retention limits                3   1  claimed, not proven
  DT-DATA-04  Permission check                3   2  claimed, not proven
  DT-DATA-05  Source vetting                  3   1  claimed, not proven
  DT-DATA-06  Vector encryption               3   1  claimed, not proven
  DT-MODEL-01 Vendor review                   3   1  claimed, not proven
  DT-MODEL-02 Version pinning                 3   2  claimed, not proven
  DT-MODEL-03 Two-way filters                 3   3
  DT-AGENT-01 Injection testing               3   1  claimed, not proven
  DT-AGENT-02 Read-only tools                 3   2  claimed, not proven
  DT-AGENT-03 Outbound limits                 3   1  claimed, not proven
  DT-USER-01  SSO and MFA                     3   3
  DT-USER-02  Role-based access               3   1  claimed, not proven
  DT-USER-03  Shadow AI scans                 3   1  claimed, not proven
  DT-USER-04  Unique agent ID                 3   1  claimed, not proven
  DT-USER-05  Short-lived tokens              3   1  claimed, not proven
  DT-USER-06  Activity logs                   3   1  claimed, not proven
claimed, not proven (15):
  DT-DATA-02 claimed 3, proven 1: level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-DATA-03 claimed 3, proven 1: level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-DATA-04 claimed 3, proven 2: level 3 claimed but no monitoring record from the last 90 days; level 3 claimed but no passing test record from the last 90 days; monitoring acl-drift job report is stale: 197 days old (limit 90); test_record pentest: cross-user leak retest is stale: 197 days old (limit 90)
  DT-DATA-05 claimed 3, proven 1: level 1 taken on trust: no written document attached; level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-DATA-06 claimed 3, proven 1: level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-MODEL-01 claimed 3, proven 1: level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-MODEL-02 claimed 3, proven 2: level 3 claimed but no passing test record from the last 90 days; test_record ci: eval suite on the pinned version result is 'fail', not 'pass'
  DT-AGENT-01 claimed 3, proven 1: level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-AGENT-02 claimed 3, proven 2: level 3 claimed but no passing test record from the last 90 days; test_record ci: write call denied test is dated 2027-01-15 (after today): ignored
  DT-AGENT-03 claimed 3, proven 1: level 1 taken on trust: no written document attached; level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-USER-02 claimed 3, proven 1: level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-USER-03 claimed 3, proven 1: level 1 taken on trust: no written document attached; level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-USER-04 claimed 3, proven 1: level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-USER-05 claimed 3, proven 1: level 1 taken on trust: no written document attached; level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
  DT-USER-06 claimed 3, proven 1: level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)
gaps, weakest first (15):
   1. L1 DT-DATA-02 Approved AI tools
        next: enforce it and keep the artifact: A proxy, CASB or SSE rule export showing unapproved AI domains redirected or blocked, and the approved tool behind SSO.
   2. L1 DT-DATA-03 Retention limits
        next: enforce it and keep the artifact: Lifecycle or TTL config on the trace store, and the vendor admin setting or contract clause showing its retention period.
   3. L1 DT-DATA-05 Source vetting
        next: enforce it and keep the artifact: Ingestion pipeline config that rejects unapproved sources, and a scan report that quarantined a seeded hidden-text file.
   4. L1 DT-DATA-06 Vector encryption
        next: enforce it and keep the artifact: Encryption-at-rest setting with your own key, and store RBAC showing that only the ingestion identity can write.
   5. L1 DT-MODEL-01 Vendor review
        next: enforce it and keep the artifact: Signed contract or DPA clauses, and the procurement gate that blocks onboarding without the assessment.
   6. L1 DT-AGENT-01 Injection testing
        next: enforce it and keep the artifact: An injection regression pack in CI whose pass/fail output gates the release.
   7. L1 DT-AGENT-03 Outbound limits
        next: enforce it and keep the artifact: Egress proxy or firewall config in block mode and output rendering that drops untrusted links, plus a test where an exfiltration URL is blocked.
   8. L1 DT-USER-02 Role-based access
        next: enforce it and keep the artifact: Role and group assignments exported from the identity provider or app, and a test that a basic role cannot open admin pages or another team's data.
   9. L1 DT-USER-03 Shadow AI scans
        next: enforce it and keep the artifact: The scan running on a schedule, with its output feeding the AI register.
  10. L1 DT-USER-04 Unique agent ID
        next: enforce it and keep the artifact: An identity or IAM export showing one identity per agent with its own scopes and no shared secrets.
  11. L1 DT-USER-05 Short-lived tokens
        next: enforce it and keep the artifact: Token issuer config showing lifetime and scopes, and a test that an expired token is refused.
  12. L1 DT-USER-06 Activity logs
        next: enforce it and keep the artifact: Log pipeline config forwarding agent traces to the SIEM with tamper evidence (hash chain or write-once storage).
  13. L2 DT-DATA-04 Permission check
        next: re-run the record that did not count, then keep it fresh: An ACL drift check against the source system, and a dated cross-user leak test passing.
  14. L2 DT-MODEL-02 Version pinning
        next: re-run the record that did not count, then keep it fresh: A dated eval run on the version in production, and an alert on the vendor's deprecation notices.
  15. L2 DT-AGENT-02 Read-only tools
        next: re-run the record that did not count, then keep it fresh: An alert on any write attempt by the agent's identity, and a dated permission review.
not applicable to this system (claims ignored): DT-AGENT-04, DT-AGENT-05, DT-AGENT-06, DT-MODEL-04, DT-MODEL-05, DT-MODEL-06

== Scorecard: FAKE-Quill coding agent | design quill-agent-design | today 2026-12-29 ==
applicable controls: 18 of 24 (branches: DATA/staff_prompts, MODELS/vendor_model, AGENTS/agent_reads, AGENTS/agent_acts, USERS/human_users, USERS/machine_identities)
overall: claimed 56% -> proven 54% | proven levels 0/1/2/3: 2/5/9/2
per asset:            claimed  proven
  DATA      3 controls   56%    56%
  MODELS    3 controls   67%    67%
  AGENTS    6 controls   61%    56%
  USERS     6 controls   44%    44%
controls:              claimed proven
  DT-DATA-01  Data redaction before sending   2   2
  DT-DATA-02  Approved AI tools               2   2
  DT-DATA-03  Retention limits                1   1
  DT-MODEL-01 Vendor review                   2   2
  DT-MODEL-02 Version pinning                 3   3
  DT-MODEL-03 Two-way filters                 1   1
  DT-AGENT-01 Injection testing               3   3
  DT-AGENT-02 Read-only tools                 0   0
  DT-AGENT-03 Outbound limits                 2   2
  DT-AGENT-04 Human approval for risky steps  2   2
  DT-AGENT-05 Sandboxing                      3   2  claimed, not proven
  DT-AGENT-06 Kill switch                     1   1
  DT-USER-01  SSO and MFA                     2   2
  DT-USER-02  Role-based access               1   1
  DT-USER-03  Shadow AI scans                 0   0
  DT-USER-04  Unique agent ID                 2   2
  DT-USER-05  Short-lived tokens              2   2
  DT-USER-06  Activity logs                   1   1
claimed, not proven (1):
  DT-AGENT-05 claimed 3, proven 2: level 3 claimed but no passing test record from the last 90 days; test_record sandbox escape test is stale: 150 days old (limit 90)
gaps, weakest first (16):
   1. L0 DT-AGENT-02 Read-only tools
        next: write it down: A tool list per agent with the exact permission each tool needs.
   2. L0 DT-USER-03 Shadow AI scans
        next: write it down: A discovery procedure: sources, frequency, owner.
   3. L1 DT-DATA-03 Retention limits
        next: enforce it and keep the artifact: Lifecycle or TTL config on the trace store, and the vendor admin setting or contract clause showing its retention period.
   4. L1 DT-MODEL-03 Two-way filters
        next: enforce it and keep the artifact: Gateway config with input and output checks in block mode, and a test run where attack and leak cases are blocked.
   5. L1 DT-AGENT-06 Kill switch
        next: enforce it and keep the artifact: The switch lives in a control plane the agent cannot write to, with a test log of it stopping the agent.
   6. L1 DT-USER-02 Role-based access
        next: enforce it and keep the artifact: Role and group assignments exported from the identity provider or app, and a test that a basic role cannot open admin pages or another team's data.
   7. L1 DT-USER-06 Activity logs
        next: enforce it and keep the artifact: Log pipeline config forwarding agent traces to the SIEM with tamper evidence (hash chain or write-once storage).
   8. L2 DT-DATA-01 Data redaction before sending
        next: monitor and test it, dated within 90 days: A dashboard or alert on redaction hits and redactor errors, and a dated test of seeded FAKE records passing.
   9. L2 DT-DATA-02 Approved AI tools
        next: monitor and test it, dated within 90 days: A weekly report of blocked and redirected attempts, and a dated test that an unapproved AI site is redirected.
  10. L2 DT-MODEL-01 Vendor review
        next: monitor and test it, dated within 90 days: A dated re-review after renewal or a major vendor change, and a tracked list of vendor notices.
  11. L2 DT-AGENT-03 Outbound limits
        next: monitor and test it, dated within 90 days: An alert on blocked egress, and a dated exfiltration test passing.
  12. L2 DT-AGENT-04 Human approval for risky steps
        next: monitor and test it, dated within 90 days: An approval log with the approval rate tracked (rubber-stamping), and a dated bypass test.
  13. L2 DT-AGENT-05 Sandboxing
        next: re-run the record that did not count, then keep it fresh: Alerts on sandbox policy violations, and a dated escape test passing.
  14. L2 DT-USER-01 SSO and MFA
        next: monitor and test it, dated within 90 days: Sign-in alerts (MFA failures, impossible travel), and a dated leaver test.
  15. L2 DT-USER-04 Unique agent ID
        next: monitor and test it, dated within 90 days: A dated identity review with no orphaned or shared identities.
  16. L2 DT-USER-05 Short-lived tokens
        next: monitor and test it, dated within 90 days: A dated clean scan for long-lived keys in config and repos, and an alert on use of expired tokens.
not applicable to this system (claims ignored): DT-DATA-04

FAKE-Orbit: the team said 100%, the evidence proves 50%; 15 of 18 controls are claimed, not proven.
```

## Break it yourself (predict first)

| # | Change | What you should see | Test that guards it |
|---|---|---|---|
| 1 | In `IMPLICATIONS` (`tree.py`), delete the `agent_acts → agent_reads` line | FAKE-Quill loses the three injection controls; an acting agent that "doesn't read" is a common blind spot | `test_agent_acts_implies_reads_and_machine_identity` |
| 2 | In `score_control`, change `if mon_ok and test_ok` to `if mon_ok or test_ok` | Monitoring alone reaches level 3; Orbit's score goes up without new proof | `test_level_3_needs_fresh_monitoring_and_a_fresh_passing_test` |
| 3 | Set `FRESH_DAYS = 365` | The June records count again; Permission check becomes level 3 | `test_staleness_boundary_is_90_days` |
| 4 | Change `proven = min(claimed, evidence_level)` to `proven = evidence_level` | Unclaimed controls get level 1 "for free" and evidence raises claims | `test_evidence_never_raises_a_score_above_the_claim` |
| 5 | Score every control, not only the applicable ones (replace `applicable` with `list(tree.CONTROLS)`) | Orbit gets 24 controls, the ignored level-3 documents now count as level 1, and a vendor chatbot would lose points for not signing model files it never loads | `test_only_applicable_controls_are_scored_and_others_are_ignored` |
| 6 | Add a `repo_links` entry with a misspelt anchor to `controls.json` | The link test names the control and the missing anchor | `test_every_repo_link_resolves_to_an_existing_file_and_anchor` |

Undo each change before the next (`git checkout -- <file>`).

## Files

| File | What it holds |
|---|---|
| `controls.json` | The 4 assets, 8 cases and 24 controls: description, failure prevented, evidence examples per level, common fake, OWASP / ASI / NIST mapping, repo links |
| `tree.py` | `pick`, `render`, `to_json`, `load_system`, `IMPLICATIONS`, `WHY` |
| `scorecard.py` | `score_control`, `score`, `render`, `to_json`, `main` (CLI), `FRESH_DAYS` |
| `fixtures/systems/*.json`, `fixtures/designs/*.json` | Four FAKE systems, two FAKE designs |
| `demo.py` | Part 1 picker for all four systems, Part 2 scorecards for both designs |
| `test_cs_ai_security_decision_tree.py` | 55 tests (37 functions, some parametrised): catalog shape, every link and anchor, branch firing and implications, dedupe, warnings, evidence capping, staleness, applicability, gap order, determinism, CLI, demo, sheet in sync |

## What this lab does not do

- It trusts the label on each evidence item. A real reviewer opens the config export and checks it is current, complete and for the right environment.
- It does not set the risk tier. Use the [guardrail-selector](../../../guardrails/labs/guardrail-selector/) for that, and combine the two lists.
- The 24 controls are starter controls. They are not a full control set, and the tree has no branch for improper output handling, cost abuse or multi-agent trust (see the cheat sheet's corrections).

## Interview questions

<details><summary><b>Why does the scorecard cap unproven claims at level 1 instead of 0?</b></summary>

Because "we have decided to do this" is real information: there is an intent and probably an owner. It is not proof of enforcement. Capping at 1 keeps the claim visible as "claimed, not proven" and turns it into a concrete request ("send the config export"), instead of telling a team it has nothing.
</details>

<details><summary><b>Why must level 3 have both a monitoring record and a test record?</b></summary>

They catch different failures. Monitoring shows the control is running and noisy in the right way today; a test shows it still blocks the attack it was built for. An egress allowlist in log mode passes monitoring (logs flow) and fails the test (nothing is blocked). A control tested once and never watched can break silently the week after.
</details>

<details><summary><b>Why inject the review date instead of using today's date?</b></summary>

So the report is reproducible. An auditor, a reviewer and a CI job must get the same score from the same evidence pack. It also lets you ask "what will this look like at the next audit?" by passing a future date, which is how you plan re-tests.
</details>

<details><summary><b>How would you use this with the coverage lab?</b></summary>

Coverage answers "do we own a tool for this control, rolled out to this app, in block mode?". This scorecard answers "is the practice in place for this design, with recent proof?". Run coverage per company and the scorecard per system. A control can be covered and still score 1 (the tool is there, nobody tested it), or score 2 without any purchased tool (a config rule you wrote).
</details>

## References

- [Cheat sheet 07](../../07-ai-security-decision-tree-by-asset.md) · [Guardrails 07](../../../guardrails/07-which-guardrail-when.md) · [Sheet 05](../../05-enterprise-ai-controls-ecosystem.md) · [Agent controls and audit evidence](../../../07-ai-governance/08-agent-controls-and-audit-evidence.md)
- OWASP Top 10 for LLM Applications 2025 and for Agentic Applications: https://genai.owasp.org/ · NIST AI RMF 1.0: https://www.nist.gov/itl/ai-risk-management-framework
