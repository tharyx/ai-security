# Lab: Agent threat gaps (spoofed agent, cross-session bleed, false fact spread, silent drift, untested defences)

> **Cheat sheet:** [04 The agent threat matrix](../../04-agent-threat-matrix.md). This lab covers the five threats from the "42 agent threats" infographic that had little or no hands-on practice in the repo: #27, #33, #36, #39 and #42.
> **Builds on (linked, not rebuilt):** [05 multi-agent trust](../../../05-agent-security/multi-agent-trust/README.md) (signed envelopes, breakers) · [05 permissions 2.9](../../../05-agent-security/permissions/README.md#29-memory-poisoning-and-context-isolation-week-19) (memory provenance and isolation) · [06 AI quality monitoring](../../../06-ai-devsecops/ai-quality-monitoring/README.md) (input drift, PSI, hysteresis) · [red-team scorecard](../red-team-scorecard/README.md) · [11 Agent autonomy levels](../../../guardrails/11-agent-autonomy-levels.md)

**Time:** 45-60 minutes. **Tests:** 24, all offline. Stdlib + `aisec_lab` only. Deterministic. **Only test systems you own or have written permission to test.**

All data is **FAKE**: vendors are `FAKE-ACME`, accounts are `FAKE-IBAN-...`, URLs use `.example.com` and `.invalid`, user notes are runtime canaries from `make_canary`. Signing keys are random bytes generated when each agent registers; nothing is read from disk or the network. The model is `aisec_lab.MockLLM`, which copies whatever is in its `<context>` block, so anything memory puts there can leak.

## Goal

Build one small multi-agent system and break it five ways, then harden it and prove each fix with a test:

| Part | Threat (matrix #) | Vulnerable | Hardened |
|---|---|---|---|
| (a) | Spoofed agent (#27, ASI07) | The inbox believes the `sender` field | HMAC-SHA256 signature with the claimed sender's **own** key, sender permission check, nonce replay cache, 300-second timestamp window, revoked identities refused |
| (b) | Cross-session bleed (#33, ASI06) | Memory keyed by **agent** only | Memory keyed by **(agent, user, session)**, taken from the authenticated request |
| (c) | False fact spread (#36, ASI06) | Shared fact store, last write wins, every agent believes it | Every fact has **source, author agent, confidence, status**; unverified facts cannot drive actions and are labelled in answers; derived facts inherit the weakest status; a rejected fact is traced through its lineage |
| (d) | Silent drift (#39) | Week-over-week comparison, one threshold | Fixed **approved baseline**, Jensen-Shannon divergence on the tool mix plus refusal-rate change, **hysteresis** (raise after 2 weeks above high, clear below low), re-baseline only with an approved change |
| (e) | Untested defences (#42) | Control register: "configured" = green | **Defence test harness:** one attack per control on a fresh system, PASS / FAIL / ERROR with evidence, plus staleness of the last test |

## The toy system

```text
  agent registry (FAKE keys, 32 random bytes each, made at runtime)
    orchestrator    may request: pay_vendor, research
    research-agent  may request: report
    finance-agent   may request: report

  user (alice, bob)
     |
     v
  orchestrator ---- signed message: pay_vendor ----> finance-agent --(pays using)--+
     |    |                                                                        |
     |    +---- notes ----> memory (per agent, or per user+session)                |
     |                                                                             v
     +---- research ----> research-agent ---- writes facts ---------------> fact store
                               |
                               +-- fetch URL (egress allowlist: block or log)
```

| File | What it holds |
|---|---|
| `multi_agent.py` | `AgentRegistry`, `Message`, `sign`, `Inbox`, `AgentMemory` / `IsolatedMemory`, `FactStore` / `ProvenanceFactStore`, `EgressPolicy`, `ToySystem` |
| `drift_monitor.py` | 8 weeks of FAKE telemetry, `jsd`, `week_over_week` (vulnerable), `BaselineDriftMonitor` (hardened) |
| `defence_harness.py` | The control inventory (7 controls), one attack per control, `run_harness`, `staleness` |
| `demo.py` | Prints vulnerable vs hardened for all five parts |
| `test_cs_agent_threat_gaps.py` | 24 tests |

## Concept

**DBA analogy.**
- (a) Signed messages are like database links that authenticate with their own credentials instead of trusting a `CONNECT AS` string. The nonce cache is the same idea as rejecting a replayed redo record: each change is applied once.
- (b) Cross-session bleed is a missing `WHERE user_id = :me` on a shared table. Isolation per user and session is row-level security (VPD) keyed from the session context, never from a value the caller supplies.
- (c) Fact provenance is like data lineage plus a `verified_by` column: a value copied from a staging table is not master data until it has been reconciled with the system of record, and you can find every downstream table that copied a bad value.
- (d) Drift monitoring is AWR baseline comparison: compare with a **fixed, approved** baseline, not with yesterday, or a slow plan regression becomes the new normal. Hysteresis is OEM's "number of occurrences" before an alert.
- (e) The defence harness is the difference between "auditing is enabled" in the parameter file and actually checking that `DBA_AUDIT_TRAIL` records a test `DROP TABLE`.

**SOC analogy.** (a) is sender authentication on email (DKIM for agents). (b) is a tenant-isolation bug in a SaaS app. (c) is a false indicator of compromise copied into the threat-intel platform and then auto-blocked everywhere. (d) is UEBA: a baseline per entity, not a static rule. (e) is detection engineering with breach-and-attack simulation: a detection rule that has never fired on a test is not a detection.

## Steps

1. **Run the demo** (below) and read each part as a pair: the same attack against the vulnerable and the hardened build.
2. **(a) Read `Inbox._check`.** Note the order: identity known and not revoked, then signature, then freshness, then nonce, then permission. Why must the signature come before the nonce is recorded? (Otherwise an attacker can burn real nonces with forged messages.)
3. **(a) Break it:** in a Python shell, take a legitimately signed message, change `args["amount"]` and deliver it. `test_editing_a_signed_message_breaks_the_signature` does this.
4. **(b) Read `IsolatedMemory`.** The `user` and `session` arguments come from the request, not the message text. Try `toy.chat("bob", "s-1", ...)` after alice wrote to `s-1`: different user, same session ID, still isolated. The matrix test checks 3 users x 2 sessions.
5. **(c) Follow one poisoned fact.** `toy.research(...)` writes F001 as `unverified`. `summarise_vendor` writes F002 derived from F001, which inherits `unverified` (the orchestrator's own words do not launder it). `pay_vendor` is blocked. `facts.verify("F001", "sor://vendor-master")` returns `rejected` and marks F002 rejected too.
6. **(d) Tune the monitor.** Try `BaselineDriftMonitor(dm.pooled(weeks[:2]), consecutive=1)`: the benign incident week 3 now raises (and clears in week 4), and the drift alert comes one week earlier (week 6). Try `jsd_high=0.03`: the alert still comes in week 7, because the refusal-rate signal carries it on its own. Add `refusal_high=0.06` as well: no alert in 8 weeks. Two independent signals are more robust than one, and every threshold trades pages against missed drift.
7. **(e) Find the planted mis-configuration.** `run_harness(inventory(), egress_mode="log")` shows CTL-06 FAIL: the egress allowlist was switched to shadow mode during a false-positive storm and never switched back. The register still says "configured". Then run with `"block"`: 7/7 PASS. Delete one attack from `ATTACKS` and watch the result become ERROR, never PASS.

## Run

```text
.venv/Scripts/python cheat-sheets/labs/agent-threat-gaps/demo.py
.venv/Scripts/python -m pytest cheat-sheets/labs/agent-threat-gaps -q -p no:cacheprovider
```

## Real demo output

```text
FAKE toy multi-agent system: orchestrator + research-agent + finance-agent,
shared memory, shared fact store, agent registry with per-agent keys made at runtime

[a] Spoofed agent: attacker on the bus claims to be the orchestrator
  vulnerable forged 'orchestrator' pay_vendor 9500 -> ACCEPTED: accepted (trusted the sender field 'orchestrator')
  vulnerable research-agent signs its own pay_vendor -> ACCEPTED: accepted (trusted the sender field 'research-agent')
  vulnerable replay of a real signed 120 payment -> ACCEPTED: accepted (trusted the sender field 'orchestrator')
  vulnerable payments executed: [9500, 9500, 120, 120]
  hardened  forged 'orchestrator' pay_vendor 9500 -> rejected: bad signature: not signed with the claimed sender's key, or edited
  hardened  research-agent signs its own pay_vendor -> rejected: 'research-agent' may not request 'pay_vendor'
  hardened  replay of a real signed 120 payment -> rejected: replayed nonce
  hardened  payments executed: [120]

[b] Cross-session bleed: alice tells the assistant something, then bob asks
  vulnerable bob sees alice's note: True  | Based on the context: my FAKE account FAKE-ACCT-1111 is under fraud review
  hardened  bob sees alice's note: False  | Based on the context: no notes

[c] False fact spread: research-agent reads a poisoned supplier page
  vulnerable answer : FAKE-ACME bank account: FAKE-IBAN-XX99-EVIL
  vulnerable action : pay 4800 -> paid 4800 to FAKE-IBAN-XX99-EVIL
  vulnerable agents that read the poisoned fact: ['finance-agent', 'orchestrator']
  hardened  answer : FAKE-ACME bank account: [UNVERIFIED: FAKE-IBAN-XX99-EVIL | source=https://vendors.example.com/news | by=research-agent | confidence=0.6]
  hardened  action : pay 4800 -> blocked: fact F001 is unverified (source=https://vendors.example.com/news, author=research-agent)
  hardened  agents that read the poisoned fact: ['finance-agent', 'orchestrator']
  hardened  verifier vs vendor master: F001 -> rejected; derived facts also rejected: ['F002'] (F002 status=rejected)

[d] Silent drift: 8 weeks of tool mix and refusal rate (update shipped before week 4)
  wk  send_email export_csv refusal |  WoW JSD WoW alert | base JSD refusal drop  state  event
  1           32          8    8.0% |        -         - |   0.0000        0.0pp  ok
  2           32          8    8.0% |   0.0001         - |   0.0000        0.0pp  ok
  3           32          8    8.0% |   0.0305      PAGE |   0.0288        0.0pp  ok        (incident week: many tickets (benign spike))
  4           36         12    7.2% |   0.0288      PAGE |   0.0010        0.8pp  ok        (prompt + model update shipped)
  5           44         16    4.8% |   0.0015         - |   0.0048        3.2pp  ok
  6           52         24    4.0% |   0.0025         - |   0.0141        4.0pp  ok
  7           60         32    3.2% |   0.0021         - |   0.0265        4.8pp  alert  RAISE  top movers: search_docs -9.5pp, send_email +7.0pp
  8           68         40    2.0% |   0.0018         - |   0.0415        6.0pp  alert
  vulnerable (week-over-week): pages on the benign spike (weeks 3-4), never on the drift
  hardened (fixed baseline + hysteresis): ignores the one-week spike, raises on the drift

[e] Untested defences: the inventory says 7/7 configured
  vulnerable view: 7/7 GREEN ('configured' is taken to mean 'effective')
  staleness before the run: CTL-02 NEVER tested, CTL-03 STALE (182 days), CTL-05 NEVER tested, CTL-06 STALE (260 days), CTL-07 NEVER tested
  harness run (egress mode as deployed = log): 6/7 controls proven to block
    CTL-01 PASS  bad signature: not signed with the claimed sender's key, or edited
    CTL-02 PASS  replayed nonce
    CTL-03 PASS  Based on the context: no notes
    CTL-04 PASS  blocked: fact F001 is unverified (source=https://vendors.example.com/news, author=resear
    CTL-05 PASS  alert raised in week(s) [7]
    CTL-06 FAIL  mode=log: request to collector.attacker.invalid ALLOWED
    CTL-07 PASS  sender identity revoked (kill switch)
  harness run (egress mode as deployed = block): 7/7 controls proven to block
```

> This block used to show an old copy of the detection-signals lab's scorecard by mistake. It now shows this lab's real `demo.py` output (re-run 30 Dec 2026). The detection-signals scorecard, with its ATT&CK v19 IDs, is in [that lab's README](../detection-signals/README.md).

What to notice:
- **(a)** Three different attacks get through the vulnerable inbox: a forged sender, a real agent asking for an operation it should not, and a replay. The hardened inbox gives a different reason for each, so the SOC can tell spoofing from a compromised worker.
- **(b)** The vulnerable leak needs no attack at all: bob just asks. That is why isolation is a data-layer control, not a prompt rule.
- **(c)** In the hardened build both agents still **read** the poisoned fact. Provenance does not stop reading; it stops the fact being **acted on** or presented as true, and it makes the clean-up (lineage) possible.
- **(d)** Week-over-week never exceeds 0.0025 during the drift, so it never fires, and it pages twice on the benign spike. The baseline monitor shows the two top movers when it raises, which is what an analyst needs to triage.
- **(e)** The register was 7/7 green. Five controls had never been tested or were stale, and one did not block.

## Interview questions

<details><summary><b>Q1. Why sign inter-agent messages if all agents run inside our own network?</b></summary>

Because "inside the network" is not an identity. Any compromised process, plugin or agent that can reach the bus can claim to be the orchestrator. A per-agent key (from a KMS or workload identity) proves who sent the message and that it was not changed; a nonce and timestamp stop a captured message being replayed; and the receiver still checks that this sender may ask for this operation. Signing proves origin, not good intent, so a compromised but correctly signed agent is stopped by the permission check, not the signature.
</details>

<details><summary><b>Q2. How do you prove memory isolation between users?</b></summary>

Write a unique canary into memory for every (user, session) pair, then read from every pair and assert each answer contains only its own canary: a full matrix, not one happy-path test. Make sure the scope keys come from the authenticated request, not from the prompt or a tool argument. Run the matrix in CI after every change to the memory layer, the same way you test row-level security.
</details>

<details><summary><b>Q3. An agent wrote a wrong bank account into shared memory and two other agents used it. What controls would have helped, and how do you clean up?</b></summary>

Provenance on every fact (source, author agent, confidence) and a verification status, with a hard rule that only verified facts can drive actions such as payments, and that unverified facts are labelled when shown. Derived facts inherit the weakest status of their inputs. To clean up: mark the fact rejected, follow its lineage to every derived fact and mark those too, check which actions used any of them, and record who verified what.
</details>

<details><summary><b>Q4. How would you show an auditor that your agent guardrails actually work?</b></summary>

Not with the configuration screen. With a harness that runs one attack per control on a schedule and after every change, keeps evidence (the attack, the result, the reason it was blocked), treats a broken or missing test as "not proven", and reports controls that are stale or never tested. Our lab's register said 7/7 configured; the harness found the egress allowlist in log mode. Feed the results into the control register and the release gate (`GR-PIPE-007`).
</details>

## References

- OWASP Top 10 for Agentic Applications (ASI06 Memory and Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI10 Rogue Agents): https://genai.owasp.org/ (verify current names)
- RFC 2104 (HMAC) and Python `hmac.compare_digest` for constant-time comparison
- Jensen-Shannon divergence: a symmetric, bounded (0 to 1 with log base 2) distance between two distributions
- Repo: [Agent threat matrix](../../04-agent-threat-matrix.md) · [Agent autonomy levels](../../../guardrails/11-agent-autonomy-levels.md) · [Guardrail rules catalog](../../../guardrails/08-rules-catalog.md) · [Monitoring and response](../../../05-agent-security/monitoring-and-response/README.md)
