# 04. Containment and recovery at AI speed

> **Module:** 14 · Defending Against AI-Driven Attacks · **Week:** 17 · **Time:** ~6 hours
> **You will:** run playbooks with pre-authorised steps, choose proportionate actions, verify each action's effect, preserve evidence, recover in the right order, communicate clearly, keep defensive AI inside a bounded workflow, and design a tabletop with AI-speed injects.
> **Certification map:** SC-200 (automated investigation and response); CySA+ (incident response); NIST SP 800-61 Rev. 3; NIST CSF 2.0 RS (Respond) and RC (Recover); ISO/IEC 27001:2022 A.5.26–A.5.28.
> **Lab:** [`lab/containment_engine.py`](lab/containment_engine.py).

---

## 1. Why it matters in a SOC / cloud-security job

You already know the incident lifecycle ([module 05, lesson 05](../05-soc-fundamentals/05-incident-response-nist-800-61.md)), EDR response actions ([module 07, lesson 03](../07-edr-xdr-mdr/03-response-actions-and-products.md)) and cloud playbooks ([module 10, lesson 06](../10-cloud-security/06-cloud-incident-response.md)). This lesson adds one thing: **time**. When the attacker moves every few minutes, the difference between "pre-approved" and "waiting for approval" decides whether data leaves the building.

---

## 2. Understand it

### 2.1 Playbooks with pre-authorised steps

Mark each playbook step with its authority, taken from your matrix in lesson 02:

| Step (example: credential-dump alert on a workstation) | Authority | Target time |
|---|---|---|
| Collect EDR investigation package | Pre-approved | Minute 0–2 |
| Isolate the host | Pre-approved (inside the 5-host cap) | Minute 1 |
| Revoke sessions for every user seen on the host | Pre-approved | Minute 1 |
| Disable the human user | Pre-approved | Minute 1 |
| Disable a **service** account seen on the host | Escalate to identity owner | Decision within 15 min |
| Block the C2 destination | Pre-approved (not a shared range) | Minute 2 |
| Take the file-share offline for 20 min | Pre-approved (inside 30 min) | When staging is seen |
| Take payments offline | Never pre-approved | Named executive |

### 2.2 Proportionate response: stop the harm, keep the business

Pick the **narrowest action that stops the next harmful step**. Ask:

1. What is the attacker's next likely step, and what does it need (a host, an account, a network path)?
2. Which action removes that need with the least business damage?
3. What breaks if I do it, and is that inside the acceptable disruption for the service?

Example: revoking sessions for `svc-backup` does not stop an attacker who dumped its password hash. Disabling it does, but it may stop backups. The proportionate path is: isolate the hosts it is being used from (pre-approved), escalate the disable, and agree with the backup owner on a short pause.

### 2.3 Verify the effect, not the acknowledgement

A tool saying "request accepted" is not containment. Track each action through **requested → accepted → completed → verified**:

- **Isolate host:** test traffic from the host is denied; the EDR channel still works.
- **Block egress:** both *new* and *existing* connections stop (some firewalls keep established flows).
- **Revoke identity:** replay of the old token fails (lesson 03).
- **Unknown result** (timeout, partial): do not retry blindly; check the target state first, then escalate.

### 2.4 Evidence, recovery order and communication

**Evidence first, but fast.** Snapshot or collect before you destroy (EDR package, volume snapshot, CloudTrail export), record hashes and times, and keep secrets out of the case notes.

**Recovery order** (a common pattern; adapt to your BCP):

1. **Trusted identity plane**: identity provider, admin accounts, break-glass, MFA. If identity is not trusted, nothing else is.
2. **Core infrastructure**: DNS, network, logging, backup systems.
3. **Data**: restore from known-good backups (check the restore point is before the intrusion), verify integrity.
4. **Applications**: in the order of the minimum operating capability from lesson 02.
5. **Rotate** every secret the attacker could reach, and monitor closely for re-entry.

**Communication.** Short, regular, factual updates to the incident commander, service owners and leadership. Use the four-part risk explanation from [module 12, lesson 01](../12-soft-skills/01-communication-and-executive-summaries.md) and the escalation and handover rules from [module 12, lesson 03](../12-soft-skills/03-escalation-handover-and-on-call.md). Say what is verified, what is not, and the residual window.

### 2.5 Defensive AI inside a bounded workflow

AI is useful for **triage, enrichment and summarisation**. It must not become a responder with unlimited authority.

| Stage | AI may | Before moving to the next stage |
|---|---|---|
| Offline | Analyse past or synthetic cases | Measured quality on your own cases, known failure patterns |
| Shadow | Read live alerts, write suggestions nobody acts on | Suggestions agree with analysts often enough; data handling approved |
| Recommend | Prepare exact actions for a human to approve | Correct targets and parameters; approval is bound to the action |
| Bounded execution | Trigger **pre-approved** classes only, inside limits | Limits enforced outside the model; a tested stop switch |

Rules that do not change at any stage:

- The policy, the asset register and the AI's own permissions are **outside the AI's control**. In the lab, `POLICY` is read-only and `decide()` ignores who proposed the action (`test_ai_proposal_gets_no_extra_authority`).
- Logs and tickets can contain attacker-written text. Treat the AI's input as untrusted (prompt injection via log lines is real).
- If the AI is down, the pre-approved deterministic playbooks and human authority still work.

See this pattern in code in the [Brightix AI SOAR playbooks lab](../../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/) (approval gates, evidence with hashes) and the operating model in [guardrails 09](../../guardrails/09-roles-raci-and-operating-model.md).

### 2.6 Designing a tabletop exercise for AI speed

| Design choice | Recommendation |
|---|---|
| **Scope** | One business service from lesson 02, its owner in the room |
| **Clock** | Real time. A new inject every 5 minutes, whether or not the team has decided |
| **Injects** | Credential dump → lateral movement as a service account → staging → exfil attempt → destructive action; one deepfake voice call to the help desk |
| **Decisions to force** | One action inside limits, one outside (service account, payments host), one with an absent approver |
| **Measure** | Time from inject to decision, to execution, to verified effect; which decisions waited for whom |
| **Output** | Changes to the matrix, exceptions to review, playbook steps to automate |

> **From DBA to security**
> This is your DR switchover drill. You do not learn much by reading the runbook; you learn when the standby takes 40 minutes to apply logs and the app team cannot be reached. Run the tabletop with a real clock for the same reason.

---

## 3. From DBA to security

| DBA practice | Security practice |
|---|---|
| Restore to a point in time before the corruption | Restore to a point before the intrusion, verified clean |
| Bring up the listener, then the database, then the apps | Identity, then core infra, then data, then apps |
| "Query returned" is not "commit succeeded" | "Accepted" is not "verified contained" |
| Alert log + trace files before restarting | Evidence package + snapshot before rebuilding |

---

## 4. Hands-on: approval-for-everything vs pre-approved

The attack plan: AI-written phishing at minute 0 (missed), then a new step every 5 minutes. The first alert fires at minute 7. In `approval_for_everything` mode each action waits 45 minutes. In `pre_approved` mode, in-limit actions run in 1 minute and out-of-limit ones escalate (15 minutes to a named approver).

```bash
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py
```

Real output, part (b):

```text
=== (b) CONTAINMENT AT AI SPEED: attacker step every 5 minutes ===

--- mode: approval_for_everything
  attacker steps succeeded: 8 | blocked: 0
  blast radius: 6 footholds ['acct:alice', 'acct:svc-backup', 'host:DB-ORA-02', 'host:SRV-FILE-01', 'host:WS-101', 'host:WS-102']
  harmful outcomes: ['exfiltrate staged data', 'destructive action on DB-ORA-02']
  first alert minute 7, contained minute 74, time to contain 67 min

--- mode: pre_approved
  attacker steps succeeded: 3 | blocked: 5
    blocked: lateral to WS-102 as alice
    blocked: stage data on SRV-FILE-01
    blocked: lateral to DB-ORA-02 as svc-backup
    blocked: exfiltrate staged data
    blocked: destructive action on DB-ORA-02
  blast radius: 4 footholds ['acct:alice', 'acct:svc-backup', 'host:SRV-FILE-01', 'host:WS-101']
  harmful outcomes: none
  first alert minute 7, contained minute 23, time to contain 16 min
  ESCALATED: disable_account svc-backup: service_account accounts are excluded from disable_account

  audit log (pre_approved, first 8 entries):
    t=  7 pre-approved   isolate_host     WS-101      by policy CPOL-2026-11 v3
    t=  7 pre-approved   revoke_sessions  alice       by policy CPOL-2026-11 v3
    t=  7 pre-approved   disable_account  alice       by policy CPOL-2026-11 v3
    t=  7 pre-approved   revoke_sessions  svc-backup  by policy CPOL-2026-11 v3
    t=  7 escalated      disable_account  svc-backup  by identity owner + incident-commander
    t=  8 executed       disable_account  alice       by policy CPOL-2026-11 v3
    t=  8 executed       isolate_host     WS-101      by policy CPOL-2026-11 v3
    t=  8 executed       revoke_sessions  alice       by policy CPOL-2026-11 v3

  out-of-limit checks:
    isolate_host PAY-APP-01 (0 min): ESCALATE to incident-commander + service owner - service payments-core is excluded from isolate_host
    take_service_offline file-share (120 min): ESCALATE to business service owner - downtime 120 min > limit 30 min
    take_service_offline file-share (20 min): pre-approved - inside take_service_offline limits
    disable_account bg-admin (0 min): ESCALATE to identity owner + incident-commander - break_glass accounts are excluded from disable_account
```

### How to read this

- **Same attacker, same alerts, same analyst.** Only the decision model changed. Time to contain drops from 67 to 16 minutes, and the exfiltration and destructive step never happen (`test_pre_approved_actions_reduce_time_to_contain`, `test_pre_approved_actions_reduce_blast_radius`).
- **The escalation costs one step.** Because `svc-backup` is a service account, disabling it escalates. During those 15 minutes the attacker uses it to reach `SRV-FILE-01` at minute 15. Isolating that server (pre-approved) at minute 19 stops staging at minute 20. This is the trade-off leadership accepted when they excluded service accounts.
- **Revoke sessions did not stop `svc-backup`.** The attacker had its password hash. The engine only counts `disable_account` as containment for accounts. Real life is the same.
- **The audit log** shows who decided each action and under which policy version. `test_every_executed_action_has_a_prior_decision` checks that nothing executes without a recorded decision.
- **Out-of-limit checks** show the four ways to fall outside the box: excluded service, too much downtime, excluded account type, and (tested separately) the aggregate cap of five isolations.

### Break it yourself

1. Set `ESCALATION_DELAY = 5`. Predict: does the attacker still reach `SRV-FILE-01`? Run the demo.
2. Remove `"service_account"` from the `disable_account` exclusions. Time to contain improves. What business risk did you just accept, and who should sign it?
3. Add a step at minute 40: "lateral to PAY-APP-01 as svc-backup". In `approval_for_everything` mode it succeeds. In `pre_approved` mode, isolation of `PAY-APP-01` would escalate. Does it matter? (Only if `svc-backup` is still enabled.)
4. Set `APPROVAL_DELAY = 10`. Is "approval for everything" now acceptable? What does a 10-minute approval cost a manager at 03:00, every night?

---

## 5. Practice platforms

- Run the tabletop from section 2.6 with your team, or alone with a timer. Record time to decision for each inject.
- TryHackMe **SOC Level 2** and HTB **Sherlocks**: after each, write which containment steps you would pre-approve.
- If your SOC has a SOAR, list which playbooks already execute without approval, and check whether their limits are enforced in the tool.

---

## 6. Three realistic scenarios

1. **The SOAR isolated 40 laptops in 3 minutes because an indicator was wrong.** *Response:* this is why caps exist. Release them, add an aggregate cap, and require a second signal for bulk actions.
2. **The AI triage assistant recommends "disable all accounts in Finance".** *Response:* it is a recommendation, not an approval. It is far outside limits; the engine escalates. Check whether a log line contained instructions that steered the assistant.
3. **Backups are encrypted; restore points from last week are clean.** *Response:* recover identity first, then restore data from the clean point, then apps in MOC order. Rotate secrets before reconnecting.

---

## 7. Common mistakes

- Treating "action accepted" as "contained".
- Destroying evidence (terminating instances, wiping hosts) before collecting it.
- Restoring apps before identity is trusted again.
- Letting an AI agent change its own permissions or the policy that limits it.
- Tabletops with no clock, so every decision looks easy.
- Updates that say "contained" without saying what was verified and what is still unknown.

---

## 8. Interview questions

<details><summary><b>Q1. How do you contain an attacker who moves every five minutes?</b></summary>Pre-approved action classes with limits, so isolation, session revocation, user disable and egress blocks run in a minute. Out-of-limit actions escalate to a named approver reachable in minutes. Each action is verified, not just acknowledged.</details>

<details><summary><b>Q2. What does "proportionate response" mean?</b></summary>The narrowest action that stops the next harmful step, inside the service's acceptable disruption. Isolate a host rather than a subnet; block one destination rather than all egress, unless the evidence demands more.</details>

<details><summary><b>Q3. In what order do you recover?</b></summary>Trusted identity first, then core infrastructure (DNS, network, logging, backups), then data from a verified clean point, then applications in the order of the minimum operating capability. Rotate secrets and monitor for re-entry.</details>

<details><summary><b>Q4. Would you let AI execute containment actions?</b></summary>Only pre-approved, bounded classes, after offline, shadow and recommend stages have shown it works on our cases. Limits and the policy live outside the model, there is a tested stop switch, and disruptive decisions stay with people.</details>

<details><summary><b>Q5. How do you verify that a host isolation worked?</b></summary>Check the EDR state, send test traffic from and to the host and confirm it is blocked, confirm the management channel still works, and record the result in the case.</details>

<details><summary><b>Q6. How do you design a tabletop for AI-driven attacks?</b></summary>One service, its owner present, a real clock with injects every few minutes, forced decisions inside and outside limits plus an absent approver, and measurements of decision and execution times. The output is changes to the matrix and playbooks.</details>

<details><summary><b>Q7. What do you put in an incident status update?</b></summary>What happened, current impact, what is contained and verified, what is not yet known (including residual token windows), next actions with owners, and the time of the next update.</details>

<details><summary><b>Q8. What is the risk of an AI assistant reading raw logs?</b></summary>Attacker-controlled text in logs can carry instructions (indirect prompt injection) that change its summary or recommendation. Treat inputs as untrusted, show sources, and keep the AI's write permissions minimal.</details>

---

## 9. Checklist

- [ ] I marked each step of one playbook with its authority and target time.
- [ ] I can explain why `svc-backup` costs one extra attacker step in the lab.
- [ ] I can list the four verification states of an action.
- [ ] I can state a recovery order and defend it.
- [ ] I designed a tabletop with a real clock.

---

## 10. References

- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- CISA, Federal Government Cybersecurity Incident and Vulnerability Response Playbooks: https://www.cisa.gov/
- CISA Tabletop Exercise Packages (CTEPs): https://www.cisa.gov/resources-tools/services/cisa-tabletop-exercise-packages
- OWASP Top 10 for LLM Applications (prompt injection, excessive agency): https://genai.owasp.org/
- **Further reading from your library:** *Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide* (TedShark Labs), sections "Give responders authority to contain", "Introduce defensive AI with controlled authority" and "Recover trusted operations".
