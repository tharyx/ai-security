# 02. Leadership decisions before the incident

> **Module:** 14 · Defending Against AI-Driven Attacks · **Week:** 16 · **Time:** ~5 hours
> **You will:** follow one business service end to end, write a containment authority matrix with pre-approved action classes and limits, define acceptable disruption and a minimum operating capability, and plug all of it into change, emergency change, access and BCP processes.
> **Certification map:** Security+ (incident response, governance); CySA+ (incident management); ISO/IEC 27001:2022 A.5.24–A.5.26, A.5.29–A.5.30, A.8.32; NIST CSF 2.0 GV (Govern) and RS (Respond).
> **Lab:** [`lab/containment_engine.py`](lab/containment_engine.py) (used in lesson 04).

---

## 1. Why it matters in a SOC / cloud-security job

In the lab for lesson 04, the attacker takes a step every 5 minutes. If every containment action waits 45 minutes for a manager and an emergency change board, the attacker finishes before you start. The fix is not a faster analyst. It is **decisions made before the incident**:

- which actions responders may take on their own,
- on which assets, with which limits,
- and who decides, quickly, when an action is outside those limits.

As an analyst you will *use* these decisions on every shift. As you grow you will help *write* them. Interviewers for senior roles ask about them.

---

## 2. Understand it

### 2.1 Start from one business service

Do not start from a list of tools. Start from a service the business cares about, and follow it end to end.

| Question | Example: "customer invoice portal" |
|---|---|
| Who uses it? | Customers (internet), finance staff (internal) |
| What runs it? | Web tier in AWS, ERP database `DB-ORA-02`, file share for PDFs |
| Which identities act for it? | `svc-backup`, an integration key to the reporting SaaS, a CI token that deploys it, a role `DataExportRole` |
| What does it depend on? | Entra ID for SSO, DNS, the payment provider, the backup service |
| What can we lose, and for how long? | Portal down 2 h is acceptable; ERP down 30 min during month-end is not |
| What is the minimum we must keep running? | Invoice viewing for customers; payment posting can queue for 4 h |
| Who owns the business decision? | Head of Finance Operations (service owner) |

This is the same as a BIA in [module 04, lesson 04](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md), with one extra column: **which identities and integrations act for the service**. Those are the paths an attacker will use, and the ones you must be able to revoke (lesson 03).

### 2.2 Decision rights: who may do what, without waiting

Write it down as a matrix. This is an example in our own words; replace roles with named people and alternates.

| Action class | Who may act alone | Limits (the "inside the box" rule) | Outside the limits, escalate to | Proof it worked |
|---|---|---|---|---|
| **Read telemetry, collect evidence** | Any on-shift analyst | Approved data sources only | n/a | Evidence stored with hash and time |
| **Isolate host** | On-shift responder or pre-approved automation | Max 5 hosts per incident; not `payments-core` or identity servers | Incident commander + service owner | Host shows isolated; test traffic is denied |
| **Revoke sessions** | Identity responder or automation | Any user; not break-glass accounts | Identity owner | Replay of old token fails (lesson 03) |
| **Disable account** | Identity responder | Human users, max 5; **not** service or break-glass accounts | Identity owner + incident commander | Sign-in denied; dependent jobs checked |
| **Block egress to a destination** | Network responder or automation | Max 10 destinations; not shared SaaS/CDN ranges | Network owner | New and existing connections stop |
| **Take a service offline** | Incident commander | Max 30 minutes; not `payments-core` | Business service owner | Service state recorded; restart route tested |
| **Stop critical production / OT** | Nobody alone | Never pre-approved | Named executive + operations | Agreed safe state reached |

The lab encodes exactly this table as `POLICY` in [`containment_engine.py`](lab/containment_engine.py). Two details matter:

- **Aggregate limits.** Five isolations may each be fine; fifty may stop a whole office. Cap the *total* per incident, not only each action.
- **Exclusions.** Service accounts and break-glass accounts are excluded from "disable" because disabling them can stop backups or lock out the responders. They escalate instead. In the lab this escalation is what lets the attacker get one extra step.

### 2.3 Acceptable disruption and minimum operating capability

Two numbers per service, agreed with the business owner in calm times:

- **Acceptable disruption**: how much harm the *response* may cause on its own. Example: "up to 30 minutes of portal downtime, up to 5 workstations isolated, without asking".
- **Minimum operating capability (MOC)**: what must keep working even during a severe incident. Example: "customers can view invoices; payments can queue". Containment is designed around the MOC, and recovery restores it first.

If nobody sets these, responders guess under pressure. Some guess too cautiously (attacker wins), some too aggressively (the response becomes the outage).

### 2.4 Separate risk acceptance from execution

The person who **accepts the business risk** of an action is not always the person who **runs it**.

| Role | Decides | Example |
|---|---|---|
| Business service owner | "We accept up to 30 min downtime to stop exfiltration" | Head of Finance Ops |
| Incident commander | "This incident meets the condition; go" | SOC lead on duty |
| Responder / automation | Executes and proves the effect | Analyst, SOAR playbook |
| Security leadership (CISO) | Owns the policy and its review cycle | CISO |

Approval of "the incident" is not approval of *any* action. An approval is bound to one action, one target, one scope. If the target changes, the decision is needed again. The audit log in the lab records who decided each action and under which policy version.

### 2.5 Embed the decisions in normal processes

Pre-approved containment fails if it fights the company's own processes. Plug it in:

| Process | How it fits |
|---|---|
| **Change management** | Pre-approved action classes are registered as *standard changes*: approved once, run many times, logged |
| **Emergency change** | Out-of-limit actions use the emergency change path with a named approver reachable in minutes (the lab uses 15 min), not the weekly CAB |
| **Access management** | Responders hold the rights for pre-approved actions through just-in-time roles (PIM-style), not permanent admin |
| **BCP / DR** | MOC and acceptable disruption come from the BIA; recovery order follows the BCP (lesson 04) |
| **Exceptions** | Any service excluded from pre-approval is an **exception**: visible, owned, time-boxed and reviewed. See the exception process in [guardrails 09](../../guardrails/09-roles-raci-and-operating-model.md#4-exception-process) and [AI governance 02](../../07-ai-governance/02-roles-policies-and-operating-model.md#25-exceptions-the-safety-valve) |

For a full RACI and separation-of-duties pattern you can reuse, see [guardrails/09-roles-raci-and-operating-model.md](../../guardrails/09-roles-raci-and-operating-model.md).

> **From DBA to security**
> You already live this. The on-call DBA may kill a blocking session or extend a tablespace at 03:00 without a CAB; those are standard changes. Dropping a schema or failing over to the standby needs the application owner on the phone. The containment matrix is the same split, written down for security actions.

---

## 3. From DBA to security

| DBA concept | Security equivalent |
|---|---|
| Standard change ("add datafile") | Pre-approved action class ("isolate workstation") |
| Emergency change with app owner approval | Out-of-limit escalation to the service owner |
| Service account that runs RMAN backups | Service account excluded from auto-disable |
| `SYS` / break-glass password in a safe | Break-glass account excluded from any automated action |
| RTO / RPO in the DR plan | Acceptable disruption and MOC |

---

## 4. Hands-on

**Exercise 1: service map (45 min).** Fill the table in section 2.1 for one service you know. Add every identity and integration that acts for it.

**Exercise 2: your own matrix (45 min).** Copy the table in 2.2. For each row, set limits for *your* service. Mark which actions are never pre-approved.

**Exercise 3: read the policy as code (20 min).** Open [`lab/containment_engine.py`](lab/containment_engine.py) and find `POLICY`. Predict, then run:

```bash
.venv/Scripts/python -c "import sys; sys.path.insert(0, 'cybersecurity-track/14-defending-against-ai-driven-attacks/lab'); import containment_engine as ce; print(ce.decide(ce.Proposal('take_service_offline', 'file-share', downtime_min=45), {}))"
```

Real output:

```text
Decision(auto=False, reason='downtime 45 min > limit 30 min', decided_by='business service owner')
```

**Exercise 4: break it yourself.** Change `max_downtime_min` for `take_service_offline` to 60 and re-run. Then run the module tests. Which test protects the principle that out-of-limit actions escalate? (`test_out_of_limit_action_escalates` checks the 120-minute case, so it still passes; add your own case at 61 minutes.)

---

## 5. Practice platforms

- Run a 30-minute tabletop with a colleague using the scenario in lesson 04, section 2.6. Measure how long each decision takes.
- TryHackMe and HTB SOC paths have incident-handling content; while doing them, note every step where you would have needed permission.

---

## 6. Three realistic scenarios

1. **Ransomware-like behaviour on six workstations at 02:00.** The cap is five. *Response:* isolate five at once, escalate the sixth to the incident commander. Record why the cap exists (one floor of a call centre).
2. **The compromised account is `svc-backup`.** *Response:* revoke its sessions (pre-approved), escalate the disable, and ask the backup owner what breaks. Meanwhile isolate the hosts it is using.
3. **The service owner is on a plane.** *Response:* the matrix names an alternate. If it does not, that is a finding for the review.

---

## 7. Common mistakes

- Pre-approving actions without limits, or limits without enforcement in the tool.
- A generic "approved to contain the incident" message that is treated as permission for anything.
- No alternate approver, so escalation stalls at night.
- Excluding many services "to be safe", with no expiry or review. Exclusions are exceptions; they must be visible and time-boxed.
- Writing the matrix in a document but not registering the actions as standard changes, so the change process blocks them.

---

## 8. Interview questions

<details><summary><b>Q1. What is a pre-approved containment action?</b></summary>An action class (for example "isolate a workstation") that leadership approved in advance, with limits on scope and exclusions, so responders can run it immediately and log it. Outside the limits it escalates to a named decision-maker.</details>

<details><summary><b>Q2. Why not let responders do anything in an emergency?</b></summary>The response can become the outage: isolating a payment server or disabling the backup account can hurt more than the attacker. Limits keep the response proportionate.</details>

<details><summary><b>Q3. What is a minimum operating capability?</b></summary>The smallest set of business functions that must keep running during an incident. Containment is planned around it and recovery restores it first.</details>

<details><summary><b>Q4. Who should approve taking a service offline for two hours?</b></summary>The business service owner (or the named alternate), because they accept the business consequence. The incident commander confirms the condition; the responder executes and proves the effect.</details>

<details><summary><b>Q5. How do pre-approved actions fit with change management?</b></summary>Register them as standard changes: approved once, executed many times, each run logged. Out-of-limit actions use the emergency change route with a reachable approver.</details>

<details><summary><b>Q6. Why are aggregate limits needed?</b></summary>Each action may be acceptable alone, but many together can stop a service. A cap per incident (for example five isolations) forces a human decision before the response grows.</details>

<details><summary><b>Q7. How do you handle a service that must never be auto-contained?</b></summary>Record it as an exception with an owner, a reason, compensating controls and a review date. It stays visible in reports and escalates instantly during incidents.</details>

<details><summary><b>Q8. How would you start this in a company that has nothing?</b></summary>One critical service, one page: service map, five action classes with limits, named approvers and alternates. Test it in a tabletop, then register the actions as standard changes.</details>

---

## 9. Checklist

- [ ] I mapped one service end to end, including its identities and integrations.
- [ ] I wrote a containment authority matrix with limits, exclusions and escalation names.
- [ ] I can explain acceptable disruption vs minimum operating capability.
- [ ] I can say how pre-approved actions fit change, emergency change, access and BCP.

---

## 10. References

- NIST SP 800-61 Rev. 3 (Incident Response Recommendations and Considerations for Cybersecurity Risk Management, 2025): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST CSF 2.0 (Govern and Respond functions): https://www.nist.gov/cyberframework
- ISO/IEC 27001:2022 Annex A (incident management and ICT readiness controls)
- ITIL 4 change enablement (standard, normal and emergency changes)
- **Further reading from your library:** *Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide* (TedShark Labs), sections "Make the first leadership decisions", "Govern the business consequences" and "Give responders authority to contain".
