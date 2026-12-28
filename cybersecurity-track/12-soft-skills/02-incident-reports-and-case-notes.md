# 02 · Writing incident reports and case notes

> **Module:** 12 Soft Skills · **Ongoing:** from the first week of SOC work · **Time:** ~4 hours
> **You will:** write a clear case note in 2 minutes, a four-block investigation report with a ticket an owner can act on, and a full incident report with a clean timeline, using the templates.
> **Certification:** Security+ SY0-701/801 domain 4 (incident response, documentation) · ISC2 CC domain 2 · SC-200 report writing

---

## 1. Why it matters in a SOC / cloud-security job

If it is not written down, it did not happen. Notes are how the next analyst continues your work, how auditors check your work and how lawyers understand an incident.

- Alert fatigue gets worse when tickets say only "closed, false positive". Good notes teach the team why.
- A well-kept timeline cuts hours from a post-incident review.
- Reports feed the risk register, the lessons learned and ISO/IEC 27001 evidence (module 04).

---

## 2. Understand it

![Anatomy of an incident report](../../images/cyb-12-incident-report-flow.svg)

### 2.1 Case notes (every alert and ticket)

Write as you work, not after. Use this one-line pattern:

`[UTC time] [analyst] OBSERVED: … | CHECKED: … | CONCLUSION: … | NEXT: …`

Good note example:

`[2026-11-16 03:40Z] [asha] OBSERVED: 4,000 failed sign-ins for 900 accounts from 198.51.100.7 | CHECKED: one success, user ben, at 03:31Z | CONCLUSION: likely password spraying, ben at risk | NEXT: revoke ben's sessions, block IP, check ben's mailbox rules`

A bad note: `checked, looks fine`.

Rules:
- Say **what you checked and where** (query, log source). Someone can repeat it.
- Write the **evidence**, not only your opinion.
- Always give a **disposition** when closing: true positive, false positive, benign true positive, or "insufficient evidence: needs X" (name X), with a reason, and **who confirmed** it (module 05, [lesson 02](../05-soc-fundamentals/02-alert-triage.md)).
- Use **UTC** and the same time format everywhere.
- Do not store secrets or personal data in tickets. Refer to the evidence location.

### 2.2 The incident report

Sections (see the full [template](templates/incident-report.md)):

1. Summary: 3 to 5 lines for non-technical readers.
2. Detection: how, when.
3. Timeline: time, event, source.
4. Scope and impact: confirmed vs suspected.
5. Analysis: root cause and what is unknown.
6. Response actions.
7. Follow-up actions with owner and date.
8. Lessons learned (blameless).
9. Evidence list.

### 2.3 Fact, inference, decision

| Type | Example |
|---|---|
| **Fact** | "Sign-in from 198.51.100.7 succeeded at 03:31Z (Entra sign-in log, ID …)." |
| **Inference** | "The IP belongs to a hosting provider, so it is probably not the user." |
| **Decision** | "At 03:45Z the on-call lead approved revoking sessions." |

Do not mix them. Mark guesses with words like "probably", "suspected", "not confirmed".

### 2.3a Severity and status words

Use your organization's severity matrix. A common pattern: **Sev 1** critical business impact or confirmed data breach; **Sev 2** significant but contained; **Sev 3** limited impact; **Sev 4** minor. Status: Open, Contained, Resolved, Closed.

### 2.4 Blameless language

| Instead of | Write |
|---|---|
| "John forgot to patch" | "The server was not patched because the patch process did not cover it" |
| "User was stupid and clicked" | "The email looked legitimate; the user reported it after 10 minutes" |
| "Failure of IT" | "Monitoring did not alert because the log source was not onboarded" |

Look for *system* causes: process gaps, missing alerts, unclear ownership, unsafe defaults.

### 2.5 Defang indicators

When you write malicious URLs or IPs in a report, defang them so nobody clicks by mistake: `hxxps://bad[.]example/login`, `198.51.100[.]7`.

### 2.6 The four-block report (investigation hand-off)

Between the one-line case note and the full incident report sits the report you write most often: the hand-off of one investigation to L2, an owner team or your lead. Use four blocks, always in this order ([template](templates/four-block-report.md)):

| Block | Answers | Example line |
|---|---|---|
| **1. Exposure** | What is at risk now: who, what, which data, how much, still open? | "Mailbox ana@example.com (finance); 212 messages forwarded; still active at 09:45 UTC" |
| **2. Findings** | What the evidence shows, each with its source and grade | "[V] Q2 audit log: inbox rule created 07:06 UTC, same session as Q1" |
| **3. Gaps** | What is missing or weak: controls, logs, posture, what you could not check | "MFA not enforced for this user"; "mobile devices not onboarded to EDR" |
| **4. Proposed ticket + sub-tasks** | What should happen, by whom, how urgent | See the rules below |

**Rules for the proposed ticket** (the lab refuses a case that breaks one):

- **Every sub-task starts with a verb:** "Revoke all sessions for ana@example.com", not "Session revocation" or "Investigation of the mailbox". A verb is an instruction; a noun is a topic.
- **Exactly one owner per sub-task and per ticket.** "identity-team / messaging-team" means nobody. Split it into two sub-tasks.
- **A priority on every line** (P1 to P4). The ticket gets one too.
- **Gaps are never empty.** If there are none, write "none known"; an empty block looks like you did not check.

Why this order: the reader decides urgency from **Exposure** in ten seconds, trusts you because of **Findings**, fixes the root cause from **Gaps**, and can act at once from the **ticket**. The never-miss posture checks (MFA enforced? EDR active?) always land in Gaps when the answer is "no".

**The speakable story (chat and calls).** In chat, nobody reads a four-block report. Say the same case in five sentences, in this order:

1. **Why it alerted**
2. **What happened**
3. **Verdict**
4. **What to flag**
5. **What to do**

Example, rendered by the lab from the same case as the four-block report:

```text
[why it alerted] It alerted because a new inbox rule on ana@example.com forwards all mail to an address at example.net.
[what happened] What happened: a sign-in from 203.0.113.44 passed with a single factor at 07:02 UTC, and the rule was created four minutes later from the same session.
[verdict] Verdict: true positive, account takeover; MFA was not enforced for this user.
[what to flag] Flag: possible personal-data exposure for the DPO to assess (flag only, not a decision); MFA gap for the identity team.
[what to do] Next: the identity team revokes sessions and removes the rule today; we verify both in the logs.
```

No tables, no query text, no markdown: it must work read aloud on a bridge call. The written report stays the source of truth.

> **From DBA to security**
> - **Alert log + trace files** are your raw evidence. Your *incident write-up* for a failed upgrade or corrupted block was already a timeline with a root cause. Same format.
> - **Change records** you wrote ("what, when, who approved, rollback") match the "actions" table.
> - **Post-mortem after an outage** = lessons learned. If you wrote them without blame, say that in interviews.
> - **Chain of custody** is like not touching the datafile you are about to copy: preserve first.

---

## 3. Hands-on (exercises)

1. **Rewrite the case note.** Take a bad note ("looked suspicious, blocked") and rewrite it with the 4-part pattern. Invent plausible details with `*.example` domains and documentation IPs only.
2. **Build a timeline.** Use the synthetic phishing emails from module 03 (`../03-security-foundations/lab/samples/`). Write a 6-row timeline for "phish_spoof.eml arrives at 03:12, finance replies at 03:50, …". Use the template.
3. **Run the phishing lab, then report.** Run `../03-security-foundations/lab/demo.py`, then write an incident report summary for `phish_lookalike.eml`.
4. **Blameless rewrite.** Take a sentence that blames a person and rewrite it to name the process gap.
5. **Peer test.** Give your report to someone and ask them to say what happened and what to do next.
6. **Four-block drill.** Run `python ../05-soc-fundamentals/lab/soc_operating_model_demo.py` (from this folder) and read part 5. Then edit `sample_case()` in [`four_block.py`](../05-soc-fundamentals/lab/four_block.py): change a sub-task to "Investigation of the mailbox" and an owner to "identity / messaging". *Predict* what `render_report` does. (It refuses, listing both problems; `test_bad_subtasks_are_refused`.) Then write a four-block report and a speakable story for the `phish_lookalike.eml` case from exercise 3, using the [template](templates/four-block-report.md).
7. **Optional tools:** Markdown editor (VS Code), a plain-text template library, TheHive (open source case management, Docker) for practising case notes if your laptop has spare RAM.

---

## 4. Practice platforms

- **TryHackMe:** SOC Level 1 includes investigation rooms and reports. Write a short report for each one.
- **HTB Sherlocks:** each ends with questions. Write the timeline and the summary in the template for 3 Sherlocks.
- **Free:** the incident report examples in NIST SP 800-61 and CISA playbooks.

---

## 5. Three realistic scenarios

**1. The closed ticket nobody understands.** *Situation:* a month later the same alert returns, and the old ticket says "FP". *What to do:* find the original logic, and write a proper note now. Update the alert's runbook with the reason. Teach: every closure states why.

**2. Legal asks for the timeline.** *Situation:* after an incident, counsel needs an accurate timeline. *What to do:* use UTC, link each event to evidence, mark confirmed vs suspected, and do not edit past entries. Add corrections as new, dated entries.

**3. Report in the middle of the night.** *Situation:* Sev 2 at 02:00 and leadership wants an update at 06:00. *What to do:* fill the summary and timeline as you go, even in rough form. At 05:30 clean up the summary (3 lines) and list unknowns honestly.

---

## 6. Common mistakes

- Writing the report at the end, from memory.
- Mixing time zones.
- Missing evidence references ("I saw it in logs").
- Opinions as facts.
- Naming and blaming a person.
- Pasting real personal data or credentials into the ticket.
- Silent edits to old entries.
- Sub-tasks with no verb ("Mailbox rules"), two owners ("SOC / IT") or no priority. Nobody picks them up.
- An empty Gaps block, or a Gaps block without the MFA and EDR posture checks.
- Pasting the four-block report into chat instead of telling the five-sentence story.

---

## 7. Interview questions

<details><summary><b>Q1. What goes into a good incident report?</b></summary>
Summary, detection, timeline, scope and impact, analysis, response actions, follow-up actions with owners, lessons learned and an evidence list.
</details>

<details><summary><b>Q2. How do you write a good case note?</b></summary>
Observed, checked, conclusion, next step, with time and source, so a colleague can repeat my steps.
</details>

<details><summary><b>Q3. Why use UTC?</b></summary>
Systems and people are in different time zones. One zone prevents timeline errors and supports correlation.
</details>

<details><summary><b>Q4. What is a blameless post-incident review?</b></summary>
A review focused on how the system and process allowed the problem, not who made a mistake. It leads to fixes that last.
</details>

<details><summary><b>Q5. How do you close a false positive properly?</b></summary>
Record why it is false positive with evidence, and suggest tuning (exclude, refine the rule) so the team benefits.
</details>

<details><summary><b>Q6. What is chain of custody?</b></summary>
A record of who collected, held and moved evidence and when, with hashes, so it can be trusted in an investigation or legal case.
</details>

<details><summary><b>Q7. What do you do if you made an error in a report?</b></summary>
Add a correction with time and reason, and tell readers who may have used the wrong information. Do not silently overwrite.
</details>

<details><summary><b>Q8. What is the difference between a true positive and a benign true positive?</b></summary>
True positive: the alert is correct and malicious. Benign true positive: the alert is correct, but the activity is authorized or harmless (for example a pen test).
</details>

<details><summary><b>Q9. Why defang indicators?</b></summary>
So that nobody accidentally clicks a malicious link or an automatic tool does not fetch it from a report or chat.
</details>

<details><summary><b>Q10. Scenario: a manager wants "just the summary". What do you send?</b></summary>
A three-line summary at the top of the report: what happened, impact and status, plus the decision I need. The full report stays available.
</details>

<details><summary><b>Q11. How do you document uncertainty?</b></summary>
Say "confirmed", "suspected" or "unknown", state what would confirm it and when I expect to know.
</details>

<details><summary><b>Q12. What is a four-block report?</b></summary>
Exposure (what is at risk now), Findings (evidence with sources), Gaps (missing controls, logs, posture, what I could not check), and a Proposed ticket with sub-tasks that each start with a verb, have one owner and a priority. The reader gets urgency, trust, root cause and action in that order.
</details>

<details><summary><b>Q13. Why exactly one owner per sub-task?</b></summary>
Shared ownership means each team waits for the other. One owner per line makes it clear who is late. If two teams are needed, I write two sub-tasks.
</details>

<details><summary><b>Q14. Your lead asks in chat "what is going on with INC-1004?" How do you answer?</b></summary>
Five sentences: why it alerted, what happened, the verdict, what to flag, what to do next. The four-block report is linked for detail.
</details>

---

## 8. Checklist

- [ ] I write case notes with observed, checked, conclusion and next.
- [ ] I filled the incident report template at least once.
- [ ] I can separate facts, inference and decisions.
- [ ] I use blameless language and defang indicators.
- [ ] I wrote one four-block report with verb-first, single-owner, prioritised sub-tasks.
- [ ] I can tell the same case as a five-sentence speakable story.

## 9. References

- NIST SP 800-61 Rev. 3 (incident response; reporting and communication).
- SANS incident handler's handbook (free).
- CISA incident response playbooks.
- Atlassian and Google SRE material on blameless post-mortems.

**Next:** [03 · Escalation, handover and on-call](03-escalation-handover-and-on-call.md)
