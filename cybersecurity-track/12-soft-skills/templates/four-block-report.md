# Four-block report template

> Use this for every investigation you hand to someone else: L2, an owner team, your lead. Four blocks, always in this order. Use UTC. Mark each finding [V] verified (you ran the query and saw it), [I] inferred, or [R] reported (someone else said it). Never paste real secrets or personal data; point to where the evidence is stored. A lab version that checks these rules is [`four_block.py`](../../05-soc-fundamentals/lab/four_block.py).

**Case:** INC-YYYY-NNNN  **Title:** _one line_  **Verdict:** _TP / BTP / FP / Insufficient evidence: needs X_
**Author:** _name_  **Written:** _YYYY-MM-DD HH:MM UTC_  **Confirms the verdict:** _user or owner, name_ (question sent: _yes / no, when_)

## 1. Exposure

What is at risk right now? Who, which system, which data, how much, and is it still open?

- _e.g. Mailbox user@example.com (finance); 212 messages forwarded 07:06 to 09:40 UTC; forwarding still active at 09:45 UTC_
- _Regulatory flag (for DPO/legal to decide, not a decision): yes / no, and why_

## 2. Findings

What the evidence shows. One line each, with the source.

- _[V] Q1 sign-in log: success from 203.0.113.44, single factor, 07:02 UTC_
- _[V] Q2 audit log: inbox rule created 07:06 UTC, same session id as Q1_
- _[I] The attacker probably used a phished password (no malware on the device; not confirmed)_

## 3. Gaps

What is missing or weak: controls, logs, posture, things you could not check. Write "none known" if that is the truth; do not leave it empty.

- _MFA not enforced for this user (never-miss posture check)_
- _EDR present and active on the device? yes / no / unknown_
- _Not checked: mobile devices (not onboarded), the partner tenant_

## 4. Proposed ticket

**Title:** _verb-first, e.g. "Contain account takeover of user@example.com"_ · **Priority:** _P1 / P2 / P3 / P4_ · **Owner:** _exactly one team or person_

| # | Sub-task (starts with a verb) | Owner (one) | Priority |
|---|---|---|---|
| 1 | _Revoke all sessions and refresh tokens for user@example.com_ | _identity-team_ | _P1_ |
| 2 | _Remove the forwarding inbox rule and verify it is absent_ | _messaging-team_ | _P1_ |
| 3 | _Review MFA methods, devices and app consents added since 07:00 UTC_ | _soc-l2_ | _P2_ |

Rules for sub-tasks:
- **Start with a verb** (Revoke, Remove, Reset, Review, Block, Enforce, Confirm...). Not "Investigation of...", not "Mailbox rule".
- **One owner.** Not "identity / messaging", not "SOC and IT". If two teams are needed, write two sub-tasks.
- **A priority on every line.**

## Speakable story (for chat or a call, five sentences)

1. **Why it alerted:** _It alerted because ..._
2. **What happened:** _..._
3. **Verdict:** _..._
4. **What to flag:** _..._
5. **What to do:** _Next: who does what, by when; how we will verify._
