# 02. Digital forensics and evidence handling

> **Module:** 18 · Incident Forensics and Regulatory Compliance · **Time:** ~7 hours
> **You will:** collect evidence in the right order, hash and verify it, keep a chain of custody that survives a challenge, handle cloud and database evidence, know when legal hold and law enforcement come in, investigate AI incidents (model version, reproducibility, what changed, lineage, confidence), decide when attribution is worth doing, and tell operational, administrative, criminal, civil and regulatory investigations apart.
> **Certification map:** NIST SP 800-86; RFC 3227; ISO/IEC 27037 (and 27041–27043); GCFE/GCFA and CySA+ forensics objectives; ISO/IEC 27001:2022 A.5.28 (collection of evidence).
> **Lab:** [`lab/custody.py`](lab/custody.py) (part b of [`lab/demo.py`](lab/demo.py)).

---

## In one minute

- **IR wants the business back; forensics wants the truth to be provable.** Both start in the same minutes, so the first responder's habits decide whether evidence is usable later.
- Collect the **most volatile first** (RFC 3227): memory and network state before disk, disk before archives. In the cloud, add a twist: **a log that ages out tomorrow is more volatile than a disk snapshot**.
- **Hash at intake, hash at every hand-off, compare.** SHA-256 is the default.
- **Chain of custody** = who had the item, when, why, and proof nothing changed. Make the log append-only and tamper-evident.
- **Legal hold** stops normal deletion (log rotation, backup expiry, RMAN deletion policies). Decide early whether law enforcement will be involved, and preserve accordingly.
- **AI incidents add five questions** (§2.9): which model version answered, can it be reproduced (as a rate), what changed since the last good state, where the data came from, and how confident you are. The model's own explanation is not evidence; the tool backend's log is.
- **Attribution only when a decision needs it** (§2.10), with a confidence level. Every case can turn from operational into administrative, criminal, civil or regulatory (§2.11), so collect to the strictest standard from the start.

---

## 1. Why it matters in a SOC / cloud-security job

Many incidents end up in front of someone who was not there: an auditor, an insurer, a regulator, a court, an HR panel. If the first analyst rebooted the host, ran tools from the suspect disk or copied logs without hashes, the conclusion may still be right but it cannot be **proven**. You will rarely be the forensic examiner, but you are often the first responder, and the first responder makes or breaks the evidence.

---

## 2. Understand it

### 2.1 The standards, in one table

| Source | What it gives you |
|---|---|
| **NIST SP 800-86** (integrating forensics into IR) | Four phases: collection, examination, analysis, reporting; data sources (files, OS, network, applications) |
| **RFC 3227** (evidence collection and archiving) | Order of volatility, things to avoid, privacy and legal considerations, chain of custody, archiving |
| **ISO/IEC 27037** | Identification, collection, acquisition and preservation of digital evidence; the roles of first responder and specialist |
| **ISO/IEC 27041 / 27042 / 27043** | Assuring that methods are fit for purpose; analysis and interpretation; investigation process |
| **SWGDE documents** | Practical best-practice guides from the Scientific Working Group on Digital Evidence |

Four principles appear in all of them, in different words: **do not change the original**, **document everything as you go**, **work on verified copies**, **be able to explain and repeat** each step.

### 2.2 Order of volatility (RFC 3227, extended for cloud)

| Rank | Evidence | Lifetime | Cloud and database examples |
|---|---|---|---|
| 1 | CPU registers, cache | Nanoseconds | Not practical to collect; listed for completeness |
| 2 | Memory, running processes, network connections, ARP and routing tables | Until reboot or process exit | EDR live response memory capture; `ss -tnp`; container process list |
| 3 | Temporary file systems | Until reboot or rescheduling | Container writable layer, `/tmp` in a pod, instance metadata at that moment |
| 4 | Disk | Until overwritten | Disk image, cloud volume snapshot, **archived redo logs** |
| 5 | Remote logging and monitoring data | Retention period | SIEM, CloudTrail, Entra sign-in logs, database audit trail |
| 6 | Physical configuration, network topology | Changes slowly | VPC and security group config, network diagrams |
| 7 | Archival media | Years | Backups, tape |

**Retention changes the order.** A source with less than a day left (a short-retention log, archived redo logs that an RMAN job will delete tonight) should be taken before a disk image that will still be there tomorrow. The lab's planner does exactly this.

**Destructive actions go last**: power off, reboot, reimage, terminate an instance. If containment really requires isolation first, use EDR network isolation, which keeps the host running.

### 2.3 Acquisition by source

| Source | How (examples) | Watch out for |
|---|---|---|
| **Memory** | EDR live response; WinPmem (Windows), LiME or AVML (Linux) run from trusted media | Tools change memory a little: document the tool, version and time |
| **Disk** | Hardware write blocker + imaging tool (FTK Imager, `dd`/`dc3dd`, E01 format) | Never boot the original; image, hash, then work on a copy |
| **Cloud disk** | Snapshot the volume (EBS, Azure managed disk, GCE persistent disk), copy to a **separate forensic account** with restricted access | Tag, do not terminate; snapshots are in the same account the attacker may control |
| **Cloud control-plane logs** | Export CloudTrail, Azure Activity and Entra logs, GCP audit logs to immutable storage | Default retention can be short (for example 90 days of CloudTrail event history); check your settings |
| **SaaS** | Microsoft 365 unified audit log, Google Workspace audit | Licence tier affects retention and fields |
| **Network** | Firewall and proxy logs, NetFlow, packet capture if already running | Full packet capture is rarely available after the fact |
| **Mobile** | Specialist tools and trained examiners | Leave to specialists; isolate from networks to stop remote wipe |

Cloud IR playbooks for keys, buckets and OAuth grants are in [module 10, lesson 06](../10-cloud-security/06-cloud-incident-response.md). This lesson adds the evidence view.

### 2.4 Hashing and verification

- Compute **SHA-256** at acquisition, write it in the custody record, and re-compute before every analysis and after every transfer. Some older tools and courts still expect MD5 or SHA-1 as well; record them *in addition*, never instead.
- A hash proves the copy has not changed **since you hashed it**. It does not prove what happened before. That is why the custody record also says where, when and how the item was acquired.
- Hash **exports** too: a CSV of database audit records, a JSON log export. An "export" edited by a well-meaning admin is no longer evidence (the lab shows a `MISMATCH`).

### 2.5 Chain of custody and documentation

A custody record answers, for every item: **what** (description, ID, hash), **where from** (host, account, path), **who** acquired it, **when** (with time zone and clock source), **why**, and then every **transfer** (from, to, when, why) and every **verification**.

Make the log itself trustworthy:

| Weakness | Control (and the lab test that shows it) |
|---|---|
| Someone edits an old entry | Each entry stores its own hash: `test_edited_entry_is_detected` |
| Someone deletes an entry | Each entry stores the previous entry's hash and a sequence number: `test_deleted_entry_breaks_the_chain` |
| Hand-off by someone who did not hold the item | Custodian check: `test_only_the_custodian_can_hand_over` |
| Back-dated entries | Time must not go backwards: `test_backdated_entry_is_flagged` |
| Evidence changed in storage | Re-hash at verification: `test_changed_evidence_is_detected` |

**Contemporaneous notes.** Write what you did *as you do it*: command, time, result, screenshots. Notes written the next day from memory are weaker. Use the case-notes template in [module 12, lesson 02](../12-soft-skills/02-incident-reports-and-case-notes.md).

**Time.** Record the time zone and clock source. CERT-In's 2022 Directions require syncing clocks to NTP from NIC or NPL (or traceable to them) for systems in India; mismatched clocks are a common reason timelines fall apart.

### 2.6 Legal hold, privilege and law enforcement

- **Legal hold.** When litigation or a regulatory investigation is reasonably expected, legal issues a hold: suspend deletion of relevant logs, mailboxes, backups and tickets. Technically this means changing retention settings, disabling cleanup jobs and recording that you did.
- **Privilege.** Some organisations run forensic investigations through outside counsel to protect the report. Courts have not always accepted this when the report was used for business purposes too; let legal decide the structure *before* the vendor starts.
- **Law enforcement.** Decide with legal and leadership whether and when to involve police. In India: the cybercrime reporting portal (cybercrime.gov.in) and helpline 1930 for financial fraud, alongside CERT-In reporting. In the US: FBI field office or IC3. Police may ask you to **delay customer notification**; several laws allow that, but get the request in writing.
- **Admissibility in India.** Electronic records need a certificate on how they were produced. Since 1 July 2024 this sits in section 63 of the Bharatiya Sakshya Adhiniyam 2023, which replaced section 65B of the Indian Evidence Act (verify current practice with counsel).

### 2.7 Cloud forensics: what is different

| Difference | What to do |
|---|---|
| No physical access | Snapshots and provider APIs replace write blockers; document every API call |
| Shared responsibility | You cannot get the hypervisor's memory; you rely on the provider for some evidence. Know the provider's process in advance |
| Ephemeral resources | Containers and auto-scaled instances vanish. Pre-configure log shipping and snapshot-on-alert |
| The attacker may control the same account | Copy evidence to a **separate forensic account** with its own credentials |
| Logs are the primary evidence | Retention, integrity (CloudTrail log file validation, immutable buckets) and completeness matter more than disk images |
| Jurisdiction | Data may sit in another region or country. CERT-In expects 180 days of logs kept in India |

### 2.8 The DBA angle: databases as evidence

You already know these sources; now treat them as evidence:

| Source | What it proves | Preserve it by |
|---|---|---|
| **Unified audit trail** (Oracle) / audit logs (other engines) | Who ran which statement on which object, when | Export with a hash; ship to the SIEM ([module 11, lesson 03](../11-database-security/03-activity-monitoring-and-siem.md)) |
| **Online and archived redo logs** | Every change, before and after values; mining with LogMiner reconstructs DML | Copy archived logs **before** the RMAN deletion policy removes them; hash the copies |
| **Flashback data / undo** | Recent prior versions of rows | Query quickly; undo retention is short |
| **Listener log, alert log, trace files** | Connection sources, errors, crashes | Copy and hash; rotation will delete them |
| **Backups** | State before the intrusion | Place them under legal hold; do not let them expire ([module 11, lesson 05](../11-database-security/05-backup-security.md)) |

Do your analysis on a **restored copy or a standby**, not on production: queries on production can change statistics, caches and even audit records.

### 2.9 AI forensics: five questions every AI incident adds

When the incident involves an AI system (an assistant gave out data, an agent sent an email nobody approved, a model started answering differently), the usual questions (what, when, who, how) are not enough. Add these five, and collect the evidence that answers them **before** it changes:

| Question | Why it is hard with AI | Evidence that answers it |
|---|---|---|
| **1. Which model, at which version, answered?** | A deployment name or alias (`support-gpt`, "latest") can point to a different model version next week; the provider may retire the version | Gateway log with the resolved model version per request; deployment history; model registry entry; system prompt version; guardrail configuration version; tool list enabled at that time |
| **2. Can we reproduce it?** | Output is sampled: the same input may give a different answer. "We tried once and it did not happen" proves nothing | Replay the same input with the same versions and settings N times and report a **rate** ("6 of 20"), as in [security testing §2.3](../../02-llm-security/security-testing/README.md#23-why-n-runs-success-is-a-rate-not-a-yesno). If the version is gone, say so: the finding stays, the reproduction does not |
| **3. What changed since the last good state?** | Many things change without a code release: model version, prompt, retrieved documents, memory entries, tool descriptions, guardrail thresholds | Diff each of them between the last known-good date and the incident: config history in Git, vector-store write log, memory store entries with timestamps, MCP tool manifest hashes |
| **4. Where did the data come from (lineage)?** | The harmful content may have entered through a document, an email, a web page, a fine-tuning set or memory written by an earlier chat | Decision trace (input, retrieved chunks with IDs, tool calls, output) as in [07-ai-governance lesson 09 §2.4](../../07-ai-governance/09-auditing-ai-systems.md#24-the-decision-trace-and-data-lineage); ingestion logs; the AI bill of materials for the model and its data |
| **5. How confident are we?** | Explanations are tempting and often wrong | State what is verified from logs, what is inferred, and what is unknown. Use words like "confirmed", "likely", "possible", and say what evidence would change the conclusion |

**AI-specific order of volatility.** Add these to the RFC 3227 list in §2.2:

1. **In-memory agent state and open sessions** (context window, scratchpad, pending tool calls): gone when the session ends. Capture through the platform's trace or export, if it has one.
2. **Short-retention logs**: gateway prompt and completion logs (often truncated or redacted by design), provider-side logs you can request (retention is the provider's choice; check the contract), guardrail decision logs.
3. **Mutable stores**: vector index and long-term memory change with every new document and every chat. **Snapshot them now** and hash the export. Conversation threads on some agent platforms are not backed up at all ([module 14, lesson 09](../14-defending-against-ai-driven-attacks/09-ai-continuity-and-recovery.md#22-the-dependency-map)).
4. **Configuration and registry**: prompts, tool manifests, guardrail policies, model registry. Usually in Git; export the exact commit.
5. **Model weights** (if self-hosted): static, but hash them so you can prove later which file served.

**Do not treat the model's own account as evidence.** Asking the assistant "why did you send that email?" gives you generated text, which may be invented or written by the attacker's injected instructions. Use records written by components the model cannot change: the tool backend's own log of the call, the gateway log, the guardrail decision. The tool backend is the most trustworthy witness of what actually happened.

**From DBA to AI forensics.** This is "which execution plan ran?" Two runs of the same SQL can use different plans after a statistics change; two runs of the same prompt can behave differently after a model or index change. You did not ask the optimiser for its opinion; you pulled AWR and ASH and the plan history. Do the same here with traces and version history.

### 2.10 Attribution: who did it, and only when the answer changes a decision

**Attribution** names the actor behind an incident (a criminal group, a state-linked group, an insider, a competitor). It is a different question from **root cause** (what allowed it). Attribution is the least certain part of most investigations, and you usually do not need it to contain, eradicate or recover. **Never let it delay containment.**

Spend effort on it only when a decision depends on it:

| Decision | Why attribution matters |
|---|---|
| Referral to law enforcement | Police and CERT-In will ask what you know about the actor |
| Paying or not paying an extortion demand | Payments to sanctioned parties can be illegal in some jurisdictions (for example the US Treasury's OFAC has published advisories on ransomware payments; legal must check) |
| Insurance claim | Some policies treat state-backed attacks differently; the insurer will ask for evidence |
| Will they come back? | A capable, persistent actor changes how long you monitor and what you harden |
| Threat-intelligence sharing | Partners need TTPs and indicators, with your confidence |

**Write attribution with a confidence level and the evidence for it.** Use estimative language ("we assess with moderate confidence") in the style of intelligence analytic standards such as the US ODNI's ICD 203, and list the evidence layers separately: technical (infrastructure, malware code, indicators), behavioural (TTPs), and context (timing, targets, motive). Say what would change your view.

**ATT&CK group names are not proof.** MITRE describes its groups as activity clusters tracked by a common name; different organisations' definitions may partially overlap or disagree, and the "associated groups" list is a best-effort match, not an exact one (attack.mitre.org/groups, checked December 2026). Shared tools, leased infrastructure and deliberate false flags make overlaps misleading. "The TTPs match group X" means "consistent with", not "was".

**AI changes attribution in two ways.** Lures and code written by an LLM carry fewer personal habits (language mistakes, coding style) that analysts once used. And AI providers sometimes publish threat reports that name actors using account telemetry you do not have ([module 14 references](../14-defending-against-ai-driven-attacks/README.md#references)); quote them as the provider's assessment, not your own.

**Watermarks as evidence that a model was copied.** If you suspect a competitor or attacker cloned your model by querying it (extraction or distillation), planted watermark answers or fingerprint queries can show that a suspect model **likely derives** from yours: the [model-threats lab](../../02-llm-security/model-threats/README.md#23-model-extraction-and-theft-llm062026) separates a stolen copy (100% of marks) from an independent model (8%). Treat it as probabilistic evidence: it may weaken after fine-tuning or distillation, it needs a documented method, and the queries and responses need the same custody and hashing as any other evidence. Involve legal before you test anyone else's system.

### 2.11 Investigation types, and how one turns into another

| Type | Who leads | Purpose | Standard of proof (typical) | What it means for evidence |
|---|---|---|---|---|
| **Operational** | Security / IR team | Restore service, find root cause, prevent repeat | Enough to act | Fast; but collect as in §2.2–2.5 because it may become one of the others |
| **Administrative** | HR with security and legal | Policy breach by an employee or contractor; discipline | Usually balance of probabilities | Interviews, access logs, DLP records; employee privacy and works-council or local labour rules apply |
| **Criminal** | Police / prosecutors | Prosecute a crime | Beyond reasonable doubt | Strictest custody and admissibility (section 63 BSA certificate in India, §2.6); do not alert the suspect |
| **Civil** | Legal (often outside counsel) | Dispute between parties: damages, contract, IP | Balance of probabilities | Legal hold, e-discovery, privilege decisions early |
| **Regulatory** | A regulator or a body you must report to (CERT-In, the Data Protection Board under DPDP, RBI, SEBI, a foreign DPA) | Check compliance; impose orders or penalties | Set by the regulator | Deadlines for notification ([lesson 03](03-breach-notification-across-jurisdictions.md)); records of what you knew and when |

**How one becomes another.** A malware ticket (operational) shows an employee copying customer data to a personal drive (administrative). The data turns up for sale (criminal). A customer sues (civil). Personal data was involved, so the breach must be notified (regulatory). The same evidence must serve all five. That is why the rules in this lesson apply from the first minute: hash, keep custody, write contemporaneous notes, and **stop and ask legal** before interviewing staff, contacting the suspect, or changing the scope.

**AI cases follow the same path.** An agent that sends the wrong customer's records starts as an operational incident; it can become regulatory (DPDP breach), civil (customer harm) and, if an insider planted the instruction, criminal. Preserve the decision traces and tool logs from §2.9 with the same custody as a disk image.

---

## 3. From DBA to security

| DBA practice | Forensic practice |
|---|---|
| Redo log sequence numbers: a gap means lost changes | Custody log sequence and hash links: a gap means a missing entry |
| `RMAN VALIDATE` and checksums on backup pieces | Hashing evidence at every hand-off |
| Never `RESETLOGS` before you know what you need | Never reboot or reimage before memory and volatile data are collected |
| Restore to a test server to investigate a bad change | Analyse a verified copy, never the original |
| Retention policy on archived logs | Legal hold that suspends that policy |

---

## 4. Hands-on: custody chain and order of volatility

```bash
.venv/Scripts/python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/demo.py
```

Real output, part (b):

```text
=== (b) EVIDENCE: hashing, chain of custody, order of volatility ===
  seq 1 2026-12-04T22:20:00 ACQUIRED    EV-001 by analyst.priya  sha256 0678ccd26761...  link 00000000
  seq 2 2026-12-04T22:35:00 ACQUIRED    EV-002 by dba.ravi       sha256 ca483758c7d7...  link 6b23d493
  seq 3 2026-12-05T09:00:00 TRANSFERRED EV-001 by analyst.priya  sha256 0678ccd26761...  link 381272a3
  seq 4 2026-12-05T09:05:00 VERIFIED    EV-001 by forensics.lab  sha256 0678ccd26761...  link c44f7a23
  verify_chain (intact): OK, no problems
  EV-002 re-hash after someone 'tidied' the export: MISMATCH
  after editing entry 2: ['seq 2: entry edited after it was written (entry_hash mismatch)', 'seq 5: dba.ravi handed over EV-002 but custodian was someone.else']
  after deleting entry 3: ['seq 4: sequence gap (expected 3) - entry missing or reordered', 'seq 4: broken link - prev_hash does not match the previous entry']

  order of volatility plan:
    1. [rank 2] Capture RAM of WS-101
    2. [rank 2] List network connections
    3. [rank 3] Pull container /tmp before the pod is rescheduled
    4. [rank 3.5] Copy Oracle archived redo logs before RMAN deletes them
    5. [rank 3.5] Export CloudTrail event history
    6. [rank 4] Image the laptop disk
    7. [rank 4] Snapshot EBS volume of app-01
    8. [rank last] Power off WS-101
    warning: 'Power off WS-101' before ['Capture RAM of WS-101', 'List network connections', 'Pull container /tmp before the pod is rescheduled']: volatile evidence would be lost
    warning: 'Export CloudTrail event history' ages out in 20 h: moved ahead of disk imaging
    warning: 'Copy Oracle archived redo logs before RMAN deletes them' ages out in 6 h: moved ahead of disk imaging
```

### How to read this

- **The `link` column is the chain.** Entry 2 stores the first 8 characters of entry 1's hash (`6b23d493...`), and so on. Deleting entry 3 leaves entry 4 pointing at a hash that no longer exists: a broken link *and* a sequence gap.
- **Editing entry 2 is caught twice**: its own hash no longer matches, and the later hand-off by `dba.ravi` no longer makes sense because the log now says someone else acquired it.
- **The "tidied" export.** Someone appended a row to the audit export after intake. The file looks fine; the hash says it is not the evidence that was collected. The `MISMATCH` entry is itself recorded, so the problem cannot be hidden later.
- **The plan reorders the analyst's list.** Memory and connections first, then the container's temporary files, then the two sources that age out within a day, then disks. Power off is moved to the end with a warning.

### Break it yourself

1. Change the CloudTrail step's `retention_hours` to 2000. Where does it move, and why?
2. Add a step `Step("Reimage WS-102", "reimage")` at the start. What warning do you get?
3. In a copy of the log, recompute `entry_hash` after editing entry 2 (as a careful attacker would). What does `verify_chain` report now? What does that tell you about storing the latest hash somewhere else (a ticket, a WORM bucket, a signed email)?

---

## 5. Three realistic scenarios

1. **The help desk reimaged the infected laptop before the SOC asked for it.** *Response:* record what was lost, collect what remains (EDR telemetry, proxy logs, mailbox), and add "do not reimage without SOC approval" to the help-desk runbook.
2. **Cloud instance with a crypto-miner; the attacker still has console access.** *Response:* snapshot the volume and copy it to the forensic account first, revoke the access ([module 14](../14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md)), then isolate with a security group. Terminating would destroy the evidence and alert the attacker.
3. **Data exfiltration from an Oracle database; archived logs older than 24 hours are deleted nightly.** *Response:* suspend the deletion policy under legal hold, copy and hash the archived logs and the audit trail export, mine them on a restored copy, and note the actions in the custody log.

---

## 6. Common mistakes

- Rebooting or powering off "to be safe" before memory is collected.
- Running analysis tools from the suspect system, or browsing its files with the system's own shell.
- Copying evidence without hashes, or recording hashes in a spreadsheet anyone can edit.
- Storing cloud snapshots in the compromised account.
- Forgetting time zones; mixing UTC, IST and local server time in one timeline.
- Letting retention jobs delete logs and archived redo during the investigation.
- Asking the AI assistant to explain what it did and putting its answer in the report as fact.
- Recording the deployment alias ("latest") instead of the resolved model version, so the incident cannot be reproduced later.
- Spending the first hours of an incident on "who is it?" instead of containment.

---

## 7. Interview questions

<details><summary><b>Q1. What is the order of volatility, and how does cloud change it?</b></summary>Collect what disappears first: memory, processes and network state, then temporary files, then disks, then logs and archives (RFC 3227). In the cloud, retention matters too: a log source that ages out in hours can be more volatile than a volume snapshot, and ephemeral containers can vanish at any time.</details>

<details><summary><b>Q2. Why hash evidence, and when?</b></summary>To show the item has not changed since collection. Hash at acquisition, record it in the custody log, and re-hash before analysis and after each transfer. SHA-256 is the default; add MD5 or SHA-1 only if a process requires them.</details>

<details><summary><b>Q3. What is in a chain-of-custody record?</b></summary>Item ID and description, source, hash, who acquired it, when and why, then every transfer (from, to, when, why) and every verification, ideally in an append-only, tamper-evident log.</details>

<details><summary><b>Q4. How do you collect evidence from a compromised EC2 instance?</b></summary>Keep it running; isolate it with a restrictive security group; capture memory with EDR or a trusted tool if needed; snapshot the volumes and copy them to a separate forensic account; export CloudTrail, VPC flow logs and relevant service logs; record instance metadata; hash everything; only then consider stopping it.</details>

<details><summary><b>Q5. What is a legal hold, technically?</b></summary>An instruction to preserve information relevant to expected litigation or investigation. Technically you suspend deletion: retention policies, log rotation, backup expiry, mailbox cleanup, archived redo deletion. Then you record what was changed and when.</details>

<details><summary><b>Q6. As a DBA, what database evidence would you preserve after suspected data theft?</b></summary>The audit trail (unified audit or equivalent), listener logs, archived redo logs (LogMiner can reconstruct changes), alert log and traces, and backups from before the intrusion. Copy and hash them, suspend deletion policies, and analyse on a restored copy rather than production.</details>

<details><summary><b>Q7. When would you involve law enforcement?</b></summary>When leadership and legal decide, typically for extortion, fraud with money lost, threats to safety, or when the law requires it. Preserve evidence to a standard police can use, and get any request to delay notification in writing.</details>

<details><summary><b>Q8. An AI agent emailed customer data to the wrong person. What evidence do you collect first?</b></summary>The volatile and mutable parts first: the session trace or thread export, gateway and guardrail logs with short retention, and snapshots of the vector index and long-term memory (they change with every chat), all hashed. Then the configuration at that time: resolved model version, system prompt version, tool manifest, guardrail policy (exact Git commits). The tool backend's own log of the send is the best witness of what happened; the model's explanation of itself is not evidence. Then I replay the input N times on the same versions to report a reproduction rate.</details>

<details><summary><b>Q9. When does attribution matter in an incident?</b></summary>Only when a decision depends on it: a law-enforcement referral, whether an extortion payment could reach a sanctioned party, an insurance claim, how long to monitor for a return, or what to share with partners. It never delays containment. I write it with a confidence level and the evidence layers (technical, behavioural, context), and I treat an ATT&CK group match as "consistent with", because group definitions overlap and tools are shared.</details>

<details><summary><b>Q10. Name the investigation types and explain how one becomes another.</b></summary>Operational (restore and fix), administrative (employee policy breach), criminal (police, beyond reasonable doubt), civil (dispute between parties) and regulatory (a regulator's inquiry or a mandatory notification). A malware case can show insider data theft (administrative), the data can be sold (criminal), a customer can sue (civil) and the breach must be notified (regulatory). So I collect evidence to the strictest standard from the first minute and ask legal before interviews or scope changes.</details>

<details><summary><b>Q11. How would you show that a competitor's model was copied from yours?</b></summary>With evidence planned in advance: watermark answers or fingerprint queries planted in our model's outputs, then a test of the suspect model's public outputs against the watermark log, with legal approval. The result is probabilistic ("likely derived", with the match rate against an independent baseline), it may weaken after fine-tuning, and the queries and responses are kept with hashes and custody like any other evidence.</details>

---

## 8. Checklist

- [ ] I can list the order of volatility and adjust it for log retention.
- [ ] I ran part (b) and explained both tamper detections.
- [ ] I can describe a cloud evidence collection without terminating anything.
- [ ] I listed the database evidence I would preserve and how.
- [ ] I know who issues a legal hold in my organisation.
- [ ] For one AI system I use, I can name where the resolved model version, the decision trace and the tool-call log are recorded, and how long each is kept.
- [ ] I can say when attribution is worth the effort and write it with a confidence level.
- [ ] I can name the five investigation types and give an example of one turning into another.

---

## 9. References

- NIST SP 800-86: https://csrc.nist.gov/pubs/sp/800/86/final
- RFC 3227: https://www.rfc-editor.org/rfc/rfc3227
- ISO/IEC 27037: https://www.iso.org/standard/44381.html
- SWGDE best-practice documents: https://www.swgde.org/
- AWS Security Incident Response Guide (forensics in AWS): https://docs.aws.amazon.com/whitepapers/latest/aws-security-incident-response-guide/
- CERT-In Directions of 28 April 2022 (logs, NTP): https://www.cert-in.org.in/
- Indian Cyber Crime Coordination Centre portal: https://cybercrime.gov.in/
- MITRE ATT&CK Groups (activity clusters, overlapping definitions, associated groups as best-effort matches): https://attack.mitre.org/groups/
- US ODNI, Intelligence Community Directive 203, *Analytic Standards* (confidence and estimative language): on the ODNI website, search "ICD 203"
- US Treasury OFAC, advisory on potential sanctions risks for facilitating ransomware payments (check the current version on the OFAC website)
- In this repo: [decision traces and reperformance](../../07-ai-governance/09-auditing-ai-systems.md) · [AI incident management](../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#24-ai-incident-management) · [model extraction and watermark evidence](../../02-llm-security/model-threats/README.md#23-model-extraction-and-theft-llm062026)
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World* (Omar Santos, 4th ed., Pearson), chapter 9: "What Happened? Investigation and Evidence Handling", "Working with Law Enforcement" and "Understanding Digital Forensic Analysis".
