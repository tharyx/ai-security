# 04. Detection engineering with AI: generate, validate, reject, review

> **Module:** 15 · AI for Security Operations · **Week:** 19 · **Time:** ~6 hours
> **You will:** use a model to draft Sigma, KQL, SPL and YARA from a plain description, then run every draft through a validator that checks fields, ATT&CK tags, true and false positives on labelled logs, and benign files, and send only the survivors to human peer review.
> **Certification map:** SC-200 (analytics rules, KQL); Splunk Core Certified Power User topics (searches); CySA+ (detection and analysis); Sigma, YARA; detection-as-code.
> **Lab:** [`lab/detection_gen.py`](lab/detection_gen.py).

---

## In one minute

- AI writes a decent first draft of a rule in seconds. It also **invents field names**, **writes over-broad logic** and **tags invented techniques**.
- The validator pipeline: **parse → required keys → fields exist in the schema → ATT&CK tags exist → run on labelled logs → precision and recall thresholds → convert to KQL/SPL → human peer review**. Nothing auto-deploys.
- In the lab, 5 AI-drafted Sigma rules go in; **2 are accepted**, 3 are rejected (hallucinated field `CommandLineArgs`, an "any PowerShell" rule with precision 0.30, an invented tag `T1204.099`). After a one-line human fix, both broken ones pass.
- YARA drafts are tested against **benign files** (goodware) as well as samples. Two of three AI-style YARA rules fire on benign documents.
- Sigma basics, testing and detection-as-code are in [module 06, lesson 02](../06-siem-sentinel-splunk/02-detection-engineering.md); this lesson adds the AI-specific checks.

---

## 1. Why it matters in a SOC / cloud-security job

Every SOC has a backlog: "we should detect X". AI turns a sentence into a Sigma rule, a KQL query and an SPL search before your coffee cools. If you deploy that output as-is, you get one of three outcomes: a rule that never fires (wrong field), a rule that fires all day (too broad), or a rule that looks fine in the ATT&CK coverage report but maps to nothing (invented tag). Detection engineers who can **generate and validate** at speed are in demand.

---

## 2. Understand it

### 2.1 Where AI helps and where it fails

| Helps | Fails |
|---|---|
| First draft from a description or a threat report | Field names that are not in *your* schema (`CommandLineArgs`, `process.args` in the wrong product) |
| Translating between Sigma, KQL, SPL and EQL | Operator meaning (KQL `has` is a whole-term match; `contains` is a substring) |
| Explaining an existing rule to a new analyst | Over-broad logic ("any PowerShell") with no filter |
| Suggesting false-positive filters to test | Invented or wrong ATT&CK tags |
| Writing test cases: benign and malicious examples | Assuming case sensitivity, path formats, or log sources you do not collect |
| Documenting rules (description, falsepositives, references) | Outdated syntax for your SIEM version |

### 2.2 The validator pipeline

```text
description --> model draft (Sigma YAML)
            --> parse (does it load?)
            --> required keys: title, logsource, detection.condition, level, tags, falsepositives
            --> every field exists in the schema for the logsource
            --> every attack.tNNNN tag exists in the ATT&CK catalog
            --> run on labelled logs: TP, FP, FN  -> precision >= 0.8, recall >= 0.8
            --> convert to KQL and SPL (lab converter; pySigma in real life)
            --> status: "ACCEPTED -> ready for peer review"   or   "REJECTED" with reasons
```

Structural failures stop the pipeline **before** the rule runs. A rule with a hallucinated field would silently match nothing in a real SIEM, which is worse than an error.

### 2.3 Precision and recall, in SOC words

| Measure | Formula | SOC meaning |
|---|---|---|
| **Precision** | TP / (TP + FP) | Of the alerts this rule raises, how many are real? Low precision = alert fatigue |
| **Recall** | detected attacks / all attacks of this technique in the test data | Of the attacks we know about, how many does it catch? Low recall = misses |

In the lab, precision counts any malicious event as a true positive (a rule that catches a *different* attack is not wrong), and recall is measured only against events labelled with the rule's own technique.

Caveats you must say out loud:

- A small labelled set proves little. Twenty events are a smoke test, not a guarantee.
- Production volume matters: precision 0.95 on 10,000 events a day is still 500 false alerts. Run new rules in **audit mode** (log, do not alert) for a week and count.
- Recall on lab data does not cover evasions you did not include. Add variants (case, spacing, abbreviations).

### 2.4 Sigma to KQL and SPL

The lab converts its common schema to real-looking queries with a field map (`fixtures/log_schema.json`):

| Lab field | KQL (Defender XDR `DeviceProcessEvents`) | SPL (Sysmon in Splunk) |
|---|---|---|
| `process` | `FolderPath` | `Image` |
| `parent_process` | `InitiatingProcessFolderPath` | `ParentImage` |
| `command_line` | `ProcessCommandLine` | `CommandLine` |
| `user` | `AccountName` | `User` |
| `host` | `DeviceName` | `Computer` |

Field names depend on your product and add-on version; check your own schema. In real work use **pySigma** (`sigma-cli`) with the backend and processing pipeline for your SIEM, then still test the output. More KQL and SPL in [module 06, lesson 05](../06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md).

### 2.5 YARA drafts and the goodware test

YARA matches strings and byte patterns in files. YARA-X is the newer Rust implementation from the VirusTotal team (check its compatibility notes before migrating rules). AI drafts YARA quickly, and usually too loosely: one common word (`"invoice"`, `"http"`) is enough to fire on half your documents.

Rules for AI-drafted YARA:

- Test against **malicious samples and a goodware corpus** (clean files of the same type from your estate). Any goodware hit is a rejection.
- Prefer **combinations** (`$a and $b`, `2 of them`) over single weak strings.
- Never download live malware to test. Use your sandbox team's corpus or, as in this lab, harmless text files with marker strings.

### 2.6 Peer review checklist for an AI-drafted rule

| Check | Question |
|---|---|
| Intent | Does the rule detect the behaviour in the request, not just a keyword? |
| Fields | Are all fields in our schema, with the right case and path format? |
| Logic | Any filter that is too wide (`contains "a"`), any `or` that should be `and`? |
| Evasion | Abbreviations (`-e`, `-ec` for `-EncodedCommand`), case, extra spaces, renamed binaries? |
| Tags | Real ATT&CK technique, right sub-technique, pinned version? |
| Tests | TP, benign, boundary and evasion cases committed with the rule? |
| Volume | Audit-mode count per day acceptable? |
| Ownership | Who tunes it, and what is the triage playbook? |

Then merge through the detection-as-code pipeline ([module 06, lesson 02, section 2.5](../06-siem-sentinel-splunk/02-detection-engineering.md#25-detection-as-code)).

---

## 3. From DBA to security

| DBA practice | Detection practice |
|---|---|
| A query that references a missing column fails at parse | A rule that references a missing field must fail at validation, not run silently |
| `WHERE 1=1` returns the whole table | "Any PowerShell" returns half the estate |
| Test the query on a copy of production data | Test the rule on labelled logs, then audit mode |
| Code review for every DDL change | Peer review for every rule change |

---

## 4. Hands-on

### 4.1 Run the generator and validator

```bash
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/demo.py
```

Real output (part c):

```text
- ask: Detect PowerShell started with an encoded command
  rule: PowerShell started with an encoded command | precision 1.00 recall 1.00 (TP 3 FP 0 FN 0) | ACCEPTED -> ready for peer review
    KQL: DeviceProcessEvents
         | where (FolderPath endswith @"\powershell.exe" and (ProcessCommandLine contains @" -enc" or ProcessCommandLine contains @" -encodedcommand")) and not (InitiatingProcessFolderPath endswith @"\ccmexec.exe")
    SPL: index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image="*\\powershell.exe" (CommandLine="* -enc*" OR CommandLine="* -encodedcommand*")) NOT (ParentImage="*\\ccmexec.exe")
- ask: Detect an LSASS memory dump using comsvcs.dll
  rule: LSASS dump through comsvcs.dll | precision 1.00 recall 1.00 (TP 2 FP 0 FN 0) | ACCEPTED -> ready for peer review
    (KQL and SPL lines for this rule omitted here)
- ask: Detect certutil downloading files from the internet
  rule: Certutil downloading a remote file | precision n/a recall n/a (TP 0 FP 0 FN 0) | REJECTED
    reason: field(s) not in schema: CommandLineArgs (hallucinated or wrong table)
- ask: Detect suspicious PowerShell
  rule: Suspicious PowerShell | precision 0.30 recall 1.00 (TP 3 FP 7 FN 0) | REJECTED
    reason: precision 0.3 < 0.8 (7 benign events matched): over-broad
- ask: Detect Office applications spawning a command shell
  rule: Office application spawning a shell | precision n/a recall n/a (TP 0 FP 0 FN 0) | REJECTED
    reason: technique tag not in catalog: T1204.099 (invented ID?)

YARA-like rules over harmless sample files:
  LAB_InvoiceDropper_Marker   hits ['sample_A_dropper_marker.txt', 'sample_B_dropper_variant.txt'] -> ACCEPT
  LAB_Domain_Only             hits ['benign_awareness_note.txt', 'sample_B_dropper_variant.txt'] -> REJECT matches 1 benign file(s): would fire on goodware; recall 0.50 < 0.8
  LAB_Invoice_Broad           hits ['benign_awareness_note.txt', 'benign_readme.txt', 'sample_A_dropper_marker.txt', 'sample_B_dropper_variant.txt'] -> REJECT matches 2 benign file(s): would fire on goodware
```

### 4.2 How to read this

- **Recall 1.00 is not enough.** "Suspicious PowerShell" catches every attack and seven admin scripts. That is the most common AI failure: correct but useless.
- **The SCCM filter works.** Two benign events run `powershell.exe -enc` under `CcmExec.exe`. The accepted rule excludes them (`test_filter_removes_sccm_but_matching_is_case_insensitive`), and still catches `-EnC` in mixed case.
- **Rejected is not dead.** `test_human_fixes_turn_rejected_rules_into_accepted_ones` renames `CommandLineArgs` to `command_line` and fixes the tag to `attack.t1204.002`. Both then pass with precision and recall 1.0. The AI saved typing; the human supplied correctness.
- **YARA:** the awareness note that *warns staff about* `invoice-update[.]example` matches the domain-only rule. Context matters; combine strings.
- **Peer review still finds things.** The accepted encoded-command rule misses `powershell -e <base64>` and `-ec`, because PowerShell accepts abbreviations of `-EncodedCommand`. Add those test events and fix the rule.

### 4.3 Break it yourself

1. Add a malicious event with `powershell.exe -e JABh...` to `fixtures/labelled_logs.json` (label `malicious`, technique `T1059.001`). Predict the new recall of the accepted rule (3 of 4 = 0.75, rejected). Then fix the rule.
2. Lower `MIN_PRECISION` to 0.25. The "any PowerShell" rule passes. Who would pay for that decision, and how?
3. Write your own request in `REQUESTS` and canned answer in `PROPOSALS` for "Detect rundll32 loading a DLL from a user-writable folder". Add benign and malicious events and make it pass.
4. Run with a local model (`AISEC_LLM_BACKEND=ollama`) by writing a small class that calls `aisec_lab.get_llm()` and returns its text to `validate_rule`. Count how often a real model's rule passes first time.

---

## 5. Practice platforms

- SigmaHQ rules repository: read ten rules in `rules/windows/process_creation/` and compare with what a model drafts for the same idea.
- Uncoder.IO or `sigma-cli` (pySigma) to convert Sigma to KQL and SPL; check the output on your lab data.
- TryHackMe **Sigma** and **YARA** rooms; Splunk BOTS datasets for testing SPL.
- Atomic Red Team in your **own** lab VM to generate true-positive telemetry. Only test systems you own or have written permission to test.

---

## 6. Three realistic scenarios

1. **A Sentinel analytics rule written by an AI assistant has been enabled for a month with zero alerts.** *Response:* check the fields: it used `CommandLine` (a Sysmon name) on `DeviceProcessEvents`. It never matched. Add a schema check to your CI and a "rule fired at least once in test" gate.
2. **An AI-drafted YARA rule quarantines the finance team's invoice templates.** *Response:* single-string rule, no goodware test. Roll back, add a goodware corpus to CI, require combinations.
3. **The ATT&CK coverage dashboard jumps from 40% to 55% after an AI rule sprint.** *Response:* validate tags and test results. Invented and wrong sub-technique tags inflate coverage. Count only rules that pass tests.

---

## 7. Common mistakes

- Deploying a rule because "the query ran without error".
- Measuring recall only and ignoring precision.
- Trusting AI field names without opening the schema.
- No evasion variants in tests.
- Counting ATT&CK coverage from tags, not from tested detections.
- Testing YARA only on malicious samples.

---

## 8. Interview questions

<details><summary><b>Q1. How would you use an LLM to write detection rules safely?</b></summary>Let it draft from a clear description with our schema in the prompt; then validate in code: parse, required keys, field existence, real ATT&CK tags, labelled true and false positive tests with precision and recall thresholds, conversion to the SIEM language, and human peer review before anything deploys.</details>

<details><summary><b>Q2. What is the most dangerous AI mistake in a detection rule?</b></summary>A non-existent field. The rule deploys, runs, and silently never matches, so the coverage report says "detected" while nothing is. A schema check prevents it.</details>

<details><summary><b>Q3. Explain precision and recall for a detection rule.</b></summary>Precision is the share of alerts that are real attacks (low means noise). Recall is the share of known attacks the rule catches (low means misses). You need both, measured on labelled data and checked for volume in audit mode.</details>

<details><summary><b>Q4. How do you convert Sigma to KQL or SPL in practice?</b></summary>With pySigma / sigma-cli and the backend for the SIEM, plus a processing pipeline that maps fields to your schema. Then test the converted query, because field mappings and operators differ by product.</details>

<details><summary><b>Q5. How do you test a YARA rule without handling malware?</b></summary>Use a corpus maintained by a malware team in an isolated environment, or harmless marker files for training, plus a goodware corpus of clean files. Any goodware hit fails the rule.</details>

<details><summary><b>Q6. What would you check in peer review of an AI-drafted rule?</b></summary>Intent vs keyword matching, schema fields, over-broad logic, evasions (case, abbreviations, renamed binaries), real ATT&CK tags, committed tests, expected daily volume and an owner with a triage playbook.</details>

<details><summary><b>Q7. Why does the lab never auto-deploy an accepted rule?</b></summary>Tests on a small labelled set do not cover production volume or evasions. "Accepted" means ready for a human reviewer and audit mode, not ready for production.</details>

---

## 9. Checklist

- [ ] I can draw the validator pipeline from memory.
- [ ] I can explain why each of the three rejected rules failed.
- [ ] I did "break it yourself" step 1 and fixed the rule.
- [ ] I converted one accepted rule with real pySigma or Uncoder and compared it with the lab output.
- [ ] I can write a five-line peer review comment for an AI-drafted rule.

---

## 10. References

- Sigma specification and rules: https://github.com/SigmaHQ/sigma-specification · https://github.com/SigmaHQ/sigma
- pySigma and sigma-cli: https://github.com/SigmaHQ/pySigma · https://github.com/SigmaHQ/sigma-cli
- YARA documentation: https://yara.readthedocs.io · YARA-X: https://virustotal.github.io/yara-x/
- Microsoft Defender XDR advanced hunting schema (DeviceProcessEvents): https://learn.microsoft.com/defender-xdr/
- Splunk Sysmon add-on field names: check your installed add-on's documentation.
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 9, section on using Sigma for incident response and threat hunting.
