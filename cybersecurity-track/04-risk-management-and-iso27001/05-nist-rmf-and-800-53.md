# 05 · NIST Risk Management Framework (RMF) and SP 800-53

> **Module:** 04 Risk Management and ISO 27001 · **Week:** 8 · **Time:** ~5 hours
> **You will:** walk the seven RMF steps of NIST SP 800-37 Rev. 2, categorise a system with FIPS 199, pick an SP 800-53B baseline, read SP 800-53 Rev. 5 control IDs and families, explain what is in an authorization package (SSP, SAR, POA&M) and who signs it, and check a package with a script the way an assessor would.
> **Maps to:** Security+ SY0-801 domain 5 (governance, risk, compliance) · CySA+ CS0-004 (vulnerability management and reporting: POA&M, compensating controls) · ISC2 CC domain 1 · background for FedRAMP, CMMC / SP 800-171 and US-client work
> **Lab:** [`lab/rmf_package_check.py`](lab/rmf_package_check.py) with the fake package [`lab/samples/rmf_package.json`](lab/samples/rmf_package.json)

---

## In one minute

- The **RMF** (NIST SP 800-37 Rev. 2, December 2018) is how US federal systems are secured and approved. Seven steps: **Prepare, Categorize, Select, Implement, Assess, Authorize, Monitor**.
- **Categorize** with FIPS 199: low, moderate or high impact for confidentiality, integrity and availability. The system's level is the **high-water mark** (the highest of the three).
- **Select** controls from the **SP 800-53 Rev. 5** catalogue (20 families, IDs like `AC-2`, enhancements like `AC-2(1)`), starting from the **SP 800-53B** low, moderate or high baseline (plus the privacy baseline), then tailor.
- **Authorize**: a senior official, the **authorizing official (AO)**, accepts the remaining risk and signs an **authorization to operate (ATO)**, based on the **SSP** (what is in place), the **SAR** (what the assessor found) and the **POA&M** (what will be fixed, by whom, by when).
- **Monitor** never stops: continuous monitoring and, where set up, ongoing authorization replace "an ATO every three years and nothing in between".
- You meet this outside the US government too: FedRAMP (US cloud), CMMC and SP 800-171 (defence suppliers), many US customers' security questionnaires, and as the most detailed free control catalogue to map anything else against.

---

## 1. Why it matters in a SOC / cloud-security job

- **Indian teams run US systems.** MSSPs, captive centres and SaaS companies in India operate systems for US federal or defence customers, or for cloud providers selling to them. Your tickets then carry control IDs (`AU-6`, `SI-4`, `RA-5`) and your fixes land in a POA&M.
- **SOC work is RMF evidence.** Log review (AU-6), monitoring (SI-4), incident handling (IR-4, IR-6), vulnerability scanning (RA-5) and flaw remediation (SI-2) are controls an assessor will test. Your SIEM queries, tickets and scan reports are the evidence.
- **Cloud inheritance.** When a workload runs on an authorized cloud, many controls (physical security PE-*, parts of SC-*) are **inherited** from the provider. Knowing what is inherited, hybrid or yours is the cloud-security engineer's daily question, and the same idea as the shared responsibility model in [lesson 04 §2.2](04-third-party-risk-bia-bcdr.md#22-shared-responsibility-in-the-cloud).
- **AI systems are next.** NIST's SP 800-53 control overlays for AI (project COSAiS, renamed COSIS in October 2026; IR 8605 and 8605A were initial public drafts in December 2026) tailor 800-53 controls for AI systems. The repo covers them in [08-ai-compliance lesson 03 §2.8](../../08-ai-compliance/03-control-mapping-and-evidence.md#28-nist-sp-800-53-control-overlays-for-ai-cosais-now-cosis).

---

## 2. Understand it

### 2.1 The seven steps

| Step | What happens (our words) | Main outputs | SOC / cloud person's part |
|---|---|---|---|
| **Prepare** | Set up roles, risk strategy, common controls and the system's boundary before work starts (added in Rev. 2) | Risk strategy, list of common controls, system boundary and inventory | Asset and data-flow inventory; which logging and monitoring are common services |
| **Categorize** | Decide how bad a loss of confidentiality, integrity or availability would be | FIPS 199 categorisation | Know which data types the system holds |
| **Select** | Pick the baseline, tailor it, decide which controls are common, hybrid or system-specific | Control list in the SSP | Say which controls the SIEM/EDR/cloud platform already provide |
| **Implement** | Build the controls and describe how each is done | SSP implementation statements | Configure logging, alerting, hardening; write how it works |
| **Assess** | An independent assessor examines, interviews and tests the controls (SP 800-53A Rev. 5) | Security assessment report (SAR) | Show the evidence; re-run queries for the assessor |
| **Authorize** | The AO weighs the remaining risk and decides | ATO (or denial), POA&M | Fix findings; give honest dates for POA&M items |
| **Monitor** | Track changes, re-assess controls on a schedule, report status | Continuous-monitoring reports, updated POA&M | Most of the SOC's daily work lives here |

### 2.2 Categorize: FIPS 199 and the high-water mark

FIPS 199 rates the **potential impact** of a loss of each security objective as **low**, **moderate** or **high**. NIST SP 800-60 helps map information types (for example "personnel records") to provisional impact levels.

Example: a claims portal holds personal and payment data (confidentiality **moderate**), wrong claims would cost money (integrity **moderate**), and a day offline is a nuisance (availability **low**). The system is **moderate** because the high-water mark is the highest of the three. Choosing the low baseline because "availability is low" is the classic error, and the lab's first finding.

> **From DBA to security.** It is the same reasoning as setting a database's protection mode by its most demanding need: a payments database that can tolerate an hour of downtime still needs the strictest data-protection settings, because confidentiality and integrity drive the choice, not the easiest of the three.

### 2.3 Select: SP 800-53 Rev. 5 families and SP 800-53B baselines

SP 800-53 Rev. 5 (September 2020, updated December 2020) is a **catalogue** of security and privacy controls in **20 families**. NIST released a minor update, **release 5.2.0**, on 27 August 2025 (new controls include SA-15(13), SA-24 and SI-2(7)); the baselines did not change. Read controls in the Rev. 5 catalogue or the CPRT online tool.

| ID | Family | ID | Family |
|---|---|---|---|
| AC | Access Control | PE | Physical and Environmental Protection |
| AT | Awareness and Training | PL | Planning |
| AU | Audit and Accountability | PM | Program Management |
| CA | Assessment, Authorization, and Monitoring | PS | Personnel Security |
| CM | Configuration Management | PT | PII Processing and Transparency |
| CP | Contingency Planning | RA | Risk Assessment |
| IA | Identification and Authentication | SA | System and Services Acquisition |
| IR | Incident Response | SC | System and Communications Protection |
| MA | Maintenance | SI | System and Information Integrity |
| MP | Media Protection | SR | Supply Chain Risk Management |

**Reading an ID.** `AC-2` is a base control (account management). `AC-2(1)` is **control enhancement** 1 of AC-2. NIST's machine-readable lists sometimes zero-pad (`SI-02(07)`); it is the same control as `SI-2(7)`. `AC-2.1` is not an 800-53 ID at all; it usually comes from someone mixing ISO-style numbering in.

**SP 800-53B** defines the **low, moderate and high** security baselines and a **privacy baseline** applied regardless of impact level. You start from the baseline that matches the categorisation, then **tailor**: scope out what does not apply (with a reason), add controls the risk needs, set organisation-defined parameters (for example how often AU-6 log review happens), and apply **overlays** (pre-built tailoring for a community or technology, such as the AI overlays).

**Common, hybrid and system-specific controls.** A *common* control is provided once for many systems (the corporate SIEM, a cloud provider's data-centre security) and *inherited*. A *hybrid* control is part common, part yours (the provider backs up the storage; you decide what is backed up and test restores). Every inherited control should name its provider and point at the provider's own authorization; "inherited from somewhere" is a finding.

| Framework | How it relates to 800-53 |
|---|---|
| NIST CSF 2.0 ([lesson 02](02-nist-csf-2.md)) | Outcomes; NIST publishes an official CSF 2.0 ↔ 800-53 Rev. 5 mapping as an informative reference |
| ISO/IEC 27001:2022 ([lesson 03](03-iso-27001-2022.md)) | Management system + 93 Annex A controls; mappings exist both ways. The SSP plays a role close to the SoA plus implementation statements |
| CIS Controls v8.1 ([lesson 02 §2.9](02-nist-csf-2.md#29-cis-controls-v81-and-implementation-groups)) | Prioritised actions; mapped to 800-53 and CSF by CIS |
| FedRAMP | US federal cloud authorizations, with baselines built on 800-53 Rev. 5 ([standards directory](../../cheat-sheets/11-standards-and-regulations-directory.md)) |
| SP 800-171 Rev. 3 / CMMC | Requirements for protecting controlled unclassified information in non-federal systems, derived from 800-53 (see the directory for the CMMC status) |

### 2.4 Implement and assess: SSP and SAR

- **System security plan (SSP):** system description and boundary, categorisation, and for every control its status (implemented, partially implemented, planned, inherited, not applicable) with a **how** statement and the responsible role. NIST's OSCAL format lets SSPs, catalogues, assessment results and POA&Ms be machine-readable, which is what makes scripted checks like the lab possible.
- **Assessment (SP 800-53A Rev. 5):** three methods, **examine** (documents, configurations, logs), **interview** (people) and **test** (try it). The assessor writes the **security assessment report (SAR)** with each control "satisfied" or "other than satisfied" and the risk of each weakness. Interview alone is weak evidence, exactly as in module 19's evidence rules.

### 2.5 Authorize: who decides, on what

The **authorizing official** is a senior manager who can accept risk for the organisation. They read the **authorization package** (SSP, SAR, POA&M, and an executive summary) and decide. Decisions include an **authorization to operate (ATO)**, an authorization to use (for a system or cloud service authorized by someone else), a common-control authorization, or a **denial**. The AO, not the system owner or the engineer, accepts residual risk. Authorizations used to run for a fixed period (often three years); Rev. 2 encourages **ongoing authorization** backed by continuous monitoring.

**POA&M (plan of action and milestones)** is the to-do list of weaknesses: for each item, the weakness, the control, where it came from (SAR finding, scan, incident, continuous monitoring), the owner, milestones with dates, the scheduled completion date, and status. A POA&M item with no owner or milestones, or that is months past its date and still "open", tells the AO the risk is not being managed. It is the RMF version of the risk register in [lesson 01](01-risk-concepts.md).

### 2.6 Monitor

Continuous monitoring (NIST SP 800-137 for the information security continuous monitoring programme) means: control assessments on a schedule, configuration and vulnerability scanning, log review, change impact analysis, POA&M updates, and status reports to the AO. For a SOC, AU-6 (audit record review), SI-4 (system monitoring), IR-4/IR-5/IR-6 (incident handling, monitoring, reporting) and RA-5 (vulnerability monitoring and scanning) are the controls you exercise every shift.

### 2.7 How to check an authorization package (yours, a vendor's, or an AI's)

1. **Recompute the categorisation.** High-water mark of C, I and A; baseline at least that level.
2. **Every control ID is real.** 20 families, `XX-n` or `XX-n(m)`; zero-padding is fine, ISO numbers are not.
3. **Every "planned" or "partially implemented" control has a POA&M item**, and every SAR finding that was not satisfied is either in the POA&M or explicitly risk-accepted.
4. **Every POA&M item has an owner, milestones and a believable date**; overdue open items are reported, not hidden.
5. **Only the AO accepts risk.** "Accepted by the system owner" is a governance failure.
6. **Inherited controls name their provider** and the provider's authorization covers the service you actually use.
7. **The authorization is current**, or ongoing authorization is in place with recent monitoring evidence.
8. **For AI-written SSP text**: check that each implementation statement describes *your* system (names, tools, frequencies), not generic text; ask for the evidence path for each statement; the RMF assessor will.

---

## 3. Hands-on

### Lab: check a fake authorization package

```bash
.venv/Scripts/python cybersecurity-track/04-risk-management-and-iso27001/lab/rmf_package_check.py
.venv/Scripts/python -m pytest cybersecurity-track/04-risk-management-and-iso27001 -p no:cacheprovider
```

Real output:

```text
System: CLAIMS-01  (FIPS 199 high-water mark: moderate; baseline claimed: low)
SSP controls: 12 in families AC, AU, CP, IA, PE, PT, SC, SI, SR
SAR findings: 3  POA&M items: 4
Findings (10):
  RMF-01  CLAIMS-01  baseline 'low' is below the FIPS 199 high-water mark 'moderate'
  RMF-08  SC-28      inherited control with no named common control provider
  RMF-02  AC-2.1     not a valid SP 800-53 Rev. 5 control ID
  RMF-02  XY-1       not a valid SP 800-53 Rev. 5 control ID
  RMF-03  AU-6       SSP says 'planned' but no POA&M item tracks it
  RMF-04  SAR-02     SAR finding on CP-9 is not in the POA&M
  RMF-05  POAM-002   no owner or no milestones
  RMF-06  POAM-003   open and past its scheduled completion 2026-09-30
  RMF-07  POAM-004   risk accepted by 'System Owner', not the authorizing official
  RMF-09  CLAIMS-01  authorization ended 2026-11-15 and ongoing authorization is not in place
```

How to read it:

- **RMF-01** decides everything else: at moderate, the baseline has many more controls than low, so the SSP is incomplete before you read a single row.
- **RMF-03 on AU-6** is the SOC's own gap: log review is "planned" and nobody is tracking it. **RMF-04 on CP-9** is the restore test that failed and was forgotten, the same lesson as CIS 11.5 and CSF RC.RP-03.
- **SI-02(07)** in the SSP and **SI-2(7)** in the POA&M are the same control; the checker normalises IDs, so it does not raise a false RMF-03.
- **RMF-07**: the system owner cannot accept their own risk. **RMF-09**: the ATO lapsed six weeks ago.

**Break it yourself.**

1. Set `"baseline": "moderate"` and re-run: RMF-01 goes away. Now list five moderate-baseline controls in the AU, IR and SI families that the SSP does not mention (look them up in SP 800-53B).
2. Add a POA&M item for AU-6 with an owner, two milestones and a date in 2027. RMF-03 disappears; do not let it disappear by deleting the SSP row.
3. Change POAM-004's `accepted_by` to the value of `authorizing_official` and see RMF-07 clear.

### By hand (no code)

Take one system you know (a database server you ran, a cloud app). Write its FIPS 199 categorisation with one sentence per objective, list ten controls with status (implemented / inherited / planned), and write two POA&M items with owner, milestones and dates. Ask a colleague to play AO.

---

## 4. Practice platforms

- NIST's SP 800-53 Rev. 5 and 800-53B pages and the CPRT online tool: browse AC, AU, IR, RA, SI first.
- NIST's OSCAL project pages and examples (machine-readable SSPs and POA&Ms).
- TryHackMe / HTB Academy: search "NIST", "compliance", "governance". There is little hands-on content for RMF; the lab above is the practice.

---

## 5. Realistic scenarios

**1. "Is log review done?"** *What happened:* the assessor asks for AU-6 evidence. *Do:* show the documented review frequency (an organisation-defined parameter), the analytics rules and the triage tickets for a sampled period, and who reviewed. If an AI triage skill does the first pass, show how humans review its verdicts (module 15 lesson 08).

**2. Inherited from the cloud.** *What happened:* the SSP marks SC-28 (protection of information at rest) as inherited. *Investigate:* is storage encryption really the provider's, or is it a hybrid control where key management is yours? *Do:* name the provider and its authorization for the services in use; record your part (customer-managed keys, key rotation) as the system-specific half.

**3. The POA&M nobody updates.** *What happened:* 40 open items, half past their dates. *Do:* re-baseline honestly with owners and new dates, close what is fixed with evidence, and raise the rest to the AO for decision. Hiding overdue items is worse than having them.

---

## 6. Common mistakes

- Choosing the baseline from the lowest or "average" impact instead of the high-water mark.
- Treating the ATO as permanent. Authorization expires or becomes ongoing with monitoring; it is never "done".
- Letting someone other than the AO accept risk.
- Marking controls "inherited" with no provider, or assuming the provider covers the whole control.
- POA&M items with no owner, no milestones, or dates that are moved every month without a reason.
- Mixing ID styles (`AC-2.1`, ISO's `A.5.15`, CSF's `PR.AA-05`) in the same control column.
- Copying generic, AI-written SSP statements that do not describe the real system.

---

## 7. Interview questions

<details><summary><b>Q1. Name the seven RMF steps.</b></summary>
Prepare, Categorize, Select, Implement, Assess, Authorize, Monitor (NIST SP 800-37 Rev. 2).
</details>

<details><summary><b>Q2. What is the high-water mark?</b></summary>
The system's overall impact level under FIPS 199: the highest of its confidentiality, integrity and availability ratings. It decides the SP 800-53B baseline.
</details>

<details><summary><b>Q3. What is the difference between SP 800-53 and SP 800-53B?</b></summary>
800-53 Rev. 5 is the catalogue of controls (20 families). 800-53B defines the low, moderate and high baselines and the privacy baseline you start from before tailoring.
</details>

<details><summary><b>Q4. What does AC-2(1) mean?</b></summary>
Control enhancement 1 of AC-2 (account management) in SP 800-53. The number in brackets is an enhancement of the base control.
</details>

<details><summary><b>Q5. What is in an authorization package?</b></summary>
The system security plan (what is implemented and how), the security assessment report (what the assessor found) and the POA&M (what will be fixed, by whom and when), usually with an executive summary. The AO decides on that basis.
</details>

<details><summary><b>Q6. Who can accept residual risk for a system under the RMF?</b></summary>
The authorizing official, a senior official accountable for the mission. Not the system owner, the engineer or the assessor.
</details>

<details><summary><b>Q7. What makes a good POA&M item?</b></summary>
A specific weakness, the control it affects, its source, an owner, milestones with dates, a scheduled completion date, resources, and a status kept current.
</details>

<details><summary><b>Q8. What is a common control, and what is a hybrid control?</b></summary>
A common control is provided once and inherited by many systems (for example a corporate SIEM or a cloud provider's physical security). A hybrid control is shared: part provided centrally, part implemented by the system.
</details>

<details><summary><b>Q9. How does SOC work show up in the RMF?</b></summary>
As evidence for controls such as AU-6 (log review), SI-4 (monitoring), IR-4/IR-6 (incident handling and reporting) and RA-5 (scanning), and as POA&M items from incidents and scans during continuous monitoring.
</details>

<details><summary><b>Q10. How would you check an SSP that an AI tool drafted?</b></summary>
Recompute the categorisation, validate every control ID, check each statement describes our real system and names an evidence source, check planned items have POA&M entries and inherited controls name a provider, and have the control owners confirm.
</details>

<details><summary><b>Q11. How do RMF and ISO 27001 compare?</b></summary>
Both are risk based. ISO 27001 certifies a management system with an SoA over 93 Annex A controls; the RMF authorizes a specific system using the 800-53 catalogue, an SSP and an AO's risk decision. Mappings exist between them.
</details>

---

## 8. Checklist

- [ ] I can name the seven RMF steps and the main output of each.
- [ ] I can categorise a system with FIPS 199 and pick the baseline by high-water mark.
- [ ] I can read 800-53 IDs and name the 20 families.
- [ ] I can explain SSP, SAR, POA&M, ATO and who signs.
- [ ] I ran `rmf_package_check.py` and can explain every finding.
- [ ] I can check an SSP or POA&M written by someone else (or an AI) with the §2.7 list.

## 9. References

- NIST SP 800-37 Rev. 2, *Risk Management Framework for Information Systems and Organizations* (December 2018): https://csrc.nist.gov/pubs/sp/800/37/r2/final · RMF steps overview: https://csrc.nist.gov/projects/risk-management/about-rmf
- NIST SP 800-53 Rev. 5, *Security and Privacy Controls for Information Systems and Organizations* (September 2020, updated December 2020; release 5.2.0 on 27 August 2025): https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- NIST SP 800-53B, *Control Baselines for Information Systems and Organizations*: https://csrc.nist.gov/pubs/sp/800/53/b/upd1/final
- NIST SP 800-53A Rev. 5 (assessment procedures), FIPS 199 (security categorisation), FIPS 200 (minimum security requirements), SP 800-60 (information types), SP 800-137 (continuous monitoring): search each on https://csrc.nist.gov
- NIST OSCAL (machine-readable catalogues, SSPs, assessment results and POA&Ms): https://pages.nist.gov/OSCAL/
- NIST COSIS (formerly COSAiS) SP 800-53 control overlays for AI: https://csrc.nist.gov/Projects/cosis

**Prev:** [04 · Third-party risk, BIA and BC/DR](04-third-party-risk-bia-bcdr.md) · **Back to:** [Module 04 overview](README.md)
