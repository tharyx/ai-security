# Cloud Security Roles, Tools and the Azure Certification Path

> **Module:** 00 Career Plan · **Week:** 15 (read before you start module 10; revisit when you choose your cloud exam) · **Time:** ~2 hours
> **You will:** tell the three cloud security roles apart by their daily work and tools, read a job description and know which role it really is, follow the current Azure certification path (with the exam changes checked in December 2026), see the AWS and GCP equivalents, and pick a 90-day plan for the role you want.
> **Lab:** none. Use the self-assessment table in section 10.

**Exam codes, names, prerequisites and dates change often. Section 5 says what was checked on the official pages on 27 December 2026. Treat everything else as "verify at source" before you pay.**

---

## In one minute

- There are three common cloud security roles. The **analyst** detects, investigates and reports. The **engineer** builds and automates controls. The **architect** designs the secure foundation that everything else sits on.
- Each role uses **five groups of tools**. The groups stay the same. The product names depend on the company's clouds, not on the job title.
- The common Azure path is **AZ-900 → SC-900 → AZ-104 → SC-500**, then one or more of **AZ-305, SC-300, SC-401, SC-200**, then **SC-100**.
- Checked changes: **AZ-500 retired on 31 August 2026. SC-500 (Cloud and AI Security Engineer Associate) replaces it.** SC-401 replaced SC-400 in 2025. SC-100 needs **one of SC-200, SC-300 or SC-500**. AZ-305 and SC-401 do **not** count towards it.
- **Your path:** SC-200 first (already in your plan), then SC-500 *or* AWS Security Specialty (SCS-C03) as your one cloud exam. SC-100 comes later. SC-200 already meets its prerequisite.

![Cloud security roles, tools and the Azure certification path](../../images/cyb-00-cloud-roles-and-azure-path.svg)

---

## 1. Why it matters

Your job title is "cloud security", but job adverts use the same words for very different work. One advert wants someone to triage GuardDuty findings at 02:00. Another wants someone to write Terraform modules and policy as code. A third wants someone to design landing zones and run threat-modelling workshops. If you do not know which one you are reading, you prepare for the wrong interview.

There is a DBA comparison. "DBA" covered three jobs too: the **operations DBA** watched alerts and fixed incidents, the **engineering DBA** automated builds, patching and backups, and the **data architect** designed schemas, high availability and standards. Cloud security splits the same way.

## 2. The three roles in one table

| | Cloud Security **Analyst** | Cloud Security **Engineer** | Cloud Security **Architect** |
|---|---|---|---|
| One-line job | Detect, investigate, report | Build and automate controls | Design the secure foundation |
| Main question | "Is this finding real, and what happened?" | "How do we stop this happening again, automatically?" | "What should every account and subscription look like on day one?" |
| Works mostly in | SIEM, cloud consoles, tickets | Git, IaC, pipelines, policy engines | Diagrams, decision records, reviews, frameworks |
| Output | Triaged incidents, timelines, reports | Merged pull requests, guardrails, auto-fixes | Reference architectures, standards, ADRs, risk decisions |
| Closest DBA job | Operations / on-call DBA | DBA automation engineer | Data architect |
| Closest track modules | [05 SOC](../05-soc-fundamentals/README.md), [06 SIEM](../06-siem-sentinel-splunk/README.md), [10 lessons 03 and 06](../10-cloud-security/03-cloud-logging-and-detection.md) | [10 lesson 05](../10-cloud-security/05-cspm-cnapp-iac-scanning.md), [06 AI DevSecOps](../../06-ai-devsecops/README.md), [guardrails](../../guardrails/README.md) | [10 lesson 01](../10-cloud-security/01-cloud-security-fundamentals.md), [17 Security programme](../17-security-program-and-policy/README.md), [guardrails](../../guardrails/README.md) |

In a small company one person does all three. In a large company they are separate teams, and the hand-offs between them are where things get lost (section 8).

## 3. Tools by role

The rows are the five tool groups for each role. The product names are examples from the source infographic, grouped by cloud. **The exact tools depend on the company's clouds, not the title.** Product names and features change, so verify each one at the vendor's site.

### 3.1 Analyst: detect, investigate, report

| Tool group | AWS | Azure | GCP / multi-cloud | What you do with it |
|---|---|---|---|---|
| Cloud threat detection | GuardDuty | Microsoft Defender for Cloud | Google Security Command Center (SCC) | Read the finding, check the identity and resource, decide true or false positive |
| SIEM and log search | Splunk (SPL) | Microsoft Sentinel (KQL) | Google SecOps | Pivot on user, IP, role, resource; build the timeline. See [module 06](../06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md) |
| Cloud audit logs | CloudTrail | Azure Activity Log + Entra ID sign-in logs | GCP Cloud Audit Logs | Answer "who did what, from where, with which credential". See [10 lesson 03](../10-cloud-security/03-cloud-logging-and-detection.md) |
| Posture and CNAPP | Security Hub CSPM | Defender CSPM | Wiz, Cortex Cloud | Check whether the attacked resource was already misconfigured |
| Ticketing and SOAR | ServiceNow, Jira | Sentinel playbooks (Logic Apps) | Cortex XSOAR | Record evidence, run the containment playbook, hand over |

### 3.2 Engineer: build and automate controls

| Tool group | Examples | What you do with it |
|---|---|---|
| Infrastructure as code (IaC) | Terraform, CloudFormation, Bicep; scanners Checkov and Trivy | Write secure modules; scan every pull request. See [06-ai-devsecops/terraform](../../06-ai-devsecops/terraform/README.md) |
| Identity and secrets | IAM Identity Center or Entra ID SSO, AWS KMS / Azure Key Vault, HashiCorp Vault | Remove long-lived keys; use SSO and short-lived roles; manage encryption keys |
| Policy as code | AWS SCPs, Azure Policy, OPA/Conftest, Kyverno | Block bad configurations before or at deployment. See [guardrails 06](../../guardrails/06-cloud-and-data-guardrails.md) |
| Pipelines and containers | GitHub Actions / GitLab CI gates, Trivy (image scanning), Falco (runtime) | Fail the build on critical findings; watch containers at runtime. See [06-ai-devsecops/cicd](../../06-ai-devsecops/cicd/README.md) |
| Automation | Python with Boto3 or the Azure SDK, EventBridge + Lambda auto-fixes, Azure Functions | Turn a repeated manual fix into code, with logging and a safe rollback |

### 3.3 Architect: design the secure foundation

| Tool group | Examples | What you do with it |
|---|---|---|
| Landing zones | AWS Control Tower, Azure landing zones, Google Cloud Foundation Toolkit | Define the account/subscription structure, central logging and baseline guardrails. See [10 lesson 01](../10-cloud-security/01-cloud-security-fundamentals.md#23-landing-zones) |
| Diagrams and docs | draw.io, Lucidchart, Confluence, ADR (architecture decision record) templates | Draw data flows and trust boundaries; record why a design was chosen |
| Threat modelling | Microsoft Threat Modeling Tool (STRIDE), OWASP Threat Dragon, IriusRisk | Find threats before build; turn each into a requirement |
| Frameworks and benchmarks | AWS Well-Architected, Microsoft Cloud Security Benchmark (MCSB), CIS Benchmarks | Measure designs against a known standard so the review is not opinion |
| Posture and governance | Defender CSPM attack paths, AWS Security Hub, AWS Audit Manager | See risk across the whole estate; produce evidence for audits ([module 17](../17-security-program-and-policy/README.md)) |

## 4. Role × daily tasks × tools × interview topics

| Role | Typical day | Tools you will touch | Interview topics to prepare |
|---|---|---|---|
| **Analyst** | Triage the overnight queue; investigate an "unusual API call" finding; check sign-ins for a flagged user; write the incident note; tune one noisy rule | Defender for Cloud / GuardDuty, Sentinel or Splunk, CloudTrail / Activity Log, Jira or ServiceNow | Walk through a leaked-access-key incident; KQL or SPL for "failed then successful sign-in"; control plane vs data plane; how you rule out a false positive; MITRE ATT&CK cloud techniques |
| **Engineer** | Review a Terraform pull request; write a policy that denies public storage; fix a failing pipeline gate; build an auto-remediation for open SSH; rotate a secret | Terraform, Checkov/Trivy, Azure Policy / SCPs, OPA, GitHub Actions, Python + SDK, Key Vault / KMS | Shift-left vs runtime controls; preventive vs detective guardrails; how to roll out a deny policy without breaking production; secrets in pipelines; safe auto-remediation (dry run, scope, rollback) |
| **Architect** | Design a landing zone for a new business unit; run a threat-model workshop; review a team's design against MCSB; write an ADR; present risk to leadership | draw.io, Confluence, Threat Modeling Tool / Threat Dragon, Well-Architected Tool, Defender CSPM attack paths | Shared responsibility; hub-and-spoke networking; identity as the perimeter; logging architecture; how you balance security against cost and speed; one design you changed after a review |

**For AI workloads** the same three roles apply: the analyst triages AI-related alerts ([module 14](../14-defending-against-ai-driven-attacks/README.md)), the engineer adds AI guardrails and pipeline gates ([guardrails](../../guardrails/README.md), [06-ai-devsecops](../../06-ai-devsecops/README.md)), and the architect designs where models, data and agents live. SC-500 now tests AI workload security directly (section 5).

## 5. The Azure certification path

### 5.1 The common path (from the source infographic)

```text
AZ-900  Azure Fundamentals
  -> SC-900  Security, Compliance, and Identity Fundamentals
  -> AZ-104  Azure Administrator Associate
  -> SC-500  Cloud and AI Security Engineer Associate
       +-> AZ-305  Azure Solutions Architect Expert
       +-> SC-300  Identity and Access Administrator Associate
       +-> SC-401  Information Security Administrator Associate
       +-> SC-200  Security Operations Analyst Associate
  -> SC-100  Cybersecurity Architect Expert
```

This is a common order, not a required one. Only two links are hard rules (section 5.2): **AZ-305 needs AZ-104**, and **SC-100 needs one of SC-200, SC-300 or SC-500**.

### 5.2 What was checked on 27 December 2026 (Microsoft Learn)

| Exam | Credential | Status found | Notes |
|---|---|---|---|
| AZ-900 | Azure Fundamentals | Active. Not on the retirement list | Optional. No prerequisite for anything |
| SC-900 | Security, Compliance, and Identity Fundamentals | Active. Not on the retirement list | Optional. No prerequisite for anything |
| AZ-104 | Azure Administrator Associate | Active | **Required before AZ-305 counts** (Solutions Architect Expert prerequisite) |
| **AZ-500** | Azure Security Engineer Associate | **Retired 31 August 2026.** It can no longer be earned or renewed | Old holders keep it on their transcript. It is not converted to SC-500 automatically (third-party sources; verify) |
| **SC-500** | **Cloud and AI Security Engineer Associate** | Active. Replaces AZ-500. 120 minutes | Tests identity, access and governance; storage, databases and networking; compute; posture management. The role description adds **securing AI solutions**. Microsoft says you should have practical Azure admin experience and strong Entra ID knowledge |
| SC-300 | Identity and Access Administrator Associate | Active | Counts towards SC-100 |
| SC-401 | Information Security Administrator Associate | Active (page updated October 2026) | **Replaced SC-400** in 2025 (most sources say 31 May 2025; verify). Covers Microsoft Purview: information protection, DLP, retention, insider risk, and protecting data used by AI. **Does not count towards SC-100** |
| SC-200 | Security Operations Analyst Associate | Active. Renew every 12 months. **English exam update on 19 January 2027** | Counts towards SC-100. Check the study guide for the January changes |
| AZ-305 | Azure Solutions Architect Expert | Active. English version updated 17 April 2026 | Needs AZ-104. **Does not count towards SC-100** |
| SC-100 | Cybersecurity Architect Expert | Active. **English exam update on 19 January 2027** | Prerequisite: **at least one of** SC-300, SC-200 or SC-500 |

Sources: the Microsoft Learn certification pages and the "Exam and assessment lab retirement" page (links in section 13). Not checked on official pages: exam prices in India, the exact SC-400 retirement day, and the claim that AZ-500 holders get no free move to SC-500. **Verify these before you pay.**

**Correction to the infographic:** it draws all four branches (AZ-305, SC-300, SC-401, SC-200) into SC-100. On the official page only **SC-200, SC-300 and SC-500** meet the SC-100 prerequisite. AZ-305 and SC-401 are useful branches, but they do not unlock SC-100.

### 5.3 What each step is for

| Step | What it proves | Skip it if |
|---|---|---|
| AZ-900 | You know Azure basics: regions, subscriptions, pricing, core services | You already work in Azure (your DevOps background covers most of it). Read the free path and skip the exam |
| SC-900 | You know the Microsoft security, identity and compliance vocabulary | You are going straight to SC-200 or SC-500. It is a cheap, quick badge if a manager asks for one |
| AZ-104 | You can run Azure: identity, storage, compute, networking, monitoring | You only need SC-200. Take it if you want AZ-305, or if SC-500 labs feel hard because you lack admin practice |
| SC-500 | You can implement security controls across Azure, hybrid and AI workloads | Your employer is AWS-first. Then take AWS Security Specialty instead |
| SC-200 | You can run Sentinel and Defender XDR as a SOC analyst | Never for you. It is the job |
| SC-300 | You can manage Entra ID, Conditional Access, PIM, app access | You are not on the identity team. Read [10 lesson 02](../10-cloud-security/02-cloud-identity.md) instead |
| SC-401 | You can protect data with Purview: labels, DLP, insider risk | You do not own data protection. As an ex-DBA it is a natural later option |
| AZ-305 | You can design Azure infrastructure | You are not aiming at architecture |
| SC-100 | You can design a security strategy across identity, SecOps, data, AI and infrastructure | You have less than about two years in security. It is an expert design exam, so do it later |

## 6. AWS and GCP equivalents (brief; verify at source)

Each cloud has a different exam structure, so a line-by-line match is not possible. This is the closest match by purpose.

| Purpose | Azure | AWS | Google Cloud |
|---|---|---|---|
| Cloud fundamentals | AZ-900 | Certified Cloud Practitioner | Cloud Digital Leader |
| Security fundamentals | SC-900 | No exam. Free AWS Skill Builder security learning plan | No exam. Free Google Cloud security learning paths |
| Administration / operations | AZ-104 | **CloudOps Engineer - Associate** (SOA-C03; renamed from SysOps Administrator in September 2025, per AWS) | Associate Cloud Engineer |
| Security engineer | **SC-500** | **Certified Security - Specialty (SCS-C03**, current since December 2025 per AWS) | Professional Cloud Security Engineer |
| Security operations | SC-200 | No separate exam. Detection and response sit inside SCS-C03 | **Professional Security Operations Engineer** (launched 2025; Google SecOps, SCC, threat intel) |
| Architect | AZ-305, SC-100 | Solutions Architect - Associate / Professional | Professional Cloud Architect |

Vendor-neutral options: **ISC2 CCSP** (cloud security, needs experience) and **CCSK** from the Cloud Security Alliance. The [roadmap](01-certification-roadmap.md#74-cloud-security-sc-500-or-aws-certified-security---specialty) already lists CCSP as "later".

## 7. Your personal path

You are an ex-Oracle DBA with DevOps experience, now working in cloud security and SOC. The [certification roadmap](01-certification-roadmap.md) and the [24-week plan](04-24-week-plan.md) put **SC-200 at week 14** and **one cloud exam after week 24**. This lesson keeps that plan. Both now name **SC-500** as the Azure cloud-security exam, because AZ-500 retired on 31 August 2026.

| Order | Exam | When (from the 24-week plan) | Take the exam? | Why, for you |
|---|---|---|---|---|
| 1 | Security+ | Week 21 | Yes | HR keyword (unchanged; see the roadmap) |
| 2 | **SC-200** | Week 14 (buffer to 16) | **Yes, first** | Matches your SOC work. It also meets the SC-100 prerequisite later |
| 3 | AZ-900, SC-900 | Weeks 15-16, alongside module 10 | Optional | Read the free Microsoft Learn paths in a few evenings. Sit SC-900 only if your employer pays or wants a quick badge |
| 4 | AZ-104 topics | Weeks 15-17 | Optional exam | SC-500 assumes admin practice. Your DevOps work covers a lot, so do the labs and sit the exam only if you want AZ-305 later |
| 5 | **SC-500** *or* **AWS SCS-C03** | Weeks 25-30 | **Yes, one** | Pick the employer's main cloud. SC-500 also covers AI workloads, which fits this repo's AI security track |
| 6 | SC-401 | Months 9-12 (optional) | If you own data protection | Your DBA background makes data classification and DLP a strong niche ([17 lesson 03](../17-security-program-and-policy/03-assets-classification-and-dlp.md)) |
| 7 | SC-100 | Month 18 or later | Later | Expert design exam. Take it once you have led a few real cloud security designs |

**Budget rule:** the roadmap's budget table still applies. SC-500 should cost about the same as AZ-500 did (Microsoft says the price depends on your country; verify in INR before booking). Ask your employer for vouchers, and look for Microsoft event discounts.

## 8. Scenarios

1. **Reading a job advert.** A role is titled "Cloud Security Engineer", but the duties are "monitor Defender for Cloud alerts, investigate incidents in Sentinel, raise tickets". *Meaning:* this is an analyst role with an engineer title. *Do:* prepare SC-200 topics, a cloud incident walk-through ([10 lesson 06](../10-cloud-security/06-cloud-incident-response.md)) and KQL. Mention IaC only as a plus.
2. **The hand-off gap.** At 02:00 the analyst sees a storage account made public and closes the incident after making it private again. Two weeks later the same account is public again, because a Terraform pipeline re-applied the old setting. *Lesson:* the analyst fixes the instance, the engineer fixes the source (the IaC module plus a deny policy), and the architect makes sure the landing zone blocks it everywhere. A good incident note always ends with "who owns the permanent fix?". See the guardrail layers in [guardrails 07](../../guardrails/07-which-guardrail-when.md).
3. **Choosing your exam.** Your company runs Azure for production and has one small AWS account for a data team. *Do:* SC-500 as your cloud exam. Learn the AWS logs (CloudTrail, GuardDuty) from [module 10](../10-cloud-security/README.md) without sitting the AWS exam.

## 9. 90-day plans by role

Each plan assumes about 10 hours a week next to work. Every block ends with something you can show, which you can add to the [portfolio (module 13)](../13-profile-and-portfolio/README.md).

### 9.1 Analyst

| Days | Learn | Build or do | Proof |
|---|---|---|---|
| 1-30 | Cloud audit logs and sign-in logs; KQL/SPL basics; the detection services ([06](../06-siem-sentinel-splunk/README.md), [10 lesson 03](../10-cloud-security/03-cloud-logging-and-detection.md)) | Run the module 10 lab; write 15 hunting queries in a trial Sentinel workspace | Query pack with a one-line purpose for each query |
| 31-60 | Cloud incident response; ATT&CK cloud techniques ([10 lesson 06](../10-cloud-security/06-cloud-incident-response.md)); AI-driven attacks ([14](../14-defending-against-ai-driven-attacks/README.md)) | Write playbooks for leaked keys, a public bucket and a risky sign-in; build one Sentinel playbook | Three playbooks plus one automated enrichment |
| 61-90 | AI in the SOC ([15](../15-ai-for-security-operations/README.md)); evidence and reporting ([18](../18-incident-forensics-and-regulatory-compliance/README.md)) | Investigate a full simulated incident end to end; book SC-200 | Incident report with timeline, impact, root cause and owner of the permanent fix |

### 9.2 Engineer

| Days | Learn | Build or do | Proof |
|---|---|---|---|
| 1-30 | IaC security and scanning ([10 lesson 05](../10-cloud-security/05-cspm-cnapp-iac-scanning.md), [06-ai-devsecops/terraform](../../06-ai-devsecops/terraform/README.md)) | A Terraform module for a private storage account and a private network; Checkov in a pipeline | Repo where the pipeline fails on a public bucket |
| 31-60 | Policy as code; identity and secrets ([guardrails 06](../../guardrails/06-cloud-and-data-guardrails.md), [10 lesson 02](../10-cloud-security/02-cloud-identity.md)) | Azure Policy (or an SCP) that denies public storage; move one app from keys to managed identity | Policy in audit mode, then deny, with a short rollout note |
| 61-90 | Pipelines, containers, runtime ([06-ai-devsecops/cicd](../../06-ai-devsecops/cicd/README.md), [runtime-security](../../06-ai-devsecops/runtime-security/README.md)) | An auto-remediation function for open SSH (dry run first), with logging; study for SC-500 | Function plus tests plus a write-up on scope, rollback and the alert it raises |

### 9.3 Architect

| Days | Learn | Build or do | Proof |
|---|---|---|---|
| 1-30 | Shared responsibility, landing zones, Well-Architected, MCSB, CIS ([10 lesson 01](../10-cloud-security/01-cloud-security-fundamentals.md)) | Draw your company's current cloud layout with trust boundaries | One diagram plus a list of the top five gaps |
| 31-60 | Threat modelling; defence in depth ([03 lesson 07](../03-security-foundations/07-defense-in-depth-and-control-testing.md)); the guardrails stack ([guardrails 10](../../guardrails/10-ai-guardrails-stack.md)) | Threat-model one real application with STRIDE; write two ADRs | Threat model plus ADRs, each linking a threat to a control |
| 61-90 | Security programme and governance ([17](../17-security-program-and-policy/README.md)); regulation ([18](../18-incident-forensics-and-regulatory-compliance/README.md)) | Target landing-zone design: identity, logging, network, policy baseline, AI workload zone | Ten-slide design review you could present to leadership |

## 10. Self-assessment (optional)

Score each line from 0 to 2: 0 = never done it, 1 = done it with help, 2 = can do it alone and explain it. A total under 10 for a role means start that role's days 1-30.

| # | Skill | Role | Score (0-2) | Evidence (link or note) | Fix it in |
|---|---|---|---|---|---|
| 1 | Find who made an API call, from which IP, with which credential | Analyst | | | [10 lesson 03](../10-cloud-security/03-cloud-logging-and-detection.md) |
| 2 | Write a KQL or SPL query for "many failures, then a success" | Analyst | | | [06 cheat sheet](../06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md) |
| 3 | Run the first hour of a leaked-key incident | Analyst | | | [10 lesson 06](../10-cloud-security/06-cloud-incident-response.md) |
| 4 | Explain a CSPM finding and its real risk to an owner | Analyst / Engineer | | | [10 lesson 05](../10-cloud-security/05-cspm-cnapp-iac-scanning.md) |
| 5 | Write a Terraform resource and fix a scanner finding in it | Engineer | | | [06-ai-devsecops/terraform](../../06-ai-devsecops/terraform/README.md) |
| 6 | Write and roll out a deny policy safely (audit first) | Engineer | | | [guardrails 06](../../guardrails/06-cloud-and-data-guardrails.md) |
| 7 | Replace a stored key with a role or managed identity | Engineer | | | [10 lesson 02](../10-cloud-security/02-cloud-identity.md) |
| 8 | Draw a landing zone with logging, identity and network hubs | Architect | | | [10 lesson 01](../10-cloud-security/01-cloud-security-fundamentals.md) |
| 9 | Run a STRIDE threat model and turn threats into requirements | Architect | | | [03 lesson 07](../03-security-foundations/07-defense-in-depth-and-control-testing.md) |
| 10 | Map a design to MCSB or CIS controls and show the gaps | Architect | | | [17 Security programme](../17-security-program-and-policy/README.md) |

## 11. Common mistakes

- **Choosing by job title.** Read the duties and the tool list. The title often does not match the work (scenario 1).
- **Studying a retired exam.** Old courses and question banks still sell AZ-500 and SC-400 material. Check the exam code on Microsoft Learn first.
- **Collecting fundamentals badges.** AZ-900 and SC-900 are fine, but they do not prove job skill. One associate exam plus a portfolio beats four fundamentals badges.
- **Skipping admin skills.** SC-500 and SC-100 assume you can run Azure. Do the AZ-104-level labs even if you skip the exam.
- **Learning tools, not ideas.** GuardDuty, Defender for Cloud and SCC do the same job. Learn the idea (threat detection on cloud logs), then the product your employer uses.
- **Analysts fixing only the instance.** Every cloud incident should name an owner for the permanent fix in code or policy.

## 12. Interview questions

<details><summary><b>Q1. What is the difference between a cloud security analyst, engineer and architect?</b></summary>
The analyst detects and investigates threats and reports on them, working in the SIEM, the cloud detection tools and the ticket queue. The engineer builds and automates controls in code: IaC, policy as code, pipeline gates, auto-remediation. The architect designs the secure foundation, such as landing zones, identity and network patterns and standards, and reviews designs against frameworks. In small teams one person does all three.
</details>

<details><summary><b>Q2. AZ-500 or SC-500?</b></summary>
SC-500. Microsoft retired AZ-500 on 31 August 2026 and replaced it with SC-500, Cloud and AI Security Engineer Associate. SC-500 covers the same core (identity, networking, storage, databases, compute, posture with Defender for Cloud) and adds security for AI workloads. I check the study guide on Microsoft Learn because the outline changes.
</details>

<details><summary><b>Q3. Which certificates lead to Cybersecurity Architect Expert (SC-100)?</b></summary>
You pass SC-100 and hold at least one of SC-200 (Security Operations Analyst), SC-300 (Identity and Access Administrator) or SC-500 (Cloud and AI Security Engineer). AZ-305 and SC-401 are useful, but they do not meet that prerequisite. I verified this on the official page.
</details>

<details><summary><b>Q4. Your company uses Azure and AWS. Which tools would you expect an analyst to use?</b></summary>
Defender for Cloud and GuardDuty for threat detection, Activity Log, Entra ID sign-in logs and CloudTrail for audit, one SIEM over both (often Sentinel with an AWS connector, or Splunk), a CSPM such as Defender CSPM, Security Hub or a CNAPP like Wiz, and a ticketing or SOAR tool. The exact list depends on the company, but the five tool groups are always there.
</details>

<details><summary><b>Q5. How do you stop the same misconfiguration coming back after an incident?</b></summary>
Fix the source, not only the resource. Find the IaC or pipeline that created it and fix the module. Add a preventive policy (Azure Policy deny or an SCP) after a period in audit mode, and add a pipeline scan. Keep a detective rule for drift. Record the owner and the date in the incident ticket.
</details>

<details><summary><b>Q6. How does your DBA background help in cloud security?</b></summary>
I already think in least privilege, auditing, encryption, backup and recovery, and change control. Database audit trails are like CloudTrail. Roles and grants are like IAM. Data classification and protection map to SC-401 and DLP work. I also automate with scripts, which is most of the engineer role.
</details>

<details><summary><b>Q7. What is a landing zone and why does an architect care?</b></summary>
A pre-built, standard structure of accounts or subscriptions with central identity, logging, networking and policy guardrails already in place. It makes every new workload start secure, so security does not depend on each team remembering every setting.
</details>

<details><summary><b>Q8. What would your first 90 days as a cloud security engineer look like?</b></summary>
First month: learn the estate and the IaC repos, add a scanner to the main pipeline. Second month: roll out two or three high-value deny policies in audit mode first, and remove long-lived keys from one application. Third month: automate one repeated manual fix with logging and rollback, and write down what I changed and why.
</details>

## 13. References

- Microsoft Learn credentials: https://learn.microsoft.com/credentials/
- Cloud and AI Security Engineer Associate (SC-500): https://learn.microsoft.com/credentials/certifications/cloud-and-ai-security-engineer-associate/
- Azure Security Engineer Associate (AZ-500, retired notice): https://learn.microsoft.com/credentials/certifications/azure-security-engineer/
- Cybersecurity Architect Expert (SC-100 and prerequisites): https://learn.microsoft.com/credentials/certifications/cybersecurity-architect-expert/
- Information Security Administrator (SC-401): https://learn.microsoft.com/credentials/certifications/information-security-administrator/
- Azure Solutions Architect Expert (AZ-305): https://learn.microsoft.com/credentials/certifications/azure-solutions-architect/
- Microsoft exam retirement list: https://learn.microsoft.com/credentials/support/retired-certification-exams
- AWS Certification (Security - Specialty SCS-C03, CloudOps Engineer - Associate): https://aws.amazon.com/certification/
- Google Cloud certification (Professional Cloud Security Engineer, Professional Security Operations Engineer): https://cloud.google.com/learn/certification
- Microsoft Cloud Security Benchmark: https://learn.microsoft.com/security/benchmark/azure/ · AWS Well-Architected: https://aws.amazon.com/architecture/well-architected/ · CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks
- Source infographics (paraphrased): "Cloud Security Tools: commonly used by each cloud security role" and "Azure Cloud Security Roadmap: most common certification path"
- Related in this repo: [module 06 SIEM](../06-siem-sentinel-splunk/README.md) · [module 10 Cloud security](../10-cloud-security/README.md) · [module 14](../14-defending-against-ai-driven-attacks/README.md) · [module 15](../15-ai-for-security-operations/README.md) · [module 17](../17-security-program-and-policy/README.md) · [module 18](../18-incident-forensics-and-regulatory-compliance/README.md) · [guardrails](../../guardrails/README.md) · [06 AI DevSecOps](../../06-ai-devsecops/README.md)
- Previous: [24-week plan](04-24-week-plan.md) · Module home: [README](README.md) · Next module: [01 IT fundamentals](../01-it-fundamentals/README.md)
