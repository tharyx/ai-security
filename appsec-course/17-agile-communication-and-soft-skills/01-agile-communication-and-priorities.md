# Lesson 01: Agile Communication, Collaboration and Conflicting Priorities

**Syllabus items covered:** "The need for Agile communication and collaboration", "Handling Conflicting Priorities Among Teams" ([CSC 7]).

**Time:** 60 minutes. **Labs:** [conflict-triage](labs/conflict-triage/README.md) (priorities section), [role-play-workbook](labs/role-play-workbook/README.md) scenarios 1, 2 and 8.

> **Already in the repo.** [cybersecurity-track module 12](../../cybersecurity-track/12-soft-skills/README.md) teaches security communication for a SOC/cloud role: [plain-language risk explanations and executive summaries](../../cybersecurity-track/12-soft-skills/01-communication-and-executive-summaries.md), [escalation and handover](../../cybersecurity-track/12-soft-skills/03-escalation-handover-and-on-call.md) and [working with IT and DevOps, influence without authority](../../cybersecurity-track/12-soft-skills/04-working-with-it-devops-and-influence.md). Read those first if you have not. This lesson adds the **agile team** setting of a security champion.

## 1. The need for agile communication and collaboration

Agile teams ship every one or two weeks. Security that arrives as a 40-page report after the release does not fit. A champion's job is to make security part of the team's **normal conversations**:

| Agile event (Scrum Guide 2020) | Security champion's contribution |
|---|---|
| Backlog refinement | Add abuse cases and security acceptance criteria to stories; flag stories that need a threat model |
| Sprint Planning | Make security work visible and sized like any other work; agree the security part of the definition of done |
| Daily Scrum | Raise blockers early (a failing gate, a secret found); keep it short |
| Sprint Review | Show security outcomes too ("BOLA tests added for all id routes") |
| Sprint Retrospective | Discuss gate noise, near misses, what to automate next; blameless |

Principles for agile security communication:

1. **Early and small** beats late and big: a comment on a story in refinement costs minutes; a pentest finding after release costs days.
2. **In the team's tools and language:** tickets in their backlog, comments in their merge requests, examples in their framework. Not a separate security portal.
3. **Face to face (or a call) for anything controversial;** chat is for facts. Text strips tone and escalates conflict.
4. **Explain risk in business terms** (customers affected, money, regulation, downtime), bottom line first. See [module 12 lesson 01](../../cybersecurity-track/12-soft-skills/01-communication-and-executive-summaries.md).
5. **Listen first.** Understand the team's goals and constraints before proposing a control.
6. **Make the secure way the easy way:** templates, libraries, pipeline rules. Collaboration is also about reducing work for the team.

**Why collaboration matters:** security people are outnumbered (often 1 per 50–100 developers). Without the teams' cooperation, nothing gets fixed. Champions exist because influence travels better inside a team than from outside it (see [chapter 01](../01-security-champions-and-appsec-basics/README.md) on the champions programme).

### 1.1 In an incident: the AppSec engineer's role

Collaboration is tested hardest during an incident. When the SOC escalates something that touches an application (a web shell, a vulnerable library under active exploitation, data leaving through an API), the AppSec engineer or champion **supports the incident commander (IC); they do not take over**. The IC decides and coordinates; the operations lead runs the technical work; a communications lead handles stakeholders; a scribe keeps the timeline (roles as in the repo's [incident response lesson](../../cybersecurity-track/05-soc-fundamentals/05-incident-response-nist-800-61.md#23-roles-in-an-incident)).

**What to bring to the bridge (have it ready before you are asked):**

| Bring | Answers the IC's question | Where it comes from |
|---|---|---|
| **Service map** | Which services, owners and data are involved? What is internet-facing? What talks to what? | Service catalogue, architecture diagrams, threat models, `CODEOWNERS` |
| **Recent changes** | What changed in the last days: deploys, config, feature flags, dependency bumps, pipeline or gate changes, break-glass uses? | CI/CD history, change tickets, the gate's override log |
| **Dependency / SBOM lookup** | Where are we running the vulnerable component, which versions, in which images, and is the vulnerable code reachable? | SBOMs per build, SCA results, container image inventory |
| **Fix and containment options** | What can we do now, and what does each cost? | Feature flag off, WAF or API-gateway rule, rollback to a known-good build, hotfix through the pipeline (break-glass only if needed, logged), rotate exposed secrets |
| **Application evidence** | What would the app log show, and where? | Log fields, request IDs, audit tables; who can query them |

**How to behave on the bridge:**

- **Facts, then hypotheses, labelled as such**, with timestamps: "Fact: `orders-api` runs the affected library version in 3 images (SBOM, 14:05). Hypothesis: the endpoint is reachable from the internet; checking the gateway config."
- **Options, not orders:** give the IC two or three options with risk and effect ("flag off: feature down for 2% of users, closes the path in 5 minutes; hotfix: 2 hours, needs a regression run").
- **Do not change production quietly.** Every action goes through the IC and into the timeline. A quiet "quick fix" can destroy evidence and confuse the SOC's analysis. Preserve logs and images **before** you patch, if the IC agrees.
- **Speak to the right audience:** technical detail on the bridge, business impact in the IC's updates. Never speculate to customers or in public channels.
- **Hand over cleanly** if the incident runs long: what is known, what is running, what is next (see [module 12 lesson 03](../../cybersecurity-track/12-soft-skills/03-escalation-handover-and-on-call.md)).

**After the incident:** join the blameless review; turn the root cause into a regression test, a [variant hunt](../../devsecops-course/05-static-analysis-and-secrets/04-variant-analysis-and-custom-rules.md) across sibling services, and a gate or secure default so the class does not return.

**Example.** During a Log4Shell-style event (CVE-2021-44228, December 2021, a remote-code-execution flaw in the Log4j 2 library), the first hour's question was "where do we run it?". Teams with SBOMs per build answered in minutes; teams without them grepped servers for days. The AppSec engineer's most useful contribution was the lookup and a ranked list of internet-facing services, not a lecture on JNDI.

**How to check the work (yours, an AI's, a colleague's):** an AI assistant or SBOM tool can produce the "where do we run it" list fast; check it against the deployed image inventory (an SBOM of a build that was never deployed, or a missing service, changes the answer), and say how complete the list is ("SBOMs cover 41 of 47 services; 6 checked by hand").

## 2. Handling conflicting priorities among teams

Conflicts about priorities are normal: product wants features, operations wants stability, security wants risk reduction, compliance wants evidence, and everyone has a deadline. The champion's job is not to win, but to make the trade-off **visible, comparable and decided by the right person**.

### 2.1 A five-step method

1. **Clarify each ask:** what exactly, by when, and what happens if it slips? Separate deadlines that are real (regulation, contract) from preferences.
2. **Use shared criteria:** risk (likelihood × impact, exposure, known exploitation), regulatory or contractual obligation, customer value, effort, dependencies.
3. **Score and rank together**, in the open, with one of the frameworks below.
4. **Offer options, not ultimatums:** reduce scope (minimal fix now, full fix later), add compensating controls (a WAF rule, a feature flag off), resequence, or accept the risk formally.
5. **Escalate to the decision owner** with a one-page summary when teams cannot agree. The product owner decides product priority; the risk owner accepts risk. Record the decision, the owner and a review date.

### 2.2 Prioritisation frameworks

| Framework | How it works | When to use it |
|---|---|---|
| **Risk-based** | Likelihood × impact, raised for internet exposure and known exploitation (CISA KEV), lowered for compensating controls | Security findings and fixes |
| **MoSCoW** | Must, Should, Could, Won't (this time) | Release scoping; quick agreement with product owners |
| **RICE** | Reach × Impact × Confidence ÷ Effort | Comparing features and improvements by value per effort |
| **WSJF** (SAFe) | Cost of delay ÷ job size | Programme-level backlogs |
| **Eisenhower** | Urgent/important matrix | Your own week as a champion |
| **SLA-driven** | Fix-time targets per severity (for example critical 7–15 days, high 30 days; set by policy) | Vulnerability management at scale |

The [conflict-triage lab](labs/conflict-triage/README.md) implements risk scores, MoSCoW and RICE.

### 2.3 Typical security vs feature conflicts and good answers

- **"Fix it next quarter."** Show exploitability and exposure; offer a minimal fix or compensating control now; if declined, a written risk acceptance by the owner with a date.
- **"The gate is blocking our release."** Look at the finding together; if it is a false positive, tune the rule; if real, offer the fastest safe path; never quietly disable the gate.
- **"Two security teams ask for opposite things"** (for example, the platform team wants gateway auth, AppSec wants in-app checks). Usually both are right at different layers; write a short design decision record.

## 3. Scenario: the loyalty feature and the KEV patch

A KEV-listed vulnerability in an HTTP library affects the internet-facing checkout API. The same sprint must deliver a loyalty feature that marketing has announced. The product owner says no to the patch. The champion brings a one-page comparison: the patch is two hours of work plus a regression run; exploitation is active in the wild; impact is customer card data (PCI DSS). The feature scores high on RICE but its date is a marketing choice, not a contract. The product owner agrees to patch first and move one small loyalty story to the next sprint. The decision and the reasons are recorded in the sprint notes.

## 4. Checklist

- [ ] I can say what a champion does in each Scrum event.
- [ ] I can list six principles of agile security communication.
- [ ] I can run the five-step method for conflicting priorities.
- [ ] I can explain risk-based, MoSCoW and RICE prioritisation, and when to use each.
- [ ] I can say what an AppSec engineer brings to an incident bridge (service map, recent changes, SBOM lookup, fix and containment options) and why I support the incident commander instead of acting alone.

<details>
<summary>Interview: you join an incident bridge as the AppSec engineer. What do you do in the first 30 minutes?</summary>

Find out who the incident commander is and what they need. Bring the service map for the affected services, the list of recent changes (deploys, flags, dependency bumps, gate overrides), and an SBOM/SCA lookup of where the affected component runs and whether it is internet-facing and reachable. Offer containment options with their cost (feature flag, WAF rule, rollback, hotfix). Report facts and hypotheses separately with timestamps, change nothing in production without the IC, and preserve evidence before patching.
</details>

<details>
<summary>Interview: a developer wants to hotfix production during an active incident without telling anyone. What do you say?</summary>

Thank them, then route the fix through the incident commander so it lands in the timeline, does not destroy evidence the SOC needs, and is tested and deployed through the pipeline (break-glass logged if a gate must be bypassed). Offer to help write the regression test while the IC decides.
</details>

## References

- The 2020 Scrum Guide (scrumguides.org).
- OWASP Security Champions Guide (verify current version); OWASP SAMM "Education & Guidance".
- Intercom's RICE article; DSDM MoSCoW; SAFe WSJF.
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management (2025): <https://csrc.nist.gov/pubs/sp/800/61/r3/final>; CISA SBOM resources: <https://www.cisa.gov/sbom>; NVD entry for CVE-2021-44228: <https://nvd.nist.gov/vuln/detail/CVE-2021-44228>.
- Repo: [cybersecurity-track 12 soft skills](../../cybersecurity-track/12-soft-skills/README.md), [chapter 05 Scrum events and security requirements](../05-agile-threat-modeling-as-code/README.md).
