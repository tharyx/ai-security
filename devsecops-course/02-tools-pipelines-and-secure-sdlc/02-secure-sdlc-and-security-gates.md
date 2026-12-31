# Lesson 02: Secure SDLC, activities and security gates

> **Chapter:** 2 · Tools, Pipelines and Secure SDLC · **Time:** ~3 hours
> **You will:** define a secure SDLC, name the security activity and the gate for each phase (requirements, design, implementation, testing, deploy, maintain), and say which tool and which CI/CD job implements it.

| | |
|---|---|
| **Prerequisites** | [Chapter 1 lesson 03](../01-devops-devsecops-and-maturity/03-devsecops-toolchain-sdlc-and-dsomm.md) |
| **Labs** | [bdd-security-codify-threats](labs/bdd-security-codify-threats/README.md) · [complete-cicd-pipeline](labs/complete-cicd-pipeline/README.md) · [gate-health](labs/gate-health/README.md) (section 4.1) |
| **Syllabus lines** | What is Secure SDLC · Activities and Security Gates · Requirements · Design · Implementation · Testing · Deploy · Maintain |
| **Reuse** | Threat modelling basics: [01 fundamentals lesson 03](../../01-ai-security-fundamentals/03-ai-threat-modeling.md) and [caisp ch5](../../caisp-course/ch5-threat-modeling-ai-systems/README.md) |

## 1. Why it matters

The later a bug is found, the more it costs: in a requirement it is a sentence, in code a pull request, in production an incident with customers and lawyers. A **secure SDLC (SSDLC)** moves the finding earlier ("shift left") and keeps checking after release ("shift right").

## 2. What is a secure SDLC?

A **secure software development life cycle** adds, to every phase of the normal life cycle, at least one **security activity** (something people or tools do) and one **security gate** (a rule that can stop progress). Well-known frameworks you can cite: NIST SSDF (SP 800-218), OWASP SAMM, Microsoft SDL, BSIMM (descriptive survey). Verify versions at source.

![Secure SDLC activities and gates](../../images/dso-ch02-secure-sdlc-gates.svg)

> **A gate is a rule that can stop the line.** A gate with `allow_failure: true` is a report. Use both words on purpose.

## 3. Secure SDLC activities and security gates

| Phase | Activity | Gate | Typical tools |
|---|---|---|---|
| **Requirements** | Security requirements, abuse cases, data classification | Requirements reviewed; testable acceptance criteria exist | OWASP ASVS, BDD specs |
| **Design** | Threat modelling, secure design review | High threats have a mitigation or an accepted risk | STRIDE, pytm, Threagile, Threat Dragon |
| **Implementation** | Static analysis, secure by default, secrets and dependency scanning, peer review | SAST + SCA + secrets scan pass | Semgrep, SpotBugs, Bandit, gitleaks, npm audit |
| **Testing** | Dynamic analysis, security tests, fuzzing | DAST baseline clean, security regression tests pass | ZAP, pytest, BDD security |
| **Deploy** | OS and web/application hardening, image scan, signing, IaC scan | Image scan, signature check, hardening profile pass | Ansible, Trivy, cosign, InSpec |
| **Maintain** | Security monitoring, compliance checks, patching, incident response | SLA on open findings; compliance drift alerts | Falco, InSpec, DefectDojo, SIEM |

The sections below follow the syllabus order and brackets.

### 3.1 Security Requirements (Requirements)

**Goal:** say what "secure" means for this product, in a form that can be tested.

- Start from a catalogue instead of a blank page. **OWASP ASVS** (Application Security Verification Standard; version 5.0 was released in 2025, verify the current version) lists testable requirements by area (authentication, session management, access control, and so on) and by level (1 to 3).
- Add **abuse cases** next to user stories: "As an attacker I try 10,000 passwords against one account".
- Write them as **acceptance criteria** so tests can check them: "A session cookie must be HttpOnly"; "Login must lock after 5 failures". This is where **BDD** fits ([lesson 03](03-dsomm-path-and-embedding-security.md#62-bdd-security-codify-threats-as-tests) and the [lab](labs/bdd-security-codify-threats/README.md)). The full chapter on requirements as code is [chapter 3](../03-security-requirements-and-threat-modeling/README.md).
- **Gate:** no story enters development without its security acceptance criteria.

### 3.2 Threat Modelling (Design)

**Goal:** find design flaws before code exists.

- Draw a data flow diagram, mark trust boundaries, and ask STRIDE questions (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). See the repo's [threat modelling lesson](../../01-ai-security-fundamentals/03-ai-threat-modeling.md).
- Keep it light: one hour per significant feature, results stored as a file in the repo (threat-model-as-code, see [chapter 3](../03-security-requirements-and-threat-modeling/README.md)).
- **Gate:** every high-risk threat has a mitigation ticket or a signed risk acceptance with an expiry date.

### 3.3 Static Analysis and Secure by Default (Implementation)

**Goal:** stop known-bad patterns while the code is fresh in the developer's head.

- **SAST** reads source without running it. **SCA** checks the libraries you use. **Secret scanning** looks for credentials. All three run on every merge request. ([Chapter 4](../04-software-component-analysis/README.md) and [chapter 5](../05-static-analysis-and-secrets/README.md).)
- **Secure by default** means the framework, base image and template give safe settings out of the box: parameterised queries, escaping on by default, HTTPS only, no debug mode in production.
- **Peer review** remains the strongest control for logic and authorisation bugs.
- **Gate:** SAST, SCA and secrets findings above the agreed threshold fail the merge request.

### 3.4 Dynamic Analysis (Testing)

**Goal:** test the running application the way an outsider sees it.

- **DAST** (for example ZAP baseline) against a **test environment**; add API scans from OpenAPI definitions ([chapter 6](../06-dynamic-analysis/README.md)).
- **Security unit and regression tests:** every fixed vulnerability becomes a test so it cannot come back.
- Fuzzing for parsers and protocols; IAST/RASP where the stack supports it ([chapter 7](../07-runtime-analysis-rasp-iast/README.md)).
- **Gate:** no high-risk DAST alert; all security regression tests green.

### 3.5 OS Hardening, Web/Application Hardening (Deploy)

**Goal:** what you run is configured safely and is what you tested.

- **OS hardening:** remove unneeded packages and services, restrictive file permissions, secure SSH, a CIS-style baseline, applied by Ansible or baked into a golden image (Packer).
- **Web/application hardening:** TLS settings, security headers, cookie flags, hidden banners, least-privilege service accounts, container run as non-root.
- **Supply chain at deploy:** scan the image, **sign** it, and **verify** the signature before deployment.
- **Gate:** image scan clean, signature verified, hardening/compliance profile passes (InSpec/CINC), IaC scan clean.

### 3.6 Security Monitoring and Compliance (Maintain)

**Goal:** you notice problems after release, and you can prove compliance.

- **Monitoring:** application and audit logs to a central place, alerts on suspicious behaviour, runtime security tools in containers ([chapter 12](../12-container-security-monitoring/README.md)).
- **Compliance as code:** scheduled InSpec/CINC or OpenSCAP scans detect drift; PCI DSS v4.0.1 is the current PCI standard (verify).
- **Vulnerability management:** new CVEs appear after you ship. Track findings with owners and SLAs ([chapter 14](../14-vulnerability-management/README.md), [csse ch7](../../csse-course/ch7-managing-a-secure-software-supply-chain-program/README.md)).
- **Feedback loop:** incidents and findings flow back into requirements and tests.
- **Gate:** no critical finding past its SLA; compliance drift triggers an alert and a ticket.

## 4. Mapping the gates to pipeline jobs

```text
commit  ->  secrets-scan -> sca -> sast          (Implementation gates)
        ->  build -> image-scan -> sign          (Deploy gates, part 1)
        ->  deploy-staging -> dast -> security tests   (Testing gates)
        ->  compliance/IaC scan -> deploy-prod   (Deploy gates, part 2)
        ->  monitoring, findings, SLA            (Maintain)
```

Requirements and design are **not** pipeline jobs, but they show up in the pipeline as tests (BDD specs, security regression tests) and as required files (a threat model file that must exist and have no open "high" items).

See it run in the [complete-cicd-pipeline lab](labs/complete-cicd-pipeline/README.md) (build, SCA, SAST, DAST and deploy with fake tools) and in five real syntaxes in [ci-pipeline-multi-platform](labs/ci-pipeline-multi-platform/README.md).

### 4.1 Running a gate programme: observe, warn, block

Designing gates is the easy half. Running them for a year without teams routing around them is the hard half. Treat every check as moving through three modes:

| Mode | What developers see | What you learn |
|---|---|---|
| **Observe** | Nothing. The check runs and results are stored | Volume, noise, which teams and stacks are affected |
| **Warn** | A comment or annotation on the merge request; the pipeline still passes | Whether people understand the message and can act on it; the real false-positive rate |
| **Block** | The merge request cannot merge until the finding is fixed, suppressed with a reason, or break-glass is used | Whether the rule is worth the friction (override rate) |

**Rollout that keeps trust:**

1. Start with **one paved-road stack** (for example the standard Python service template), not the whole company.
2. Run in observe, then warn, for a couple of weeks. **Publish the noise**: how many findings, how many false positives, which rules.
3. Fix or downgrade any rule you cannot explain or defend.
4. Block a **small, defensible set**: verified secrets; a few high-confidence SAST rules with a low measured false-positive rate; critical dependency vulnerabilities with a fix available on internet-facing services. Gate on **new** findings in changed code; the backlog is a separate project.
5. Expand stack by stack, with a date announced in advance and office hours for questions. Never flip a company-wide switch silently.

**Before a rule moves to block,** you should be able to say yes to all of these: the rule can be explained in a few lines; its false-positive rate on real changes is measured and acceptable; a developer can run the same check locally; the failure message says what to change; suppressions need a reason and expire; the break-glass path is written down; the teams know the date.

**Document the gate next to the gate** (a short file in the pipeline repo or the gate's README):

```text
gate        : merge-request-security
blocks      : verified secrets, sqli-string-built-query, critical SCA with a fix (internet-facing only)
warns       : other SAST highs, SCA highs, IaC misconfigurations
suppress    : .security-suppressions.yaml, needs reason + owner + expiry (max 90 days)
break-glass : appsec-breakglass group, one run, reviewed next business day
owner       : platform-security   contact: #appsec channel, office hours Thursdays
run locally : make security-check
```

### 4.2 Break-glass: a logged, rare, reviewed exception

A blocking gate needs an emergency path, or people will create their own (admin rights, deleted jobs, `allow_failure: true` committed "temporarily"). Write the rules down before the first emergency:

| Question | Good answer |
|---|---|
| Who can use it? | A **named group** (for example `appsec-breakglass`), not everyone who happens to have repository admin |
| What is logged? | Who, when, which check, which commit or merge request, and why |
| How long does it last? | **This one pipeline run.** Anything longer is a dated exception in the risk register, not break-glass |
| Who reviews it? | Someone other than the person who used it, by the **next business day** |
| What is never allowed? | Overriding a **verified live secret**. Rotate (revoke) the secret first; then the finding is about a dead value |

A break-glass use is a signal: page or notify when it happens on a blocking control. Several uses on the same rule mean the rule is wrong, the gate is in the wrong place, or the team needs help.

### 4.3 Gate health: a silent scanner is not a pass

A green pipeline proves only that nothing **reported** a failure. Measure the gates themselves:

| Measure | Why | Red flag |
|---|---|---|
| **Last successful scan per critical service and scanner** | A scanner removed, skipped or crashing leaves a green pipeline | Age above your limit (for example 1 day for critical services) |
| **Files or packages scanned** | A scan that found nothing because it read nothing | "Success" with 0 files |
| **Fail-open runs** | A scanner error, timeout or skip treated as a pass | Any, on a blocking check |
| **Override rate per blocking rule** | Overrides ÷ blocked runs | High rate: fix the rule, not the people |
| **False-positive rate per blocking rule** | From triage of real findings | Above the rate you promised when you turned it on |
| **Suppressions** | Reason, owner, expiry | No reason, no expiry, expired but still applied |
| **Last change to the ruleset** | Who changed what the gate enforces, and when | Nobody can say |

Page a human for a few things (a scanner silent on a critical service, break-glass on a blocking control, a verified secret in a production repository); send the rest as a weekly digest. Show engineers their failing gates and next action, show the platform team coverage gaps and override rates, and show leadership the crown-jewel risk; do not put raw finding counts on the front page.

> **SOC and DBA view.** A SOC learns that "no alerts" from a log source can mean "the connector stopped" (Microsoft Sentinel's health and audit monitoring, once enabled, writes to the `SentinelHealth` and `SentinelAudit` tables, best queried through the `_SentinelHealth()` and `_SentinelAudit()` functions, and answers "did this connector receive data, did this analytics rule run, did someone change it?"; see Microsoft Learn "Auditing and health monitoring in Microsoft Sentinel"). A DBA learns not to trust the scheduler's green tick for backups: check the last **successful** backup per database and how much it actually backed up. Gate health is the same habit for pipelines.

**Lab:** [gate-health](labs/gate-health/README.md) reads one FAKE JSON file (runs, rules, overrides, suppressions) and reports silent scanners, empty scans, fail-open runs, every break-glass problem in the table above, noisy and over-ridden blocking rules, and suppression hygiene (18 tests).

```text
.venv/Scripts/python devsecops-course/02-tools-pipelines-and-secure-sdlc/labs/gate-health/demo.py
```

Real output (excerpt):

```text
== findings about the gates: 22 {'critical': 2, 'high': 10, 'medium': 7, 'low': 2, 'info': 1}
[critical] BREAKGLASS_LIVE_SECRET     BG-5 verified-secret on billing: a verified secret was overridden without rotating it first
[critical] SUPPRESSED_NEVER_OVERRIDE  S-5 verified-secret billing/tests/fixtures.env: this rule may not be suppressed: rotate the secret and remove it from the file
[high    ] FAILED_OPEN                login/sast run r-203: scanner did not finish (status 'skipped') but the pipeline passed (fail-open)
[high    ] HIGH_OVERRIDE_RATE         sast-weak-hash: 4 overrides / 12 blocked runs = 0.33
[high    ] NOISY_BLOCKING_RULE        sast-weak-hash: false-positive rate 0.75 > 0.2: fix or downgrade to warn
[high    ] SILENT_SCANNER             login/sast: last successful scan 40.0 days ago (max 1)
```

### 4.4 Checking a gate change made by an AI or a colleague

Pipeline files are code, and changes to them are often approved quickly (sometimes with an AI reviewer commenting on the pull request). Before you approve a change to a CI file, a ruleset or a suppression file:

- Search the diff for `allow_failure: true`, `continue-on-error: true`, `|| true`, `exit 0`, `when: manual` on a scanner job, removed jobs, and changed `rules:` / `if:` conditions that skip the scan on some branches.
- Check that a scanner **error** still fails the job (run it once with a broken config in a test branch).
- Check new suppressions: a reason someone else can verify, an owner and an expiry. "False positive" alone is not a reason.
- Check image tags and action pins did not move to `latest` or a branch.
- Check who owns the change and that it is not the same person approving their own break-glass.
- An AI reviewer's "looks good" is input, not approval. The human approver owns the consequence.

### 4.5 Interview Q&A: running gates

<details>
<summary>1. How do you introduce a blocking security gate without a developer revolt?</summary>

One stack first; observe, then warn for a couple of weeks; publish the noise; fix or drop rules you cannot defend; block a small set (verified secrets, high-confidence rules, critical fixable dependencies) on new findings only; give a local command, a clear message, expiring suppressions and a written break-glass path; then expand with dates announced.
</details>

<details>
<summary>2. What is break-glass, and what must it never allow?</summary>

A logged emergency override of a blocking check, limited to a named group and one pipeline run, reviewed by someone else by the next business day. It must never allow shipping a verified live secret: the secret is rotated first.
</details>

<details>
<summary>3. The dashboard is green. How do you know the gates are working?</summary>

Look at last successful scan per critical service and scanner, how much each scan covered, runs where the scanner errored or was skipped but the pipeline passed, override and false-positive rates per blocking rule, and suppression hygiene. A silent scanner is not a pass.
</details>

<details>
<summary>4. One blocking rule is overridden in a third of its blocked runs. What do you do?</summary>

Treat it as a rule problem. Look at its false-positive rate and the override reasons; fix the rule or downgrade it to warn until it is fixed; talk to the teams. Do not add more break-glass users or punish the teams.
</details>

<details>
<summary>5. What does "fail open" mean for a scanner, and how do you test for it?</summary>

The scanner crashed, timed out or was skipped and the pipeline still passed. Test it by breaking the scanner on purpose in a test branch (bad config, unreachable rule registry) and checking that the job fails; alert when a critical service has no recent successful scan.
</details>

## 5. Common mistakes

- Security checks only at the end (pentest two weeks before launch).
- Gates that cannot fail, or that fail for everything so everyone ignores them.
- No owner for findings; no SLA.
- Treating "shift left" as "never look right": production monitoring still matters.
- Writing security requirements nobody can test.
- Switching a new rule straight to blocking for every team on the same day.
- Break-glass that anyone with admin rights can use, lasts forever, or is never reviewed.
- Trusting a green pipeline without checking that each scanner ran, scanned something and fails on error.

## 6. Self-check

1. Define "secure SDLC" and "security gate" in your own words.
2. For each of the six phases write one activity, one gate and one tool.
3. Which phases are not pipeline jobs, and how do they appear in the pipeline anyway?
4. Why must the deploy stage verify an image signature, not only create it?
5. What is the value of a security regression test?
6. Name the three modes a check moves through, and what must be true before a rule blocks.
7. Write the five break-glass rules (who, logged, how long, reviewed, never allowed).
8. List four gate-health measures and the red flag for each.

## 7. Where next

[Lesson 03](03-dsomm-path-and-embedding-security.md): the maturity path, embedding all of this in CI/CD, and DevSecOps versus pentesting.
