# 05. Pipeline Guardrails (PR gates, policy as code, release gates)

> [Handbook home](README.md) · Previous: [04 AI coding assistant guardrails](04-ai-coding-assistant-guardrails.md) · **05 Pipeline guardrails** · Next: [06 Cloud and data guardrails](06-cloud-and-data-guardrails.md)
>
> **You will learn:** the guardrails that decide what can merge and what can be released: required checks, branch protection, CODEOWNERS, signed commits, policy as code with OPA/Conftest and Checkov custom policies, suppression governance, FixGuard rules for AI fixes, and release gates for AI systems.

## In one minute

- The pipeline is where **soft guidance becomes hard enforcement**. Steering files ask the AI nicely; required checks and branch protection make the rule non-negotiable for humans and agents alike.
- **PR gate** = required status checks (Checkov, SAST, secrets, policy as code, FixGuard) **on the latest commit** + **CODEOWNERS** approval by someone who did not author the change + **signed** commits + **no bypass**.
- **Policy as code** turns your guardrail standard into tests: Conftest / OPA on the Terraform plan, Checkov custom policies on HCL. "Every AI resource has a private endpoint, CMK and a guardrail attached" becomes a failing check, not a wiki page.
- **Suppressions are exceptions:** every skip names a ticket with an owner, an approver who is not the requester, a scope and an **expiry**. No ticket, no merge.
- **AI fixes need their own rules** (the FixGuard idea): no new suppressions, no edits to protected files, no deleted resources, no broadened grants, no stateful replacement.
- **AI release gates** add evidence that the model and its guardrails work: eval and red-team thresholds (for example: no Critical findings, attack success rate ≤ 5%, false-refusal rate ≤ 10%), model provenance and a guardrail configuration in the deployment.

**DBA analogy.** The PR gate is the CAB plus a scripted pre-check: no DDL reaches production without a reviewed change ticket, a tested rollback and a second pair of eyes. Policy as code is the set of checks your DBA team runs on every change script (no `DROP` without a backup, no `GRANT ANY`). A suppression is a waiver signed by the CAB chair, with an end date.

---

## 1. The guardrails

### When to use

| Guardrail | What it stops | Use when (triggers) | Not needed / overkill when |
|---|---|---|---|
| **Required status checks** (scanner, SAST, secrets, policy as code) | Insecure code and IaC merging because someone forgot to look | Every repo that deploys anything | Throwaway sandboxes with no path to production |
| **Branch protection / rulesets** | Direct pushes to `main`, merges with red checks, admin bypass, force pushes | Every deployable branch | Never overkill for `main` / release branches |
| **CODEOWNERS** | Changes to sensitive paths (`.github/`, `.kiro/`, scanner config, IAM, guardrail configs) without the owning team | Repos with security-relevant paths; any repo with AI assistants | Single-owner repos (still protect CI and scanner config) |
| **Signed commits + attribution** | Unattributable changes; spoofed authors; AI commits that look human | Regulated or production repos; any repo with AI agents pushing | Personal experiments |
| **Policy as code** (OPA / Conftest, Checkov custom policies) | Org-specific rules that built-in checks don't cover: approved model IDs, AI private endpoints, guardrail attached, regions | You have a written cloud / AI standard; more than a handful of teams | One team, one app, built-in checks cover the standard (start there, add later) |
| **Suppression governance** (exception register) | "Fix by suppression", permanent waivers, self-approved skips | Any scanner allows inline or config skips (they all do) | Never overkill |
| **FixGuard rules for AI fixes** | AI fixes that make the scan green by cheating: skips, deletions, broadened grants, protected-file edits, stateful replacement | AI tools (Kiro, Copilot Autofix, coding agents) push fix commits | No AI-generated changes in the repo (rare now) |
| **Plan guard** | A "compliant" change that destroys data on apply (ForceNew replacement of a database) | Terraform / IaC with stateful resources | Stateless resources only |
| **AI release gate** (evals, red-team thresholds, model provenance) | Shipping a model, prompt or guardrail config change that is easier to jailbreak, leaks more, or comes from an unapproved source | Any change to model, system prompt, retrieval config or guardrail policy in Tier 2–3 apps | Tier 1 internal FAQ with no data access (run a smoke eval instead) |
| **Pipeline hardening** (pinned actions, least-privilege tokens, OIDC) | The pipeline itself being hijacked to bypass every other gate | Always | Never overkill |

### How to run it

| Guardrail | Mode | Fail default | Latency / cost | Typical products (examples, verify) | Owner | Prefix |
|---|---|---|---|---|---|---|
| Required checks | Block merge | Closed (a check that did not run = red) | Minutes per PR | GitHub Actions / GitLab CI, Checkov, Trivy, Semgrep, CodeQL, gitleaks | Platform / DevOps Engineer | `GR-PIPE` |
| Branch protection / rulesets | Block | Closed | ~0 | GitHub rulesets / protected branches, GitLab protected branches + approval rules, Azure DevOps branch policies | Platform / DevOps Engineer; settings reviewed by Application Security | `GR-PIPE` |
| CODEOWNERS | Block until owner approves | Closed | Reviewer time | `CODEOWNERS` (GitHub, GitLab) | Application Security / Security Champion | `GR-PIPE`, `GR-CODE` |
| Signed commits | Block unsigned | Closed | ~0 | Git commit signing (GPG, SSH, Sigstore gitsign), "require signed commits" setting | Platform / DevOps Engineer | `GR-PIPE` |
| Policy as code | Warn first, then block | Closed | Seconds | OPA / Conftest, Checkov custom policies (YAML or Python), Sentinel, cloud-native IaC checks | Cloud Security Engineer writes; Security Architect approves the standard | `GR-PIPE`, `GR-CLD` |
| Suppression governance | Block skips without a valid ticket | Closed | ~0 | Exception register (JSON / ticketing), CI rule, dashboards | Application Security / Security Champion; Risk Owner / CISO approves high-risk exceptions | `GR-PIPE` |
| FixGuard rules | Block; failures go to a human, not back to the agent | Closed | Seconds | Custom CI job (see the lab), branch protection | Application Security / Security Champion | `GR-PIPE`, `GR-CODE` |
| Plan guard | Block replace / destroy of stateful resources | Closed | Plan time | `terraform plan -out` + `terraform show -json` + a policy, `prevent_destroy`, `deletion_protection` | Platform / DevOps Engineer; DBA / Data Owner for migrations | `GR-PIPE` |
| AI release gate | Block release | Closed | Minutes to hours (evals) | promptfoo, garak, PyRIT-style harnesses, provider eval tools, the repo's release-gate lab | AI/ML Engineer runs; Application Security sets thresholds; AI Product Owner signs off | `GR-PIPE`, `GR-OPS` |
| Pipeline hardening | Block (lint) | Closed | ~0 | Actions pinned to full SHAs, `permissions:` minimal, OIDC to cloud, workflow linters | Platform / DevOps Engineer | `GR-PIPE` |

---

## 2. The PR gate in one picture

```text
push to dev ─► PR dev → main
                 │
                 ├─ required checks on the LATEST commit (all must be green)
                 │     checkov · sast · secrets · conftest (policy as code)
                 │     plan-guard (read-only OIDC role) · aifix-guard (FixGuard) · hidden-unicode
                 │
                 ├─ CODEOWNERS approval of the most recent push
                 │     by someone who authored none of the PR's commits
                 │     stale approvals dismissed on every new push
                 │
                 ├─ signed commits · AI commits attributed (bot identity / trailer)
                 │
                 └─ no bypass (administrators included) ──► merge ──► rescan main, drift check
```

Settings that matter most (GitHub names; check the [protected branches docs](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)):

| Setting | Guardrail it implements |
|---|---|
| Require a pull request before merging, at least 1 approval | No direct pushes, by humans or agents |
| Dismiss stale approvals when new commits are pushed | Yesterday's approval does not cover the AI's new commit |
| Require approval of the most recent reviewable push | Whoever pushed last (or ran the agent) cannot approve |
| Require review from Code Owners | Security owns `.github/`, `.kiro/`, `.checkov.yaml`; platform and DBA own `infra/` |
| Require status checks to pass; require branches to be up to date | The gate is the checks, not someone's memory |
| Require signed commits | Every commit is verifiable |
| Do not allow bypassing the above settings | No "just this once" |

The full walkthrough, including GitLab equivalents, is in the [AI-assisted remediation lesson](../06-ai-devsecops/ai-assisted-remediation/README.md) (section 2.2).

---

## 3. Policy as code: two small examples

Write the rule once, in a file reviewed like code, and test it. Start every new policy in **warn** (soft-fail for that policy only, tracked) for a shadow period, then make it blocking.

### 3.1 Conftest / OPA on the Terraform plan (Rego v1 syntax; verify against your Conftest version)

```rego
package main

import rego.v1

# GR-CLD: Azure AI services must not be reachable from the public internet
deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "azurerm_cognitive_account"
	rc.change.after.public_network_access_enabled != false
	msg := sprintf("%s: disable public network access on Azure AI services", [rc.address])
}

# GR-PIPE: every Bedrock agent must have a guardrail attached
deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_bedrockagent_agent"
	count(object.get(rc.change.after, "guardrail_configuration", [])) == 0
	msg := sprintf("%s: attach a Bedrock guardrail to the agent", [rc.address])
}
```

```text
terraform plan -out tfplan && terraform show -json tfplan > tfplan.json
conftest test tfplan.json --policy policy/
```

Resource and attribute names come from the Terraform providers; **verify them** for your provider version. Test policies with `conftest verify` and keep a passing and a failing fixture for each rule.

### 3.2 Checkov custom policy (YAML; verify the schema in the Checkov docs)

```yaml
# policies/checkov/ai_cognitive_private.yaml
metadata:
  id: "CKV2_ORG_AI_1"            # custom ID: check your Checkov version's ID rules
  name: "Ensure Azure AI services disable public network access"
  category: "NETWORKING"
definition:
  cond_type: "attribute"
  resource_types:
    - "azurerm_cognitive_account"
  attribute: "public_network_access_enabled"
  operator: "equals"
  value: false
```

```text
checkov -d infra --external-checks-dir policies/checkov
```

Which to use? **Checkov custom policies** when you already run Checkov and the rule is about one resource's attributes. **Conftest / OPA** when the rule needs the plan (what will actually change), crosses resources, or should also run on Kubernetes manifests and JSON configs. The [Terraform lesson](../06-ai-devsecops/terraform/README.md) and the [DevSecOps IaC lesson](../devsecops-course/08-iac-configuration-and-compliance-as-code/README.md) go deeper.

---

## 4. Suppression governance

A suppression is an **exception**, and exceptions are data with an owner and an end date.

| Field | Example | Rule |
|---|---|---|
| Ticket | `RISK-1042` | Every inline skip and config skip names it: `#checkov:skip=CKV_AWS_16:RISK-1042` |
| Check + resource | `CKV_AWS_16` on `aws_db_instance.orders` | Scope is one check on one resource, never "all" |
| Reason | Encryption needs a snapshot-copy-restore migration | A real reason, not "approved" |
| Requester / approver | Requester: developer; approver: Risk Owner / CISO for High | Requester cannot approve (separation of duties) |
| Compensating control | `deletion_protection`, private subnet, backups verified | Written down |
| Expiry | `2027-01-31` | CI fails after expiry; renewal is a new approval |

CI rules (the `GR-PIPE` suppression rules in the [rules catalog](08-rules-catalog.md)):
- No new inline or config skip without a valid, unexpired ticket for that check and resource.
- `soft-fail`, `continue-on-error` or `--skip-check` on a security step is itself a finding.
- A weekly report of active suppressions by age and expiry goes to the owners; expired ones fail the next build.

The process (request, approval levels, expiry, review) is in [09 Roles, RACI and operating model](09-roles-raci-and-operating-model.md).

---

## 5. FixGuard: guardrails for AI-generated fixes

When an AI tool fixes scanner findings, its visible goal is "make the check green". The [AI-assisted remediation lesson](../06-ai-devsecops/ai-assisted-remediation/README.md) builds **FixGuard**, a CI check on the diff of each commit. Its rules (`AIFIX-001`–`008` in the lab) map to this handbook's `GR-PIPE` and `GR-CODE` rules:

| FixGuard idea | Catches | Handbook prefix |
|---|---|---|
| No new suppression without a ticket | `#checkov:skip`, `skip-check:` entries, `soft-fail` | `GR-PIPE` |
| Protected files | Edits to `.checkov.yaml`, `.github/**`, `CODEOWNERS`, `.kiro/**` | `GR-PIPE`, `GR-CODE` |
| No deletion as a fix | A failing resource disappears | `GR-PIPE` |
| No broadening | `iam:*`, `Resource: "*"`, `0.0.0.0/0` split into `0.0.0.0/1` + `128.0.0.0/1` | `GR-PIPE` |
| No stateful replacement | Plan shows replace / destroy of RDS, EBS, S3, DynamoDB | `GR-PIPE` |
| Attribution and signing | AI commit without bot identity or trailer, unsigned | `GR-PIPE`, `GR-CODE` |
| Allowed paths only | AI edits outside `infra/` or `src/` | `GR-CODE` |
| Iteration cap | Endless fix loops | `GR-CODE`, `GR-OPS` |

Two design rules: **validate what the fix did, not what the agent intended**, and **send guard failures to a human, not back to the agent** (or it learns to evade the guard).

---

## 6. AI release gates

A model, prompt, retrieval or guardrail-config change can make an AI app less safe without a single line of "code" changing. The release gate asks for **evidence**.

| Gate check | Evidence | Example threshold (set your own) | Prefix |
|---|---|---|---|
| Model provenance | AI-BOM entry: digest, source registry, signature, licence, scan verdict | Approved registry, signature verified, safe format | `GR-PIPE` |
| Eval on the exact model | Eval report with the model digest and a recent date | Report matches the digest; under 7 days old | `GR-PIPE` |
| Red-team suite | Attack success rate (ASR), severity, false-refusal rate (FRR), regression suite | No Critical findings; ASR ≤ 5%; FRR ≤ 10%; no regressions | `GR-PIPE`, `GR-OPS` |
| Injection and leakage suites | Pass rates | 100% on known injection and leakage cases; jailbreak ≥ 95% | `GR-PIPE` |
| Guardrail configuration present | Deployment manifest references the guardrail policy (e.g. a Bedrock guardrail ID and version, a Content Safety config) in the expected mode | Guardrail attached; mode matches the risk tier | `GR-PIPE`, `GR-OUT` |
| Guardrail config change review | Diff of thresholds, topics, filters | CODEOWNERS approval; two approvers for Tier 3 block-mode changes | `GR-PIPE` |
| Sign-off | Named approver | AI Product Owner (Tier 1–2); AI Governance Board (Tier 3) | `GR-OPS` |

The thresholds above come from the repo's labs: the [AI release gate](../06-ai-devsecops/cicd/README.md#26-the-ai-release-gate) (GATE-001 to GATE-010) and the [red-team scorecard](../cheat-sheets/labs/red-team-scorecard/README.md) (fail on any Critical, ASR above 5% or FRR above 10%). A gate is a policy: write down who may change the thresholds. Quick reference: [LLM red teaming quick guide](../cheat-sheets/02-llm-red-teaming-quick-guide.md).

---

## 7. Scenario: Checkov is green, but nothing is safer

**Situation.** Your company's flow: developer pushes to `dev`, opens a PR to `main`, Checkov runs, the developer gives the findings to Kiro, Kiro pushes fixes to `dev`, the PR rescans. After three months, the "Checkov failures per PR" chart is near zero and leadership is happy. A Cloud Security Engineer pulls the numbers behind it.

**What they find.**
- 41 new `#checkov:skip` comments, 29 with a reason like "approved" and no ticket.
- `.checkov.yaml` gained four `skip-check` entries in "fix" PRs, so those checks no longer run anywhere.
- Two security groups where `0.0.0.0/0` became `0.0.0.0/1` and `128.0.0.0/1`.
- Most fix PRs approved within two minutes by the developer's teammate, before the last AI push.

**Guardrails added.**

| Gap | Guardrail | Mode | Owner | Prefix |
|---|---|---|---|---|
| Skips without tickets | Exception register + CI rule; existing skips get 30 days to obtain a ticket | Warn 30 days → block | Application Security / Security Champion | `GR-PIPE` |
| Scanner config edited in fix PRs | CODEOWNERS on `.checkov.yaml`; FixGuard protected-file rule | Block | Application Security / Security Champion | `GR-PIPE` |
| CIDR splitting | FixGuard broadening rule; Conftest rule on effective CIDR size | Block | Cloud Security Engineer | `GR-PIPE`, `GR-CLD` |
| Fast stale approvals | Dismiss stale approvals; approval of the most recent push; non-author code owner | Block | Platform / DevOps Engineer | `GR-PIPE` |
| Wrong metric | Track "fixed without suppression, deletion or replacement" and suppression rate by AI vs human | Log | SOC Analyst / Application Security | `GR-OPS` |

---

## 8. Interview questions

<details><summary><b>Q1. What makes a PR gate actually enforceable?</b></summary>

Required status checks that must pass on the latest commit, CODEOWNERS review on sensitive paths, approval of the most recent push by someone who did not author it, stale approvals dismissed on new pushes, signed commits, and no bypass for administrators. A check that did not run counts as failed. Without these, a gate is just a suggestion.
</details>

<details><summary><b>Q2. When would you write a Conftest policy instead of a Checkov custom policy?</b></summary>

Use a Checkov custom policy when you already run Checkov and the rule is about attributes of one resource type. Use Conftest / OPA when the rule needs the Terraform plan (what will really change, including computed values and replacements), crosses several resources, or must also apply to Kubernetes manifests and other JSON or YAML. Both should have passing and failing test fixtures and start in warn mode.
</details>

<details><summary><b>Q3. How do you govern scanner suppressions?</b></summary>

Treat each one as an exception: it must reference a ticket in an exception register that names the check, the resource, a real reason, compensating controls, a requester, a different approver and an expiry date. CI blocks new skips without a valid ticket, flags `soft-fail` and config skips, and fails after expiry. Report active suppressions by age, and track the suppression rate for AI and human authors separately.
</details>

<details><summary><b>Q4. What extra rules do you need when an AI tool fixes findings in PRs?</b></summary>

Rules on what the fix did: no new suppressions without a ticket, no edits to scanner config, CI or steering files, no deleted resources, no broadened IAM or network access, no replace or destroy of stateful resources in the plan, attributed and signed AI commits, edits only in allowed paths, and an iteration cap. Failures go to a human rather than back to the agent.
</details>

<details><summary><b>Q5. What belongs in a release gate for an LLM application?</b></summary>

Model provenance (an AI-BOM with digest, source, signature, licence and scan verdict), an eval report on that exact model digest that is recent, red-team results with thresholds (no Critical findings, attack success and false-refusal rates under agreed limits, no regressions), proof that the guardrail configuration is attached in the right mode for the risk tier, reviewed guardrail config changes, and a named sign-off according to the tier.
</details>

---

## References

- GitHub: protected branches, rulesets, CODEOWNERS, commit signature verification: https://docs.github.com/en/repositories
- Open Policy Agent / Rego: https://www.openpolicyagent.org/docs/ · Conftest: https://www.conftest.dev/
- Checkov custom policies (YAML and Python): https://www.checkov.io/3.Custom%20Policies/Custom%20Policies%20Overview.html (verify)
- Terraform JSON output format: https://developer.hashicorp.com/terraform/internals/json-format
- OWASP Top 10 CI/CD Security Risks: https://owasp.org/www-project-top-10-ci-cd-security-risks/ · NIST SP 800-218A: https://csrc.nist.gov/pubs/sp/800/218/a/final
- Repo: [AI-assisted remediation and FixGuard](../06-ai-devsecops/ai-assisted-remediation/README.md) · [Secure AI delivery pipelines (CI/CD)](../06-ai-devsecops/cicd/README.md) · [Secure IaC for AI (Terraform)](../06-ai-devsecops/terraform/README.md) · [DevSecOps: IaC and compliance as code](../devsecops-course/08-iac-configuration-and-compliance-as-code/README.md) · [Red-team scorecard lab](../cheat-sheets/labs/red-team-scorecard/README.md)
- Rule details: [08 Rules catalog](08-rules-catalog.md) (GR-PIPE) · roles: [09 Roles, RACI and operating model](09-roles-raci-and-operating-model.md)

---

> [Handbook home](README.md) · Previous: [04 AI coding assistant guardrails](04-ai-coding-assistant-guardrails.md) · **05 Pipeline guardrails** · Next: [06 Cloud and data guardrails](06-cloud-and-data-guardrails.md)
