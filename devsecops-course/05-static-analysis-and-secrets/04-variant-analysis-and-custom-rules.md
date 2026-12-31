# Lesson 04: Variant Analysis: From One Confirmed Bug to the Whole Bug Class

**Extends:** [Lesson 03 custom rules](03-custom-rules-regex-ast-graph.md) (how to write a rule) with **what to do with a rule once a real bug proves you need one**. Not a separate syllabus line: it is the step that makes "writing custom rules" pay off ([CDE 3]).

**You will:** turn one confirmed vulnerability into a tested custom rule, hunt for the same mistake across sibling repositories, choose the fix that removes the whole class (not just the line), and track recurrence by bug class.

**Time:** 2 hours plus the lab. **Lab:** [variant-analysis](labs/variant-analysis/README.md) (19 tests, offline). **Safety:** the lab only parses fixture code. Scan only repositories you own or are allowed to scan.

> **DBA analogy.** You find one slow statement in AWR that uses literals instead of bind variables. You do not tune that one statement and walk away. You group `V$SQL` by `FORCE_MATCHING_SIGNATURE` (statements that differ only in their literals) and find the 400 siblings that the same coding habit produced. Then you fix the habit: a data-access layer that only accepts binds. Variant analysis is the same move for security bugs, and literal SQL happens to be the classic example.

## In one minute

- A confirmed bug is **evidence about a habit**, not just a defect. If one team built SQL by concatenation once, the same people, templates and copy-paste have probably done it elsewhere.
- **Variant analysis** = describe the bug precisely enough to search for it (a custom rule), then search everywhere it could live (sibling services, shared libraries, old branches, forks).
- **Fix the class**, in rungs: event → bug → **gate** (a blocking rule for new code) → **secure default** (the safe way is the easy way) → **template** (new services start safe).
- **Measure recurrence by bug class**, not by finding count. "SQL injection came back in the same repo" tells you the last fix was a patch, not a cure.

## 1. Why it matters

Attackers already work this way. When Google's Project Zero reviewed in-the-wild zero-days in the first half of 2022, **at least 9 of 18** were variants of previously patched bugs; Google's full-year review counted **17 of 41** as variants of previously reported vulnerabilities. A patch that fixes the reported line and not the root cause gives an attacker a map to the next bug.

Regulators and frameworks now say the same thing:

- **NIST SSDF (SP 800-218 v1.1, Feb 2022)**, practice **RV.3**: analyse vulnerabilities to find root causes. Task **RV.3.2** looks for patterns in root causes over time; **RV.3.3** reviews the software for similar vulnerabilities so a whole class is removed, and fixes them proactively instead of waiting for outside reports. (Task wording paraphrased; check the current revision.)
- **CISA and FBI, Secure by Design Alert "Eliminating SQL Injection Vulnerabilities in Software" (25 Mar 2024)**, written after the mass exploitation of a SQL injection in a file-transfer product: leaders should aim to remove entire classes of defect, with parameterised queries as the technical fix, rather than handling bugs case by case.

**For a SOC or cloud-security analyst** this is the same muscle as threat hunting: one confirmed malicious login becomes a detection, the detection is run across every tenant and every log source, and it becomes a scheduled analytic rule so the next one alerts. In an Indian product company or a global capability centre, an AppSec team of two or three people often covers hundreds of repositories; variant analysis is how a small team turns one pen-test finding into protection for all of them.

## 2. The variant-analysis loop

![Variant analysis: one bug, a rule, a hunt, the class fixed](../../images/dso-ch05-variant-analysis-loop.svg)

```text
confirmed bug ──> rule (tested on the fix) ──> hunt (all siblings) ──> triage ──> fix the class ──> track recurrence
      ^                                                                                                 │
      └──────────────────────────── a new confirmed bug of the same class ◄─────────────────────────────┘
```

### 2.1 Start from a confirmed bug, and read the fix

Start from a **confirmed** bug (a pen-test finding that was reproduced, a bug-bounty report, an incident), not from a scanner's guess. The fix commit is the best specification you will ever get: it shows the unsafe shape and the safe shape side by side.

From the fix, write down four things:

| Write down | Example (the lab's `payments-api` fix) |
|---|---|
| **Sink**: the dangerous call | `cursor.execute()` |
| **Bad shape**: how the argument was built | SQL text concatenated with a request value |
| **Safe shape**: what the fix did | constant SQL text plus a bind-parameter tuple |
| **Bug class**: a stable name | CWE-89 SQL injection |

### 2.2 Generalise from the instance to the class

The exact rule ("concatenation inside `execute()`") is too narrow. Ask what **other ways the same habit shows up**:

- **Sink family:** `execute` and `executemany`; the ORM's raw-SQL escape hatch (`text()`, `.raw()`, `.extra()`); the same call in another language (`Statement.executeQuery` in Java).
- **Every way to build the string:** concatenation, f-strings / template literals, `.format()`, `%`, `join`.
- **Indirection:** the string built in a variable first, or in a helper function.
- **What makes it safe:** a constant, a module-level constant, bind parameters, a strict allow-list. Model these, or the rule will drown people in false positives.

Then **self-test** the rule, exactly like `semgrep --test` with `ruleid:` / `ok:` annotations: the rule must **flag the code before the fix** and **stay quiet on the code after the fix**. A rule that cannot fail proves nothing. In the lab, the exact rule finds **1** open variant across three sibling repos; the generalised rule finds **6**.

### 2.3 Hunt across sibling repos

"Everywhere it could live" is an inventory question before it is a scanning question:

1. **Siblings:** services from the same team, the same template, the same contractor, the same year. Use the service catalogue and `CODEOWNERS`, not memory.
2. **Shared code:** internal libraries and copied-in snippets (search for a distinctive helper name).
3. **Old and side branches:** release branches still deployed, long-lived feature branches, archived but still-running repos.
4. **Other languages:** the same habit in the Java batch job and the Node front end.
5. **Generated and AI-written code:** coding assistants reproduce common unsafe patterns; scan their output like any other code (see [CAISP ai-code-weaknesses](../../caisp-course/ch4-ai-attacks-and-defenses-devops/labs/ai-code-weaknesses/README.md)).

Triage each hit: true positive (ticket with owner and SLA), false positive (improve the rule, not just suppress), or accepted with a **reason a reviewer can check** and an expiry. Prioritise internet-facing and crown-jewel services first.

## 3. Fixing the class: the ladder

| Rung | What it means | Example for SQL injection | Who usually owns it |
|---|---|---|---|
| **1. Event** | Something happened: report, pen-test, incident, bounty | Pen-test report `BUG-152` | Whoever received it |
| **2. Bug** | Confirmed, fixed, with a regression test so it cannot silently return | Bind parameter + a test that sends `' OR 1=1 --` | Service team |
| **3. Gate** | A rule in CI blocks **new** instances of the class in every repo | The variant rule as a blocking SAST check on changed code, with a break-glass path ([chapter 2 lesson 02](../02-tools-pipelines-and-secure-sdlc/02-secure-sdlc-and-security-gates.md#41-running-a-gate-programme-observe-warn-block)) | AppSec + platform |
| **4. Secure default** | The safe way is the easy way; the unsafe way is hard or impossible | A data-access helper that only accepts SQL text + parameters; raw `execute` with a non-constant string is banned by lint | Platform / framework team |
| **5. Template** | New services start safe without anyone remembering | The service template (paved road) ships the helper, the rule and its tests | Platform team |

Most teams stop at rung 2. Rung 3 stops the bleeding; rungs 4 and 5 stop the habit. Each rung should be **evidenced**: a link to the regression test, the rule and its last run, the helper's adoption rate, the template's version.

## 4. Tracking recurrence by bug class

Count by **bug class** (CWE or your own stable taxonomy), over a fixed window (for example 12 months):

| Measure | Why |
|---|---|
| Confirmed bugs per class | Which habits cost you most |
| **Recurred?** (more than one confirmed bug of the class in the window) | One-off or habit |
| **Same repo twice?** | The strongest sign the last fix was a patch, not a cure |
| Open variants from the latest hunt | How much of the class is still out there |
| Highest ladder rung reached, and the **next rung** | What to build next |
| Time from first confirmed bug to gate | How fast the organisation learns |

Avoid "number of findings" as the headline: it goes down when people stop scanning. "Classes that recurred after reaching rung 3" should trend to zero; if one does, the rule has a hole (the hunt for *why* is itself variant analysis).

The lab's report puts SQL injection first: it recurred, there are six open variants, and the next rung is the **gate**. Hard-coded credentials also recurred but already have a gate and a secure default (a secrets manager), so their next rung is the template.

## 5. Real tools: Semgrep and CodeQL for the hunt

Hedged: syntax and features change; verify in the official documentation. More detail in [real-tools/semgrep-codeql.md](real-tools/semgrep-codeql.md).

**Semgrep** (pattern rules that look like the code):

```yaml
rules:
  - id: sqli-string-built-query
    languages: [python]
    severity: ERROR
    message: SQL text built from a value; use constant SQL text and bind parameters.
    pattern-either:
      - pattern: $CUR.execute("..." + $X, ...)
      - pattern: $CUR.execute(f"...", ...)
      - pattern: $CUR.execute("...".format(...), ...)
      - pattern: $CUR.execute("..." % $X, ...)
```

- Tests live next to the rule: `rules/sqli-string-built-query.yaml` pairs with `rules/sqli-string-built-query.py`; put `# ruleid: sqli-string-built-query` above lines that must match and `# ok: sqli-string-built-query` above lines that must not (`todoruleid:` / `todook:` mark known gaps). Run `semgrep --test rules/`.
- Put the **original bug** and the **original fix** into the test file. That is your self-test.
- For values built in a variable or a helper, use taint mode (`mode: taint` with `pattern-sources`, `pattern-sinks`, `pattern-sanitizers`); cross-file taint may need the commercial engine (verify).

**CodeQL** (queries over a code database; strong data flow):

- A taint query defines a configuration module implementing `DataFlow::ConfigSig` with `isSource`, `isSink` and an optional `isBarrier`, and uses it through `TaintTracking::Global<...>`; path queries use `flowPath(source, sink)`.
- **Multi-repository variant analysis (MRVA)** in the CodeQL extension for VS Code runs one query across a list of GitHub repositories (up to 1,000 per run, only repositories that have a CodeQL database, run from a "controller repository" that must be private to analyse private code). Licensing for private code needs GitHub Code Security / Advanced Security (verify).

**Plain Python `ast`** (the lab) is enough to learn the loop offline and is a real option for an internal Python-only codebase.

## 6. Hands-on

### 6.1 Repo lab

```text
.venv/Scripts/python devsecops-course/05-static-analysis-and-secrets/labs/variant-analysis/demo.py
.venv/Scripts/python -m pytest devsecops-course/05-static-analysis-and-secrets/labs/variant-analysis -q -p no:cacheprovider
```

Real output (excerpt):

```text
== 3. hunt across three sibling repos
exact rule: 1 open   generalised rule: 6 open, 1 suppressed
...
== 4. recurrence by bug class (window: 365 days to 2026-12-15 )
bug class                        confirmed recurred open variants  next rung
----------------------------------------------------------------------------
CWE-89 SQL injection                     2      yes             6  gate
CWE-798 hard-coded credential            2      yes             0  template
CWE-639 IDOR                             1       no             0  gate
CWE-78 OS command injection              1       no             0  gate
* = the same repo had this class twice in the window
```

The full output and step-by-step tasks are in the [lab README](labs/variant-analysis/README.md).

### 6.2 By hand (no tools)

1. Take one fixed security bug from your own backlog (or the lab's fix commit). Fill in the four-row table from section 2.1.
2. List five ways the same habit could be written that your fix would not catch.
3. Search for each with your code host's search (for example `execute(` plus `+`, `f"`, `.format(`) in the sibling repos you own. Count hits. Open five and triage them by hand.
4. Write the ladder for that class: which rungs exist today, with evidence links? Which is next, and who owns it?

## 7. Break it yourself

- Remove `"format"` from `DYNAMIC_SHAPES` in a copy of the lab code. Which test fails, and which variant would you now miss in production?
- Change the suppression in `report.py` to `# variant-ok: false positive`. It still suppresses. Is that reason checkable? Write a rule for your review checklist that would reject it.
- Make the rule "flag every `execute()` call". The self-test fails (`quiet_after` is false). That is the point of the self-test.

## 8. Real-world scenarios

- **Pen-test finding in one microservice.** The vendor's report names one endpoint. You derive a rule, scan 60 services, find 9 variants in 4 services from the same template, and fix the template. The re-test report shows one fix; your change record shows the class closed.
- **The second SQL injection in the same repo within a year.** The first fix escaped quotes by hand. The recurrence report flags "same repo twice"; the action is rung 4 (a data-access helper) rather than a third patch.
- **A cloud misconfiguration "bug class".** A public storage bucket is found. The same loop applies to infrastructure as code: a policy rule (for example in Checkov or OPA) self-tested on the bad and fixed Terraform, a hunt across all accounts and subscriptions, then a guardrail at the organisation level (Azure Policy deny, AWS SCP) as the secure default. See [chapter 8](../08-iac-configuration-and-compliance-as-code/README.md).
- **SOC parallel.** One confirmed OAuth consent-phishing case becomes a KQL hunt across all tenants, then a scheduled analytic rule, then a tenant setting that blocks user consent to unverified apps (the secure default).

## 9. How to check an AI's, a vendor's or a colleague's variant hunt

| Ask | Good answer | Red flag |
|---|---|---|
| Show the rule's self-test | It flags the original bug and passes the fixed code | "The rule found nothing, so we're clean" with no test |
| What was scanned? | Repo list, branches, commit or date, plus what was out of scope | "All repos" with no list; only the default branch |
| What can the rule not see? | Named limits: helpers in other files, other languages, dynamic code | "It catches everything" |
| How were hits triaged? | Each hit: TP / FP / accepted with a checkable reason and expiry | Bulk suppression; "false positive" as the only reason |
| What changes so it cannot recur? | A gate, a secure default or a template change, with an owner and date | Only individual tickets |
| How is recurrence measured? | Per bug class, fixed window, same-repo flag | Raw finding counts going down |

An AI assistant is useful for listing other syntactic shapes of the bug and drafting the rule. It is not evidence: run the self-test yourself and spot-check its triage.

## 10. Common mistakes

- Fixing the reported line and closing the ticket (no hunt).
- Searching for the **exact** fixed line; variants are written differently.
- A rule with no tests, or tested only on the bad code.
- Hunting only on the default branch of the repo where the bug was found.
- Suppressing hits with "false positive" and no checkable reason or expiry.
- Turning the new rule straight to **blocking** across the company on day one: start in warn mode, measure the false-positive rate, then block (see the gate programme in [chapter 2](../02-tools-pipelines-and-secure-sdlc/02-secure-sdlc-and-security-gates.md#41-running-a-gate-programme-observe-warn-block)).
- Counting findings instead of classes.

## 11. Interview Q&A

<details>
<summary>1. What is variant analysis?</summary>

Taking one known vulnerability, describing its root cause as a searchable pattern (a custom rule or query), and searching the rest of the code for other instances of the same mistake. The goal is to remove the class, not just the reported instance.
</details>

<details>
<summary>2. You get a pen-test finding for SQL injection in one endpoint. Walk me through what you do after the fix.</summary>

Read the fix commit; write down the sink, the bad shape, the safe shape and the class. Write a rule, generalise it to other sinks and string-building shapes, and self-test it on the before and after code. Hunt across sibling services, shared libraries and deployed branches. Triage hits with owners and SLAs. Then fix the class: a CI gate for new code, a safe data-access helper as the default, and the service template. Track recurrence of the class over the next 12 months.
</details>

<details>
<summary>3. Why is "fix the line" not enough?</summary>

The same developers, templates and copy-paste produced the bug, so siblings are likely. Attackers know this too: Project Zero found about half of the in-the-wild 0-days it saw in the first half of 2022 were variants of previously patched bugs.
</details>

<details>
<summary>4. How do you know a custom rule is good enough to block a build?</summary>

It passes its self-test (flags the original bug, quiet on the fix), it has labelled positive and negative test cases, its false-positive rate in warn mode on real changes is low enough to defend, developers can run it locally, and the failure message says what to change.
</details>

<details>
<summary>5. What is the difference between a gate and a secure default?</summary>

A gate detects and blocks the unsafe pattern after someone writes it. A secure default makes the safe way the easy way (a helper that only accepts parameters, a framework that escapes by default), so the unsafe pattern is rarely written at all. You want both: the gate catches what the default misses.
</details>

<details>
<summary>6. Which metric shows a variant-analysis programme is working?</summary>

Recurrence by bug class: classes confirmed more than once in a window, especially in the same repo, and classes that recurred after a gate existed. Also time from first confirmed bug to gate. Raw finding counts are a poor measure because they fall when scanning stops.
</details>

<details>
<summary>7. Semgrep or CodeQL for a hunt?</summary>

Semgrep for quick patterns that look like the code, in many languages, with simple rule tests (`semgrep --test`). CodeQL when the value flows through variables and functions and you need data-flow queries, and when you want multi-repository variant analysis over many GitHub repositories. Check licensing for private code.
</details>

<details>
<summary>8. How is this like threat hunting in a SOC?</summary>

One confirmed incident gives you a pattern (a TTP or IOC). You write a query, run it across all tenants and log sources, triage the hits, then turn it into a scheduled detection and, ideally, a preventive setting. Recurrence of the technique tells you whether the prevention worked.
</details>

## 12. Checklist

- [ ] I can describe a confirmed bug as sink, bad shape, safe shape and class.
- [ ] I can generalise an exact rule and self-test it on the before and after code.
- [ ] I can list where siblings live (services, shared libraries, branches, other languages, AI-written code).
- [ ] I can name the five rungs (event, bug, gate, secure default, template) with evidence for each.
- [ ] I can build a recurrence-by-class report and say what the next rung is.
- [ ] I can check someone else's hunt with the questions in section 9.

## References

- NIST SP 800-218, Secure Software Development Framework v1.1 (Feb 2022), practice RV.3: <https://csrc.nist.gov/pubs/sp/800/218/final>
- CISA and FBI, Secure by Design Alert: Eliminating SQL Injection Vulnerabilities in Software (25 Mar 2024): <https://www.cisa.gov/resources-tools/resources/secure-design-alert-eliminating-sql-injection-vulnerabilities-software>
- Google Project Zero, "2022 0-day In-the-Wild Exploitation…so far" (June 2022), on the Google Project Zero blog (search the title); Google, "The ups and downs of 0-days: A Year in Review of 0-days Exploited In-the-Wild in 2022" (July 2023), on the Google Security Blog
- Semgrep docs, testing rules: <https://semgrep.dev/docs/writing-rules/testing-rules>
- CodeQL docs, analysing data flow in Python: <https://codeql.github.com/docs/codeql-language-guides/analyzing-data-flow-in-python/>; GitHub docs, multi-repository variant analysis: <https://docs.github.com/en/code-security/codeql-for-vs-code/getting-started-with-codeql-for-vs-code/running-codeql-queries-at-scale-with-multi-repository-variant-analysis>
- MITRE CWE (bug-class names): <https://cwe.mitre.org/>
- Repo: [lesson 03 custom rules](03-custom-rules-regex-ast-graph.md), [custom-rules lab](labs/custom-rules-regex-ast-graph/README.md), [chapter 14 vulnerability management](../14-vulnerability-management/README.md), [CSE ch2 SAST lab](../../csse-course/ch2-attacking-code-and-application-supply-chain/labs/sast/README.md).

---

**Prev:** [Lesson 03: custom rules with regex, AST and graphs](03-custom-rules-regex-ast-graph.md) · **Next:** [Chapter 06: Dynamic Analysis](../06-dynamic-analysis/README.md)
