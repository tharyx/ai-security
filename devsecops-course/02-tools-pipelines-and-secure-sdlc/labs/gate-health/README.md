# Lab: Gate health, is the security gate programme actually working?

**Topic:** running a gate programme (observe → warn → block, break-glass, gate health). Lesson: [02 section 4.1](../../02-secure-sdlc-and-security-gates.md#41-running-a-gate-programme-observe-warn-block) · **Time:** 75 minutes · **Tests:** 18, offline · **Safety:** one FAKE JSON file; nothing touches a CI server. People use the reserved `contoso.example` domain; commit SHAs are placeholders.

## What it does

The other labs in this chapter check **code**. This one checks the **gates**: a green pipeline means nothing if the scanner did not run, scanned nothing, timed out and was treated as a pass, or was bypassed by someone who should not have been able to.

Input: [fixtures/pipeline_state.json](fixtures/pipeline_state.json): services with criticality and required scanners, scanner runs, blocking rules with triage counts, break-glass overrides, suppressions and a policy block.

| Check in [gate_health.py](gate_health.py) | Finding codes | Rule it enforces |
|---|---|---|
| `scanner_health`, `check_scanners` | `SILENT_SCANNER`, `NEVER_SCANNED`, `FAILED_OPEN`, `EMPTY_SCAN` | A silent scanner is not a pass. Track the **last successful scan that scanned files**, per service and scanner, against a maximum age set by criticality |
| `check_breakglass` | `BREAKGLASS_NOT_LOGGED`, `_UNAUTHORISED`, `_TOO_BROAD`, `_LIVE_SECRET`, `_REVIEW_LATE`, `_SELF_REVIEW`, `_NOT_REVIEWED`, `_REVIEW_DUE` | Named group only; who, when, which check, which commit logged; one pipeline run; reviewed by someone else by the next business day; **never** for a verified live secret that was not rotated |
| `rule_metrics`, `check_rules` | `NOISY_BLOCKING_RULE`, `HIGH_OVERRIDE_RATE`, `BLOCK_WITHOUT_EVIDENCE` | False-positive rate and override rate **per blocking rule**; no blocking without enough triaged results from warn mode |
| `check_suppressions` | `SUPPRESSION_NO_REASON`, `_NO_OWNER`, `_NO_EXPIRY`, `_EXPIRED`, `SUPPRESSED_NEVER_OVERRIDE` | Every suppression has a checkable reason, an owner and an expiry; never-override rules cannot be suppressed |

## Run

```text
.venv/Scripts/python devsecops-course/02-tools-pipelines-and-secure-sdlc/labs/gate-health/demo.py
.venv/Scripts/python -m pytest devsecops-course/02-tools-pipelines-and-secure-sdlc/labs/gate-health -q -p no:cacheprovider
```

## Expected output (real run)

```text
gate health at 2026-12-15T10:00:00Z

== last successful scan per critical/high/low service
service/scanner      crit     last success            age d  max  status
checkout/secrets     critical 2026-12-15T08:00:00Z      0.1    1  OK
checkout/sast        critical 2026-12-15T08:02:00Z      0.1    1  OK
checkout/sca         critical 2026-12-14T23:10:00Z      0.5    1  OK
login/secrets        critical 2026-12-15T07:40:00Z      0.1    1  OK
login/sast           critical 2026-11-05T09:00:00Z     40.0    1  STALE
login/sca            critical never                       -    1  NO_GOOD_RUN
billing/secrets      high     2026-12-15T06:00:00Z      0.2    7  OK
billing/sast         high     2026-12-10T06:00:00Z      5.2    7  OK
billing/sca          high     2026-12-15T06:05:00Z      0.2    7  OK
billing/image        high     never                       -    7  NEVER
docs-site/secrets    low      2026-11-01T12:00:00Z     43.9   30  STALE

== blocking-rule quality
rule                         mode     triaged FP rate blocked overrides override rate
verified-secret              block         14     0.0       5         1           0.2
sast-sqli-string-built       block         10     0.1      10         1           0.1
sast-weak-hash               block         12    0.75      12         4          0.33
sca-critical-fix-available   block          2     0.0       2         0           0.0
iac-public-bucket            warn           6    0.33       0         0             -
sast-missing-timeout         observe        0       -       0         0             -

== findings about the gates: 22 {'critical': 2, 'high': 10, 'medium': 7, 'low': 2, 'info': 1}
[critical] BREAKGLASS_LIVE_SECRET     BG-5 verified-secret on billing: a verified secret was overridden without rotating it first
[critical] SUPPRESSED_NEVER_OVERRIDE  S-5 verified-secret billing/tests/fixtures.env: this rule may not be suppressed: rotate the secret and remove it from the file
[high    ] BREAKGLASS_NOT_LOGGED      BG-6 sast-sqli-string-built on checkout: missing commit
[high    ] BREAKGLASS_SELF_REVIEW     BG-5 verified-secret on billing: the person who used break-glass reviewed it
[high    ] BREAKGLASS_TOO_BROAD       BG-4 sast-weak-hash on login: scope 'standing': break-glass covers one pipeline run, not a standing exception
[high    ] BREAKGLASS_UNAUTHORISED    BG-2 sast-weak-hash on billing: carol@contoso.example is not in appsec-breakglass
[high    ] FAILED_OPEN                billing/sast run r-303: scanner did not finish (status 'timeout') but the pipeline passed (fail-open)
[high    ] FAILED_OPEN                login/sast run r-203: scanner did not finish (status 'skipped') but the pipeline passed (fail-open)
[high    ] HIGH_OVERRIDE_RATE         sast-weak-hash: 4 overrides / 12 blocked runs = 0.33
[high    ] NEVER_SCANNED              login/sca: required scanner has no successful run that scanned files
[high    ] NOISY_BLOCKING_RULE        sast-weak-hash: false-positive rate 0.75 > 0.2: fix or downgrade to warn
[high    ] SILENT_SCANNER             login/sast: last successful scan 40.0 days ago (max 1)
[medium  ] BLOCK_WITHOUT_EVIDENCE     sca-critical-fix-available: blocking with only 2 triaged results (min 10): run it in warn mode first
[medium  ] BREAKGLASS_REVIEW_LATE     BG-3 sast-weak-hash on checkout: reviewed 2026-12-11, due by 2026-12-09
[medium  ] EMPTY_SCAN                 login/sca run r-204: scanner reported success but scanned 0 files
[medium  ] NEVER_SCANNED              billing/image: required scanner has no successful run that scanned files
[medium  ] SUPPRESSION_EXPIRED        S-3 iac-public-bucket docs-site/infra/site.tf: expired 2026-11-30: the finding counts again
[medium  ] SUPPRESSION_NO_EXPIRY      S-4 sast-sqli-string-built checkout/report/export.py: no expiry date
[medium  ] SUPPRESSION_NO_REASON      S-2 sast-weak-hash login/util/hash.py: no reason a reviewer can check
[low     ] SILENT_SCANNER             docs-site/secrets: last successful scan 43.9 days ago (max 30)
[low     ] SUPPRESSION_NO_OWNER       S-4 sast-sqli-string-built checkout/report/export.py: no owner
[info    ] BREAKGLASS_REVIEW_DUE      BG-4 sast-weak-hash on login: review due by 2026-12-15
```

## Steps

1. Look at the scanner table. `login/sast` last succeeded **40 days ago**; every run since was `skipped`, and the pipeline still said "passed". On a dashboard that only shows pass/fail, `login` looks perfect. That is why gate health tracks **last success**, not last status.
2. `login/sca` "succeeded" but scanned **0 files** (for example the lockfile moved). An empty scan is a silent scanner in disguise.
3. Read the five overrides. Which one would you escalate first? (`BG-5`: a verified secret was bypassed, not rotated, and the same person approved it.)
4. `sast-weak-hash` blocks, has a 0.75 false-positive rate and 4 overrides in 12 blocked runs. People are routing around it. The fix is the **rule** (or downgrade it to warn), not more break-glass. `BG-4` ("turn off until January") is what happens when nobody fixes the rule.
5. `sca-critical-fix-available` was switched to blocking with only 2 triaged results. Put it back to warn and collect evidence.
6. Change `now` in the fixture to `2026-12-16T09:00:00Z` and re-run: `BG-4` moves from "review due" to "not reviewed".
7. Stretch: add a `holidays` list to the policy (for example national and state holidays for your office in India) and make `business_deadline` skip them. Add a test.

## How to check a gate report from an AI, a vendor dashboard or a colleague

- Ask for **last successful scan per critical service and scanner**, not "pipelines passed this week".
- Ask whether a scanner **error, timeout or skip** fails the pipeline. Find one run where it did. If you cannot, assume fail-open.
- Ask for the **override log** with who, when, which check, which commit, and who reviewed it. An override nobody can list is not break-glass, it is a back door.
- Ask for **false-positive rate per blocking rule** from real triage, and the override rate. A blocking rule with a high override rate is a rule problem.
- Read three suppressions at random. Can you check each reason without asking the author?

## Run the real tools (hedged, verify at source)

- **GitLab CI:** a job with `allow_failure: true` reports but never blocks; a scanner job that exits 0 on error fails open. Pipeline and job APIs give status and timestamps per job.
- **GitHub Actions:** `continue-on-error: true` has the same effect; required status checks in branch protection or rulesets decide what blocks a merge. The REST API lists workflow runs and their conclusions.
- **Jenkins:** `catchError` / `unstable` steps can hide a failed scanner. Check what the stage does when the scanner crashes, not only when it finds something.
- Feed the real run data into the same JSON shape and run this lab's checks against it.
