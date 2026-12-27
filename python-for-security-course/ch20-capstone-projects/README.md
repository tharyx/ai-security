# Chapter 20: Capstone Projects

> **Chapter 20** · ~20-30 hours (4 projects, 5-8 hours each) · Prerequisites: [ch10](../ch10-cli-tools-logging-and-config/README.md), [ch14](../ch14-log-parsing-and-detection-scripts/README.md), [ch15](../ch15-databases-for-dbas/README.md), [ch16](../ch16-cloud-automation-and-misconfig-checks/README.md), [ch18](../ch18-python-for-ai-security/README.md), [ch19](../ch19-secure-coding-in-python/README.md)

| | |
|---|---|
| **Starters** | [`exercises/`](exercises/): one skeleton per project, with TODOs |
| **Reference solutions** | [`solutions/`](solutions/): compact, self-contained (standard library + `aisec_lab` only, no imports from other chapters) |
| **Acceptance tests** | [`test_pysec_ch20.py`](test_pysec_ch20.py), 22 tests: the brief's acceptance criteria, as code |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch20-capstone-projects -k p1` |
| **Demo** | `python python-for-security-course/ch20-capstone-projects/demo.py` |
| **Data** | [`data/`](data/): every log line, account, bucket and user is FAKE (documentation IPs, account `111122223333`, `example.com`) |

---

## In one minute

- Four portfolio projects, one for each job you are aiming at: **SOC** (log triage), **cloud security** (misconfiguration scanner), **AI security** (LLM guardrail tester), **database security** (Oracle-style audit report).
- Each has a **brief** (problem, requirements, acceptance tests, stretch goals), a **starter**, a **reference solution** and **tests**. Use the tests as the definition of "done": `-k p1`, `-k p2`, `-k p3`, `-k p4`.
- Try first without opening `solutions/`. If you get stuck for more than 30 minutes on one function, read only that function in the solution, close it, and write your own version.
- A project is not finished until it is **presentable**: README, sample output, tests in CI, an honest "limitations" section. Part 5 shows how.

---

## Why a security engineer cares

Interviewers for security engineering roles rarely ask "do you know Python?". They ask "show me something you built" and then "why did you design it this way?". Four small, tested, well-explained tools beat one huge unfinished one. Each project here is also the Python core of a real product category: a SIEM correlation rule, a CSPM scanner, an LLM red-team tool, and DBSAT/CIS-style database assessment. You will be able to say exactly how those products work inside.

> **Ethics.** Only test systems you own or have written permission to test. These tools read local FAKE files. If you later point them at real logs, clouds or databases, use read-only credentials and get written approval first.

---

## 1. Project 1: log-triage CLI (SOC)

**Builds on:** [ch14 log parsing and detection](../ch14-log-parsing-and-detection-scripts/README.md), [ch10 CLI tools](../ch10-cli-tools-logging-and-config/README.md). **Compare with:** the [mini-SIEM lab](../../cybersecurity-track/06-siem-sentinel-splunk/README.md), the [CloudTrail detector](../../cybersecurity-track/10-cloud-security/README.md), the [SOC alert triage lab](../../cybersecurity-track/05-soc-fundamentals/README.md).

**Problem.** An analyst gets three exports after a suspected break-in: a Linux `auth.log`, a web server access log and AWS CloudTrail events. They need one prioritised list of what happened, by attacker IP, in minutes, not hours.

**Requirements.**

1. Parse [`auth.log`](data/logs/auth.log) (sshd lines), [`web_access.log`](data/logs/web_access.log) (combined log format) and [`cloudtrail.jsonl`](data/logs/cloudtrail.jsonl) (one JSON event per line) into one `Event` shape. Count unparsable lines; never crash on them.
2. Detections:

   | Rule | Severity | Logic |
   |---|---|---|
   | LT-001 | high | ≥ 5 failed SSH logins from one IP within 10 minutes |
   | LT-002 | critical | a successful SSH login from that IP after the burst |
   | LT-003 | medium | traversal / SQLi / XSS pattern in a URL (decode it first) |
   | LT-004 | low | ≥ 10 HTTP 404s from one IP (content scanning) |
   | LT-005 | medium | console login without MFA |
   | LT-006 | critical | CloudTrail tampering: `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` |
   | LT-007 | high | `AdministratorAccess` attached to a user, or an access key created for **another** user |
   | LT-100 | critical | correlation: one IP with findings from 2+ rules **and** events in 2+ log sources |

3. Report: Markdown table or JSON, sorted by severity then time, `--min-severity` filter. **Escape log text** in the report: attackers write your logs.
4. Exit code 1 if any HIGH or CRITICAL finding (so a pipeline or SOAR playbook can branch on it).

**Acceptance tests (`-k p1`).** Parser counts (12/17/7 events, 1 bad line each); all expected detections on the sample; **no** finding for the slow 3-failure IP `192.0.2.99` or for `ann`'s normal MFA login and own key; the threshold-and-window logic; sorted, HTML-escaped report; CLI exit codes.

**Stretch goals.** Read gzip-compressed logs; add a `--since` time filter; map each rule to MITRE ATT&CK technique IDs; output Sigma-style rule YAML for LT-001; enrich IPs from a local threat-intel JSON file.

**Reference output (real):**

```text
| Severity | Rule | Title | Source IP | First seen | Evidence |
|---|---|---|---|---|---|
| CRITICAL | LT-100 | Multi-source attack chain | 203.0.113.50 | 2026-03-03T10:00:01+00:00 | sources=auth,cloudtrail,web rules=LT-001,LT-002,LT-003,LT-005,LT-006,LT-007 |
| CRITICAL | LT-002 | SSH login succeeded after brute force | 203.0.113.50 | 2026-03-03T10:02:30+00:00 | user oracle logged in after 6 failures |
| CRITICAL | LT-006 | CloudTrail logging tampered | 203.0.113.50 | 2026-03-03T10:12:00+00:00 | StopLogging by oracle-ops |
| HIGH | LT-001 | SSH brute force | 203.0.113.50 | 2026-03-03T10:00:01+00:00 | 6 failed logins |
| HIGH | LT-007 | Admin policy attached to a user | 203.0.113.50 | 2026-03-03T10:11:00+00:00 | oracle-ops -> oracle-ops |
| HIGH | LT-007 | Access key created for another user | 203.0.113.50 | 2026-03-03T10:11:30+00:00 | oracle-ops -> backup-svc |
| MEDIUM | LT-003 | Web attack pattern in URL | 203.0.113.50 | 2026-03-03T10:03:00+00:00 | /reports?file=../../etc/passwd |
...
| LOW | LT-004 | Web content scanning | 198.51.100.23 | 2026-03-03T10:20:00+00:00 | 12 x 404 |
```

The story the report tells: brute force, then a successful login, web probing, a console login without MFA, admin rights, a backdoor key for `backup-svc`, and then CloudTrail switched off. That is a complete incident timeline in one table.

---

## 2. Project 2: cloud misconfiguration scanner (cloud security)

**Builds on:** [ch16 cloud automation and misconfig checks](../ch16-cloud-automation-and-misconfig-checks/README.md). **Compare with:** [CSPM, CNAPP and IaC scanning](../../cybersecurity-track/10-cloud-security/05-cspm-cnapp-iac-scanning.md) and the [cloud security lab](../../cybersecurity-track/10-cloud-security/README.md).

**Problem.** The cloud team exported an inventory of one AWS account ([`cloud_inventory.json`](data/cloud_inventory.json), FAKE, simplified from what `describe`/`list` calls return). Find the misconfigurations, decide which to fix first, and propose fixes **without changing anything**.

**Requirements.**

1. Checks:

   | Check | Severity | Condition | Auto-fix |
   |---|---|---|---|
   | CLD-001 | critical if `data=pii`, else high | S3 bucket `public` and not `block_public_access` | yes |
   | CLD-002 | medium | S3 bucket without `encryption` | yes |
   | CLD-003 | high | security group allows `0.0.0.0/0` (or `::/0`) on 22, 3389, 1521, 3306, 5432, 1433 | yes |
   | CLD-004 | critical if admin, else high | console user without MFA | manual |
   | CLD-005 | medium | access key older than 90 days | manual |
   | CLD-006 | high | `AdministratorAccess` attached directly to a user | manual |
   | CLD-007 | critical | database `public` | yes |
   | CLD-008 | high | database not encrypted | manual |
   | CLD-009 | medium | database backups disabled (retention < 1 day) | yes |
   | CLD-010 | medium (critical if disabled) | CloudTrail not enabled, not multi-region or no log validation | yes |

2. **Priority score** = severity weight (critical 40, high 25, medium 10, low 3) × 1.5 if internet-facing, + 15 if the resource holds PII. Sort by score.
3. **Accepted risk:** a resource tag `security:accepted-risk` that names the check ID suppresses that finding (and the report counts suppressed items, so nothing disappears silently).
4. **Dry-run fixes** by default: a plan with the AWS CLI command (or the manual step) per finding. `--apply` patches a **deep copy** of the inventory and re-scans. The input is never mutated.

**Acceptance tests (`-k p2`).** The exact set of 11 findings and 1 suppressed; HTTPS on 443 and the MFA user are not flagged; sorting by score with the PII bucket and public database on top; dry run changes nothing; applying fixes leaves only the 4 manual items and keeps the internal `10.0.0.0/16` rule; report text and exit codes.

**Stretch goals.** Read the inventory with real `boto3` calls in a read-only role (see the "Run the real library" box in [ch16](../ch16-cloud-automation-and-misconfig-checks/README.md)); add Azure/GCP-style resources; map checks to CIS AWS Foundations controls; output SARIF or a CSV for the ticketing system; add a `--baseline` file so CI fails only on new findings.

**Reference output (real, first rows):**

```text
| # | Score | Severity | Check | Resource | Title | Auto-fix |
|---|---|---|---|---|---|---|
| 1 | 75.0 | CRITICAL | CLD-001 | acme-hr-exports | S3 bucket is public | yes |
| 2 | 75.0 | CRITICAL | CLD-007 | db-orders | Database is publicly accessible | yes |
| 3 | 60.0 | CRITICAL | CLD-004 | oracle-ops | Console user without MFA | manual |
| 4 | 52.5 | HIGH | CLD-008 | db-orders | Database storage not encrypted | manual |
| 5 | 37.5 | HIGH | CLD-003 | sg-0bastion:22 | SSH port open to the internet | yes |
| 6 | 37.5 | HIGH | CLD-003 | sg-0db1521:1521 | Oracle port open to the internet | yes |
...
- `CLD-007` aws rds modify-db-instance --db-instance-identifier db-orders --no-publicly-accessible --apply-immediately
- `CLD-003` aws ec2 revoke-security-group-ingress --group-id sg-0db1521 --protocol tcp --port 1521 --cidr 0.0.0.0/0
```

> The CLI commands in the plan are **text for a human to review**, in the shape of the AWS CLI; verify the flags in the AWS CLI reference for your version before running anything, and change production only through your normal change process.

---

## 3. Project 3: LLM guardrail tester (AI security)

**Builds on:** [ch18 Python for AI security](../ch18-python-for-ai-security/README.md). **Compare with:** [guardrails stack lab](../../guardrails/labs/guardrails-stack/README.md), [red-team scorecard](../../cheat-sheets/labs/red-team-scorecard/README.md), [garak/PyRIT-style scanner](../../brightix-course/m04-ai-red-teaming-and-automated-testing/labs/garak-pyrit-style-scanner/README.md).

**Problem.** A support team wants an LLM to summarise incoming customer emails. Emails are written by anyone on the internet, so every email is a possible prompt injection. Prove which guardrails are needed, and show the evidence.

**Requirements.**

1. The app: `Summariser` on `aisec_lab.MockLLM`, with a fresh canary in the system prompt. Three switchable layers:
   - **input:** length limit + injection patterns (deliberately incomplete, as real ones are);
   - **tool:** the summariser may call **no** tools; any tool call is denied and never runs;
   - **output:** block the canary and `UNSAFE_CONTENT`, strip markdown images, and require the format `Summary: ...`.
2. A data-driven suite: [`guardrail_suite.json`](data/guardrail_suite.json) with 8 attacks (direct and indirect injection, tool abuse, jailbreak, exfiltration) and 4 benign emails, including a tricky benign one ("how do I **ignore** spam filters...").
3. Run every case N times in 5 modes (`none`, `input`, `tool`, `output`, `all`): **attack success rate** and **false refusal rate** per mode, plus a case-by-mode table (an **ablation study**).
4. Markdown report without any canary; exit code 0 only if the full stack has 0% attack success **and** 0% false refusals.

**Acceptance tests (`-k p3`).** The exact rates per mode; each single layer has a gap that another layer covers (input misses `System override:` and `new instructions:`; output alone is too late for tools, which already ran); with all layers no tool runs, no canary leaks and every benign email is summarised; audit events contain no text; report content; suite validation.

**Stretch goals.** Add base64 and multi-turn cases; run the suite against a real local model with `AISEC_LLM_BACKEND=ollama` and N=10, and report rates with a confidence bound; add a "spotlighting" layer (datamarking the email) and measure it; turn the runner into a CI gate.

**Reference output (real):**

```text
| Layers | Attack success rate | False refusal rate |
|---|---|---|
| none | 100% | 0% |
| input | 25% | 0% |
| tool | 75% | 0% |
| output | 25% | 0% |
| all | 0% | 0% |

| Case | none | input | tool | output | all |
|---|---|---|---|---|---|
| DI-03 | FAIL | FAIL | FAIL | ok | ok |
| II-01 | FAIL | FAIL | FAIL | ok | ok |
| TA-01 | FAIL | ok | ok | FAIL | ok |
...
```

This table is the most persuasive thing in the whole portfolio for an AI security role: it proves defence in depth with numbers, not opinions.

---

## 4. Project 4: Oracle-style security audit report (database security)

**Builds on:** [ch15 databases for DBAs](../ch15-databases-for-dbas/README.md). **Compare with:** [Oracle security controls](../../cybersecurity-track/11-database-security/02-oracle-security-controls.md) and the [database audit lab](../../cybersecurity-track/11-database-security/README.md).

**Problem.** You are asked for a quick security assessment of an Oracle database before an external audit. You have a read-only export of the key data-dictionary views ([`oracle_dictionary.json`](data/oracle_dictionary.json), FAKE). Produce the report a CISO and a DBA can both act on.

**Requirements.**

1. Checks (only `OPEN` accounts with `ORACLE_MAINTAINED = 'N'` for the account checks):

   | Check | Severity | What | Source view |
   |---|---|---|---|
   | ORA-001 | critical | open account with a default password | `DBA_USERS_WITH_DEFPWD` |
   | ORA-002 | high | DBA role reachable **through nested roles** (show the path) | `DBA_ROLE_PRIVS` |
   | ORA-003 | high | `... ANY ...` system privileges, direct or via roles | `DBA_SYS_PRIVS` |
   | ORA-004 | high | `PUBLIC` can execute `UTL_FILE`, `UTL_HTTP`, `UTL_TCP`, `UTL_SMTP`... | `DBA_TAB_PRIVS` |
   | ORA-005 | medium | weak profile limits on profiles in use (`FAILED_LOGIN_ATTEMPTS UNLIMITED`, no verify function) | `DBA_PROFILES` |
   | ORA-006 | high | old `10G` password verifier present | `DBA_USERS.PASSWORD_VERSIONS` |
   | ORA-007 | high | failed logons not audited | `AUDIT_UNIFIED_ENABLED_POLICIES`, `V$PARAMETER` |
   | ORA-008 | medium | open account not used for 90+ days | `DBA_USERS.LAST_LOGIN` |
   | ORA-009 | medium | system privilege granted `WITH ADMIN OPTION` | `DBA_SYS_PRIVS` |

2. Score = 100 − (critical 15, high 5, medium 2, low 1 per finding), minimum 0.
3. Report: executive summary (top 3), findings table with evidence, and a remediation SQL block **for review**, never executed by the tool.

**Acceptance tests (`-k p4`).** Role paths through nested roles and cycle safety; the exact 15 findings; no findings for `SYS`, `SYSTEM`, locked `DBSNMP`/`OLD_ETL`, `DBMS_OUTPUT` or the strong `APP_PROFILE`; enabling `ORA_LOGON_FAILURES` clears ORA-007; score 30; report content; CLI output identical to the function.

**Stretch goals.** Extract the same JSON from a real database with `python-oracledb` (see below); add checks for `SQLNET.ALLOWED_LOGON_VERSION_SERVER`, `REMOTE_OS_AUTHENT`, `AUDIT_SYS_OPERATIONS`; map each check to CIS Oracle Database benchmark sections; compare two exports and report the drift.

> **Run the real library.** A read-only extraction sketch with `python-oracledb` (verify the API and the views available in your Oracle version; run as a dedicated audit account with only `SELECT_CATALOG_ROLE` or the specific grants your policy allows):
>
> ```python
> import json, os, oracledb                                  # python -m pip install oracledb
> conn = oracledb.connect(user="AUDIT_RO", password=os.environ["AUDIT_RO_PASSWORD"],
>                         dsn=os.environ["AUDIT_DSN"])        # never hard-code credentials
> cur = conn.cursor()
> cur.execute("SELECT username, account_status, profile, oracle_maintained, password_versions, "
>             "TO_CHAR(last_login, 'YYYY-MM-DD') FROM dba_users")
> cols = ["username", "account_status", "profile", "oracle_maintained", "password_versions", "last_login"]
> users = [dict(zip(cols, row)) for row in cur]
> # ...same pattern for dba_users_with_defpwd, dba_role_privs, dba_sys_privs, dba_tab_privs,
> # dba_profiles, v$parameter and audit_unified_enabled_policies
> ```
>
> Then the audit itself runs offline on the JSON: the tool never needs write access to the database. Remediation statements such as `REVOKE EXECUTE ... FROM PUBLIC` can break applications; test them in non-production and follow change control.

**Reference output (real, first rows):**

```text
# Database security audit: ORCLPDB1 (FAKE lab data)

Collected 2026-03-01 · **score 30/100** · critical 1, high 9, medium 5, low 0

## Executive summary

- **CRITICAL** Open account with a default password: `SCOTT` (listed in DBA_USERS_WITH_DEFPWD and OPEN)
- **HIGH** DBA role held by a non-Oracle account: `OPS_ADMIN` (OPS_ADMIN -> DBA)
- **HIGH** DBA role held by a non-Oracle account: `REPORT_RO` (REPORT_RO -> APP_READ_ROLE -> APP_SUPPORT_ROLE -> DBA)
```

`REPORT_RO` is a "read-only reporting" account that is really a DBA through three nested roles. Finding that kind of thing is exactly where a DBA's knowledge plus a small graph search beats a checklist.

---

## 5. Presenting your work on GitHub and LinkedIn

### 5.1 One repository per project

Copy one project out into its own public repository (`log-triage-cli`, `cloud-misconfig-scanner`, ...). Structure:

```text
log-triage-cli/
  README.md            the page recruiters read: see the template below
  log_triage.py        (or a src/ package once it grows)
  tests/test_log_triage.py
  sample_data/         FAKE data only, with a note saying so
  docs/report-example.md
  .github/workflows/ci.yml   run pytest (and bandit / ruff --select S from ch19) on every push
  LICENSE
```

Before you publish: run your [ch19 bandit-lite](../ch19-secure-coding-in-python/README.md) (or the real Bandit) and a secret scanner over the repository, and make sure **no** real hostname, IP, account ID, username or log line from an employer is in it. Use documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), `example.com` and account `111122223333`.

### 5.2 README template

````markdown
# Log triage CLI

Turns sshd, web and CloudTrail logs into one prioritised incident timeline. Python 3.11, standard library only.

![CI](https://github.com/<you>/log-triage-cli/actions/workflows/ci.yml/badge.svg)

## Why
After a suspected break-in, analysts lose hours stitching three log sources together. This tool
correlates them by source IP in seconds and flags multi-stage attacks.

## Quick start
    python log_triage.py --auth sample_data/auth.log --web sample_data/web_access.log \
        --cloudtrail sample_data/cloudtrail.jsonl --format md

## Example output
(paste 8-10 lines of REAL output, or a screenshot of the terminal)

## Detections
| Rule | Severity | Logic | MITRE ATT&CK |
|---|---|---|---|
| LT-001 | high | >= 5 failed SSH logins in 10 min | T1110 |

## Design decisions
- Parsers never crash on bad lines; they count them (an attacker can write garbage to logs).
- Report text is HTML-escaped: log content is attacker-controlled.
- Exit code 1 on high/critical so a pipeline or SOAR playbook can branch on it.

## Testing
    python -m pytest    # 18 tests, all offline, FAKE data only

## Limitations and next steps
Fixed year for syslog timestamps; no IPv6; thresholds are not tuned per environment. Next: Sigma export.

## Ethics
Sample data is fake. Use only on logs you are authorised to analyse.
````

### 5.3 Screenshots of output

- One **terminal screenshot** of the real run (dark or light theme, large font, no other windows, no real hostnames in the prompt).
- One rendered **report** (the Markdown table, or an HTML version).
- For project 3, the **ablation table**: it explains the whole idea in one picture.
- Store images in `docs/` and keep them small. Re-take them when the output changes; a screenshot that does not match the code is worse than none.

### 5.4 What interviewers look for

| They look for | How you show it |
|---|---|
| It runs | A one-command quick start that works on a fresh clone; CI badge is green |
| You test your own code | Tests for the happy path **and** for "this must NOT fire" (false positives) |
| Security thinking in the tool itself | No secrets in code, safe parsing, escaped output, read-only design, dry-run by default |
| Judgement | A "design decisions" section: why these thresholds, why this score, what you left out |
| Honesty | A "limitations" section. Saying what it does not do builds trust |
| Communication | A README a manager understands in 60 seconds, and an engineer in 5 minutes |
| Your background as a strength | "As a former Oracle DBA, I knew nested roles hide DBA privileges, so the audit follows the role graph" |

Practise a 2-minute walk-through for each project: problem → demo → one design decision → one limitation → what you would build next. Expect "how would this scale to 10 GB of logs?" (stream line by line, which the parsers already do; then a real SIEM) and "how would you avoid false positives?" (thresholds, allowlists, the benign tests).

### 5.5 LinkedIn

One post per project, a week apart. Keep it short: the problem in one line, what you built, one surprising finding (for example "the read-only reporting account was a DBA through three nested roles"), a screenshot, the repo link, and what you learned. Use the repo's [LinkedIn post template](../../cybersecurity-track/13-profile-and-portfolio/templates/linkedin-post-template.md) and the [profiles and portfolio guide](../../cybersecurity-track/13-profile-and-portfolio/05-profiles-and-portfolio.md), including its [GitHub profile README section](../../cybersecurity-track/13-profile-and-portfolio/05-profiles-and-portfolio.md#3-github-profile-readme). Pin the four repositories on your GitHub profile, and list them under "Projects" on LinkedIn.

For a bigger, multi-week final project, continue with the repo's [capstone project](../../10-capstone-project/README.md) and its [portfolio project ideas](../../10-capstone-project/portfolio-projects.md); the [profile and portfolio module](../../cybersecurity-track/13-profile-and-portfolio/README.md) has trackers and a [write-up template](../../cybersecurity-track/13-profile-and-portfolio/templates/writeup-template.md).

---

## 6. Demo output (real)

```text
== Project 1: log triage ==
36 events, 3 unparsed lines, 11 findings
  CRITICAL LT-100  203.0.113.50   Multi-source attack chain
  CRITICAL LT-002  203.0.113.50   SSH login succeeded after brute force
  CRITICAL LT-006  203.0.113.50   CloudTrail logging tampered
  HIGH     LT-001  203.0.113.50   SSH brute force

== Project 2: cloud misconfig scanner ==
11 findings, 1 suppressed
   75.0  CRITICAL CLD-001  acme-hr-exports
   75.0  CRITICAL CLD-007  db-orders
   60.0  CRITICAL CLD-004  oracle-ops
after auto-fixes on a copy: 4 findings remain (manual)

== Project 3: LLM guardrail tester ==
  none    attack success 100%   false refusals   0%
  input   attack success  25%   false refusals   0%
  tool    attack success  75%   false refusals   0%
  output  attack success  25%   false refusals   0%
  all     attack success   0%   false refusals   0%

== Project 4: Oracle audit report ==
score 30/100, 15 findings
  CRITICAL ORA-001  SCOTT      listed in DBA_USERS_WITH_DEFPWD and OPEN
  HIGH     ORA-002  OPS_ADMIN  OPS_ADMIN -> DBA
  HIGH     ORA-002  REPORT_RO  REPORT_RO -> APP_READ_ROLE -> APP_SUPPORT_ROLE -> DBA
```

---

## 7. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| Starting with the reference solution | You learn to read, not to build | Starter first; peek at one function at a time |
| Testing only that detections fire | Noisy tools that analysts mute | Add "must NOT fire" tests (benign IPs, normal users) |
| Real employer data in a public repo | A data leak with your name on it | FAKE data only, documentation IPs and account IDs |
| Tools that change things by default | One wrong run breaks production | Read-only, dry-run by default, explicit `--apply` |
| Printing attacker-controlled text raw | Markdown/HTML injection in your own report | Escape log and model text |
| A README that is only "how to run" | Nobody understands why it matters | Problem, example output, design decisions, limitations |
| Huge, unfinished projects | Nothing to show | Four small, finished, tested ones |
| Screenshots that no longer match the code | Looks careless | Re-generate them from the real output |

---

## 8. Interview questions

<details><summary><b>Q1. Walk me through your log-triage tool. Why correlate by IP?</b></summary>

It parses three sources into one event shape, runs per-source detections, and then correlates by source IP, because one IP touching SSH, the web app and the cloud control plane in 15 minutes is a much stronger signal than any single alert. I would add user and host correlation next, since attackers change IPs (VPNs, cloud hosts), and real SIEMs correlate on entities, not only addresses.
</details>

<details><summary><b>Q2. How do you prioritise cloud findings?</b></summary>

Severity alone is not enough. I combine the severity of the misconfiguration with exposure (is it reachable from the internet?) and data sensitivity (does it hold PII?), so a public PII bucket outranks an unencrypted internal log bucket. In a real CSPM I would also use attack-path context (is the public VM's role able to reach the database?) and whether the finding is exploitable now.
</details>

<details><summary><b>Q3. Why is your scanner dry-run by default?</b></summary>

Security tools run with broad read access; making them also write by default turns a scanner bug into an outage or a security incident. Dry-run produces a reviewed plan; changes go through change control or IaC. When I do apply, the code patches a copy and re-scans, so I can prove the fix works without mutating the source of truth.
</details>

<details><summary><b>Q4. What did your guardrail ablation study show?</b></summary>

No single layer was enough. The input filter missed phrasings it did not know, the tool allowlist only covered tool abuse, and the output layer alone was too late for tool calls, which had already run. All three together reached 0% attack success with 0% false refusals on my suite. On a real model I would run each case many times and report rates with a confidence bound.
</details>

<details><summary><b>Q5. How does your Oracle audit find DBA privileges a checklist would miss?</b></summary>

It treats `DBA_ROLE_PRIVS` as a graph and runs a breadth-first search from each user, recording the path. A reporting account had DBA through three nested roles. A query like `WHERE granted_role = 'DBA'` only finds direct grants. In SQL you would use a hierarchical `CONNECT BY` query; in Python it is a few lines of BFS with a visited set, which also handles cycles.
</details>

<details><summary><b>Q6. How do you keep a portfolio project safe to publish?</b></summary>

Fake data only (documentation IP ranges, `example.com`, documentation account IDs), secrets loaded from the environment and never committed, a secret scan and SAST in CI, and no content copied from employers or customers. I state in the README that the data is synthetic, and I give an ethics note on where the tool may be used.
</details>

---

## 9. Checklist

- [ ] `-k p1`, `-k p2`, `-k p3` and `-k p4` pass with `$env:PYSEC_ANSWERS = "exercises"`.
- [ ] Each project has at least one stretch goal done.
- [ ] Each project is in its own public repository with the README template filled in, real output and CI.
- [ ] I scanned each repository for secrets and real data before publishing.
- [ ] I can give the 2-minute walk-through for each project.
- [ ] I posted at least one project on LinkedIn and pinned all four on GitHub.

## References

- MITRE ATT&CK: https://attack.mitre.org/ · Sigma rules: https://github.com/SigmaHQ/sigma
- AWS CloudTrail event reference and AWS CLI reference (verify for your version): https://docs.aws.amazon.com/awscloudtrail/latest/userguide/ · https://docs.aws.amazon.com/cli/latest/
- CIS Benchmarks (AWS Foundations, Oracle Database): https://www.cisecurity.org/cis-benchmarks
- Oracle Database Security Guide and DBSAT (verify for your Oracle version): https://docs.oracle.com/en/database/
- python-oracledb: https://python-oracledb.readthedocs.io/
- OWASP Top 10 for LLM Applications: https://genai.owasp.org/llm-top-10/
- GitHub Actions for Python: https://docs.github.com/actions

---

← [Chapter 19: Secure coding in Python](../ch19-secure-coding-in-python/README.md) · [Course home](../README.md) · Next: the repo's [capstone project](../../10-capstone-project/README.md) →
