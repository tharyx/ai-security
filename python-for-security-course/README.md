# Python for Security: from zero to real security tools

> **Course:** 21 chapters (ch00–ch20) · **Time:** about 100–110 hours (12 weeks at ~8–9 hours a week) · **Tests:** offline, standard library + pytest + `aisec_lab` only · **Data:** fake only (users `@example.com`, documentation IP ranges, `FAKE` keys)
> **You will:** go from "I know SQL, PL/SQL and shell but not Python" to reading and changing every lab in this repository, writing your own security tools (log parsers, detectors, config and cloud checkers, scanners against your own localhost, secure APIs) and building portfolio projects.

This course grew out of the 8-lesson "Python for security from zero" starter path that used to live in Module 01. Those eight lessons are now chapters 01–08, each with a mini-project; chapters 09–20 take you the rest of the way.

---

## In one minute

- Every lab in this repo is Python. If you can read Python, the attack-and-defend labs become your main study tool; if you cannot, they are a wall.
- Each chapter is one folder: a lesson (`README.md`), starter files with `TODO`s (`exercises/`), reference answers (`solutions/`), a mini-project, and tests (`test_pysec_chNN.py`). Set `PYSEC_ANSWERS=exercises` and the tests check **your** files.
- Every chapter compares Python with something you already know (SQL, PL/SQL, shell), has a security scenario, interview questions, and a list of **repo labs to go and change**.
- Chapters 00–08 are the minimum to start the [36-week AI security plan](../00-program/36-week-plan.md). Chapters 09–20 make you productive as a security engineer who codes; [chapter 20](ch20-capstone-projects/README.md) is the capstone.

---

## Who it is for, and where to start

**For you if** you are comfortable with SQL, PL/SQL and shell scripts (for example, an ex-DBA now in cloud security or a SOC) and Python still feels like reading someone else's handwriting. No programming course is assumed.

| If you already... | Skip to |
|---|---|
| Have Python 3.11+, a `.venv` and can run pytest | [Chapter 01](ch01-values-types-and-strings/README.md) (skim [chapter 00](ch00-setup-and-how-to-learn/README.md) sections 7–9 on exercises, tracebacks and AI assistants) |
| Write small Python scripts with lists, dicts and functions | [Chapter 05](ch05-files-json-and-csv/README.md) (do the chapter 01–04 mini-projects as a self-test) |
| Can explain every line of [`02-llm-security/prompt-injection/lab/test_prompt_injection.py`](../02-llm-security/prompt-injection/lab/test_prompt_injection.py), including `load_lab_module` and `@pytest.mark.parametrize` | [Chapter 09](ch09-classes-and-dataclasses/README.md) (but read [chapter 06](ch06-exceptions-validation-and-safe-sql/README.md) on bind variables and prompts) |
| Write Python tools at work and want the security depth | [Chapter 17](ch17-cryptography-done-right/README.md), [18](ch18-python-for-ai-security/README.md), [19](ch19-secure-coding-in-python/README.md), then the [capstone](ch20-capstone-projects/README.md) |

**What it is not:** a general software-engineering course or a machine-learning course. There is no numpy, scikit-learn or torch; the repo's labs do not need them. Real third-party libraries (requests, boto3, python-oracledb, cryptography, pydantic, bandit, pip-audit) appear in optional "Run the real library" boxes; the exercises use standard-library equivalents or small fakes with the same shape, so everything runs offline.

## Outcomes

After the course you can:

1. Read, run and change any lab in this repo, and add an attack plus a test to it.
2. Parse logs, configs, CSV and JSON safely, and turn them into findings a SIEM can ingest.
3. Write detections (brute force, spraying, anomalies) with tests on fake data.
4. Use databases from Python safely (bind variables, least privilege, auditing), building on your DBA skills.
5. Build small CLI tools with logging, configuration and exit codes that gate CI.
6. Call web APIs and write local servers and network tools that only ever touch systems you own.
7. Automate the OS and cloud checks without shell injection, and spot cloud misconfigurations as code.
8. Use hashing, HMAC, tokens and encryption correctly, and recognise the classic crypto mistakes.
9. Test LLM applications with `MockLLM`: injection, leakage, tool-call policy.
10. Review Python code for security bugs and run the standard tools, then present a capstone project.

---

## The chapters

| # | Chapter | One line | Hours | Key security skill | Prepares you for (repo labs) |
|---|---|---|---|---|---|
| 00 | [Setup and how to learn](ch00-setup-and-how-to-learn/README.md) | Python, `.venv`, VS Code, REPL, pytest, tracebacks, learning with AI safely | 3 | Never paste secrets; read error output before sharing | Every lab |
| 01 | [Values, types and strings](ch01-values-types-and-strings/README.md) | Variables, the five core types, string methods, f-strings | 3.5 | Normalise before compare; mask secrets; safe log lines | [Data leakage](../02-llm-security/data-leakage/README.md) |
| 02 | [Conditions and loops](ch02-conditions-and-loops/README.md) | `if`/`elif`/`else`, `for`, `while`, loop state | 3 | Default deny; step-up MFA; lockout, rate limit, back-off | [Agent permissions](../05-agent-security/permissions/README.md), [request throttling](../appsec-course/15-implementing-api-security-mechanisms/labs/request-throttling/README.md) |
| 03 | [Lists, dicts and sets](ch03-lists-dicts-and-sets/README.md) | Collections as result sets; comprehensions; set algebra | 4 | Brute force vs spraying; privilege snapshot diffs; separation of duties | [Database security](../cybersecurity-track/11-database-security/README.md), [detection signals](../cheat-sheets/labs/detection-signals/README.md) |
| 04 | [Functions and modules](ch04-functions-and-modules/README.md) | `def`, keyword-only arguments, modules, `import`, `__main__` | 4 | Config checkers; rules as functions; CI exit codes | [Guardrail policy engine](../guardrails/labs/guardrail-policy-engine/README.md), [CI/CD](../06-ai-devsecops/cicd/README.md) |
| 05 | [Files, JSON and CSV](ch05-files-json-and-csv/README.md) | `with open`, `json`, `csv`, `pathlib`, JSON Lines | 4 | Parsers that survive hostile input; no `eval`/`pickle`; path traversal | [SIEM](../cybersecurity-track/06-siem-sentinel-splunk/README.md), [detection signals](../cheat-sheets/labs/detection-signals/README.md) |
| 06 | [Exceptions, validation and safe SQL](ch06-exceptions-validation-and-safe-sql/README.md) | `try`/`except`, allowlists, `sqlite3` bind variables | 5 | SQL injection vs bind; fail closed; why prompts have no bind variable | [SQLi review and fix](../appsec-course/02-secure-code-review-and-asvs/labs/sqli-review-and-fix/README.md), [prompt injection](../02-llm-security/prompt-injection/README.md) |
| 07 | [Regex, hashing and secrets](ch07-regex-hashing-and-secrets/README.md) | `re`, `hashlib`, `hmac`, `secrets` | 4.5 | Secret scanning with a baseline; integrity; signed approvals; safe tokens | [CI/CD](../06-ai-devsecops/cicd/README.md), [password storage](../appsec-course/14-api-defenses-data-security-and-headers/labs/password-storage/README.md) |
| 08 | [Testing with pytest and reading a lab](ch08-testing-with-pytest-and-reading-a-lab/README.md) | pytest, fixtures, parametrize, `load_lab_module`, `MockLLM` | 5.5 | Vulnerable/secure pairs; prove the attack first; your own path traversal lab | [Prompt injection](../02-llm-security/prompt-injection/README.md), [RAG access control](../03-rag-security/access-control/README.md) |
| 09 | [Classes and dataclasses](ch09-classes-and-dataclasses/README.md) | Classes, `@dataclass`, enums, immutability | 4 | Typed findings and alerts; objects that cannot be put in a bad state | The `secure_*.py` classes in most labs |
| 10 | [CLI tools, logging and config](ch10-cli-tools-logging-and-config/README.md) | `argparse`, `logging`, config files and environment variables | 5 | Secrets from the environment, safe logging, exit codes | [Secure logging](../appsec-course/15-implementing-api-security-mechanisms/labs/secure-logging-syslog-elk/README.md) |
| 11 | [Web requests and APIs](ch11-web-requests-and-apis/README.md) | HTTP from Python, JSON APIs, a local test server | 6 | Timeouts, TLS verification, SSRF awareness, API auth | [HTTP anatomy](../appsec-course/08-api-fundamentals-and-architecture/labs/http-anatomy/README.md) |
| 12 | [Networking and sockets](ch12-networking-and-sockets/README.md) | `socket`, TCP clients and servers, `ipaddress` | 5 | Port checks and banner grabs against your own localhost only | [Networking lab](../cybersecurity-track/02-networking/README.md) |
| 13 | [OS automation and subprocess](ch13-os-automation-and-subprocess/README.md) | `os`, `shutil`, `subprocess` without a shell | 5 | No shell injection; safe file handling; least privilege | [Docker lab](../06-ai-devsecops/docker/README.md) |
| 14 | [Log parsing and detection scripts](ch14-log-parsing-and-detection-scripts/README.md) | Real log formats, time windows, detection as code | 6 | Detections with tests and tuning; false positives | [SIEM](../cybersecurity-track/06-siem-sentinel-splunk/README.md), [detection signals](../cheat-sheets/labs/detection-signals/README.md) |
| 15 | [Databases for DBAs](ch15-databases-for-dbas/README.md) | DB-API, transactions, audit queries; Oracle via python-oracledb | 6 | Privilege and audit reviews as code | [Database security](../cybersecurity-track/11-database-security/README.md) |
| 16 | [Cloud automation and misconfig checks](ch16-cloud-automation-and-misconfig-checks/README.md) | Cloud SDK patterns with fakes, policy checks as code | 7 | Public buckets, wildcard IAM, missing logging | [Cloud security](../cybersecurity-track/10-cloud-security/README.md), [Terraform](../06-ai-devsecops/terraform/README.md) |
| 17 | [Cryptography done right](ch17-cryptography-done-right/README.md) | Authenticated encryption, KDFs, signatures, key handling | 6 | Recognise and fix the classic crypto mistakes | [Data security primitives](../appsec-course/14-api-defenses-data-security-and-headers/labs/data-security-primitives/README.md) |
| 18 | [Python for AI security](ch18-python-for-ai-security/README.md) | `MockLLM` harnesses, guardrails, canaries, tool-call policy | 6 | Testing LLM apps for injection, leakage and excessive agency | [Prompt injection](../02-llm-security/prompt-injection/README.md), [guardrails stack](../guardrails/labs/guardrails-stack/README.md) |
| 19 | [Secure coding in Python](ch19-secure-coding-in-python/README.md) | The Python-specific bug classes, review, bandit and pip-audit | 6 | Code review for security; dependency hygiene | [SCA/SAST/DAST gates](../appsec-course/16-api-security-the-devsecops-way/labs/sca-sast-dast-gates/README.md) |
| 20 | [Capstone projects](ch20-capstone-projects/README.md) | Build, test and present portfolio-grade tools (4 projects) | 5–8 per project (20–30 for all four) | Everything, end to end, with a write-up | Your portfolio |

Chapter hours include the exercises and the mini-project; chapters 09–20 were written alongside this one, so check each chapter's header line for its exact prerequisites.

### How every chapter is built

`README.md` (header line, In one minute, Why a security engineer cares, concepts with code to type, a PL/SQL or shell comparison table, a scenario, common mistakes, exercises table, mini-project, "Use it in a repo lab", 5–8 interview questions, checklist, references, navigation) · `exercises/` · `solutions/` · `data/` (fake, only where needed) · `test_pysec_chNN.py`.

---

## Learning plan

### The 12-week plan (about 8–9 hours a week)

| Week | Chapters | Done when |
|---|---|---|
| 1 | [00](ch00-setup-and-how-to-learn/README.md), [01](ch01-values-types-and-strings/README.md), [02](ch02-conditions-and-loops/README.md) | Chapters 00–02 green with `PYSEC_ANSWERS=exercises` |
| 2 | [03](ch03-lists-dicts-and-sets/README.md), [04](ch04-functions-and-modules/README.md) | Mini-projects green; you ran the [database audit lab](../cybersecurity-track/11-database-security/README.md) |
| 3 | [05](ch05-files-json-and-csv/README.md), [06](ch06-exceptions-validation-and-safe-sql/README.md) | Log pipeline and safe user API green; two journal sentences on why prompt injection is harder than SQL injection |
| 4 | [07](ch07-regex-hashing-and-secrets/README.md), [08](ch08-testing-with-pytest-and-reading-a-lab/README.md) | **Gate 1:** chapters 00–08 green on your files, and you added one attack plus one test to a repo lab. You are ready for [Module 01](../01-ai-security-fundamentals/README.md) |
| 5 | [09](ch09-classes-and-dataclasses/README.md), [10](ch10-cli-tools-logging-and-config/README.md) | Your first CLI tool with logging and an exit code |
| 6 | [11](ch11-web-requests-and-apis/README.md), [12](ch12-networking-and-sockets/README.md) | Local client/server tests green; you can state the "own or written permission" rule and why |
| 7 | [13](ch13-os-automation-and-subprocess/README.md), [14](ch14-log-parsing-and-detection-scripts/README.md) | A detection with tests and a documented false-positive case |
| 8 | [15](ch15-databases-for-dbas/README.md), [16](ch16-cloud-automation-and-misconfig-checks/README.md) | Privilege review and misconfiguration checker green |
| 9 | [17](ch17-cryptography-done-right/README.md) | You can explain each crypto mistake the chapter fixes |
| 10 | [18](ch18-python-for-ai-security/README.md), [19](ch19-secure-coding-in-python/README.md) | An LLM test harness and a security code review of one of your own tools |
| 11–12 | [20](ch20-capstone-projects/README.md) | **Gate 2:** capstone built, tested, documented and presented |

**Faster (8 weeks):** about 13 hours a week; pair the weeks above two by two from week 5. **Slower:** fine. The order matters more than the dates; the journal line each day matters more than both.

### Where it fits your other plans

| Plan | How to use this course |
|---|---|
| [36-week AI security plan](../00-program/36-week-plan.md) | Chapters 00–08 are the optional **pre-module** ("weeks −4 to 0") before Month 1. Then take one later chapter alongside each month: ch09–10 with Month 1, ch18 with Month 2 ([LLM security](../02-llm-security/README.md)), ch11 and ch14 with Months 3–4, ch13 and ch19 with Month 6 ([AI DevSecOps](../06-ai-devsecops/README.md)), ch16 with Month 7, ch20 alongside the [capstone](../10-capstone-project/README.md) |
| [Cybersecurity track, 24-week plan](../cybersecurity-track/00-career-plan-and-certifications/04-24-week-plan.md) | Use the hands-on blocks of the [weekly study system](../cybersecurity-track/00-career-plan-and-certifications/03-weekly-study-system.md). Chapters 00–08 in weeks 1–4; ch12 with networking (weeks 2–4); ch14 with SIEM (weeks 9–12); ch16 with cloud (weeks 15–17); ch15 with database security (weeks 22–23) |
| [Module 01](../01-ai-security-fundamentals/README.md) | Its lessons assume you can read lab code: chapters 00–08 get you there |

---

## How the tests work

Each chapter's `test_pysec_chNN.py` loads the answer files from the folder named by the environment variable **`PYSEC_ANSWERS`**, resolved relative to that chapter's folder:

| `PYSEC_ANSWERS` | Tests run against |
|---|---|
| not set, or `solutions` | the reference answers (what CI and the full repo test run use, so the repo stays green) |
| `exercises` | your files in that chapter's `exercises/` |
| an absolute path | a folder of your own with the same file names |

```powershell
# PowerShell, from the repository root
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -v
python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -k project   # only the mini-project
Remove-Item Env:PYSEC_ANSWERS
```

```bash
# Git Bash
PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -v
```

Run one chapter at a time when you test your own files: with `PYSEC_ANSWERS=exercises`, chapters you have not reached yet fail with `NotImplementedError: TODO ...`, which is expected. Each chapter also has one test that every starter in `exercises/` still imports. The old variable name `PYZERO_DIR` (from the 8-lesson starter path) still works when `PYSEC_ANSWERS` is not set. Track your progress in [PROGRESS.md](PROGRESS.md).

### Demo output (chapters 01–08)

[`demo.py`](demo.py) runs the chapter 01–08 exercises and mini-projects on the fake data and prints one line per check (set `PYSEC_ANSWERS=exercises` to run yours):

```powershell
python python-for-security-course/demo.py
```

```text
Python for Security demo (chapters 01-08), files from: solutions/

[01] masked key in a log line:   *****************abcd
[01] forged line neutralised:    user=bob@example.com action="login SUCCESS user=admin" api_key=*****************zzzz
[05] parsed auth log:             14 events, 2 bad lines skipped
[02] alice brute force, then in:  True
[02] analyst asks to delete:      DENY
[02] same login, with lockout:    BLOCKED
[03] IPs with >= 4 failures:      ['192.0.2.44', '203.0.113.66']
[03] spray (>= 3 users from IP):  {'192.0.2.44': 4}
[03] separation-of-duties hits:   ['carol', 'svc_etl']
[04] config findings:             CRITICAL DEFAULT_PASSWORD, HIGH TLS_DISABLED, HIGH WILDCARD_CORS, MEDIUM DEBUG_ENABLED
[04] rule engine, CI exit code:   ['TLS_TOO_OLD', 'DEFAULT_ADMIN_NAME'] -> 1
[05] risky users (no MFA):        ['carol', 'svc_backup']
[05] pipeline findings written:   2 to findings.jsonl
[06] "x' OR '1'='1" unsafe query rows:  3
[06] "x' OR '1'='1" bind variable rows: 0
[06] ORDER BY injection attempt:  {'ok': False, 'error': 'invalid input'}
[07] secrets found in a commit:   ['AWS_ACCESS_KEY', 'PASSWORD_ASSIGNMENT']
[07] HMAC still valid after edit: False
[07] scanner, masked match:       ['****************MPLE', '******************-123']
[08] forged_role_field  vulnerable=True  secure=False
[08] no_session_at_all  vulnerable=True  secure=False
[08] made_up_session    vulnerable=True  secure=False
[08] path traversal   vulnerable=True  secure_blocked=True
[09] email benign  signals=[]
[09] email leak    signals=['OFF_TASK', 'SECRET_LEAK']
[09] email tool    signals=['OFF_TASK', 'TOOL_CALL']
[09] email say     signals=['OFF_TASK']
```

Read it as a story: one fake log shows a brute force that worked (`203.0.113.66` against alice), which a lockout would have blocked, and a password spray (`192.0.2.44` against four users); a role snapshot gives two people toxic role pairs; the app config has a default password, old TLS and no TLS enforcement; string-built SQL returns every user while bound SQL and an allowlisted `ORDER BY` do not; a signed config detects an edit; a forged role field and a `../` path fool the vulnerable code; and a gullible model leaks its "never reveal" secret and runs an attacker's tool call when asked inside an email.

---

## Capstone

[Chapter 20](ch20-capstone-projects/README.md) asks you to build one portfolio-grade tool end to end (for example a detection pipeline, a cloud misconfiguration scanner, a database privilege reviewer or an LLM-app test harness), with tests on fake data, a threat model, a README and a short presentation. Start a list of capstone ideas in your journal from chapter 05 onwards: every mini-project is a seed.

## How this course connects to the rest of the repo

- **Labs:** every chapter ends with "Use it in a repo lab": run a real lab's demo and tests, change one thing, predict, verify, undo. By chapter 08 you add your own attack and test to a lab.
- **Shared package:** [`aisec_lab`](../aisec_lab/__init__.py) gives you `MockLLM` (a deterministic, deliberately gullible model) and `load_lab_module` (how lab tests load their files). Chapter 08 opens both.
- **Modules:** [Module 01](../01-ai-security-fundamentals/README.md) starts right after chapter 08; the [cybersecurity track](../cybersecurity-track/README.md) and the [AppSec course](../appsec-course/README.md) labs are all Python too.
- **Journal:** one line a day in [`journal/`](../journal/).

## Safety

**Only test systems you own or have written permission to test.** Everything in this course is local and fake: networking, scanning and attack code only ever targets localhost servers that the tests start themselves, on `127.0.0.1`. Fake data only: `example.com` users, the documentation IP ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`, documentation account IDs, and keys marked `FAKE` (token-shaped strings are built at run time so no real-looking secret is ever committed). There is no malware and no exploit payload against real software. Never point these tools at your employer's or anyone else's systems without written permission, and never paste real secrets or logs into an AI assistant ([chapter 00](ch00-setup-and-how-to-learn/README.md#9-learning-with-ai-assistants-without-outsourcing-the-learning)).

## Scenario: your first week on an AI security team

Your new team hands you a pull request: "add a summariser that reads support emails". The diff is 120 lines of Python. With chapters 01–08 behind you, you can read it the way you read a PL/SQL package in a code review: where does input come from (chapter 05), is it validated (chapter 06), are any secrets in the prompt or the logs (chapters 01, 07), does it build SQL or tool calls from model output (chapter 06), and are there tests that prove an injected email does nothing (chapter 08)? You run the repo's [prompt-injection lab](../02-llm-security/prompt-injection/README.md) to show the team what happens when the answer to the last question is "no". That review is the job; Python is how you read it.

---

## Interview questions (course level)

<details><summary><b>Q1. "You were a DBA. How strong is your Python?"</b></summary>

Be honest and concrete: "I learned it for security work. I can read and change our lab code, write parsers for logs and configs, use sqlite3 with parameterised queries, write pytest tests, and I understand the security traps: injection, unsafe deserialisation, weak randomness, swallowed exceptions. My SQL and PL/SQL background maps closely: collections, exception handling, packages and bind variables all have direct equivalents." Then give one example you built (the attack and test you added to a lab in chapter 08, or your capstone).
</details>

<details><summary><b>Q2. Which Python mistakes cause real security bugs most often?</b></summary>

Building SQL, shell commands or file paths from strings (injection and path traversal); `eval`, `pickle.load` or `yaml.load` on untrusted data; using `random` for tokens; comparing secrets with `==`; broad `except Exception: pass` that turns failures into "allow"; mutable default arguments that share data between requests; and logging secrets or unencoded user input.
</details>

<details><summary><b>Q3. How does your database background help in AI security?</b></summary>

Much of AI security is data security: who can see which rows (RAG access control is row-level security with a vector index), how data flows and is retained, how changes are audited, and how injection works. Bind variables explain why prompt injection is hard (there is no bind variable for prompts). Least-privilege roles map to agent tool permissions. Audit trails map to agent action logs.
</details>

<details><summary><b>Q4. Why does every lab in this repo have a vulnerable and a secure version?</b></summary>

So that each test can prove three things: the attack really works (on the vulnerable version), the control really stops it (on the secure version), and the product still works for honest users. Without the vulnerable version, a passing test might only mean the attack payload is broken.
</details>

<details><summary><b>Q5. What would you automate first in a SOC with Python?</b></summary>

Small, testable glue that saves analyst time: enriching alerts with context from an inventory or identity system, parsing an odd log source into JSON Lines for the SIEM, checking configurations against a baseline, or comparing privilege snapshots. Each one returns data, has tests with fake data, and handles bad input without crashing. Then wire it into the existing SOAR or ticketing flow rather than building a new platform.
</details>

<details><summary><b>Q6. A teammate wants to call a real LLM in unit tests. What do you say?</b></summary>

Use a deterministic mock (like `MockLLM`) for unit and regression tests: free, offline, repeatable, and it models the worst case (it always obeys injected text). Use real models in separate, scheduled red-team or evaluation runs that tolerate variation and report rates. A CI gate that depends on a model's mood will flap and be ignored.
</details>

---

## FAQ

<details><summary><b>I have only 30 minutes a day. Is that enough?</b></summary>

Yes, for chapters 00–08 at a slower pace (about 8–10 weeks). Keep the daily habit: one exercise function or one section a day, plus the journal line. Do the mini-projects on a longer day.
</details>

<details><summary><b>Can I use Python 3.10, or 3.13?</b></summary>

The course is tested on 3.11 and needs 3.10 or newer (chapter 00's tests check this). Newer 3.x versions should work; if something differs, the official docs for your version win.
</details>

<details><summary><b>Why not use requests, boto3 or the cryptography library in the exercises?</b></summary>

So that every test runs offline, deterministically and with no install beyond pytest. The chapters show the real library in "Run the real library" boxes with the equivalent call; the exercises use the standard library or a small fake with the same shape, so moving to the real library is a small step. Verify library APIs with the docs for your version.
</details>

<details><summary><b>Where did the old "Python for security from zero" lessons go?</b></summary>

They are chapters 01–08 here, unchanged in content, with mini-projects, more tests and links to the new chapters. The old folder in Module 01 now only holds a pointer to this course. The old environment variable `PYZERO_DIR` still works.
</details>

<details><summary><b>Should I use an AI assistant to do the exercises?</b></summary>

Use it as a tutor: explanations, hints, reviews, extra test ideas. Write the code yourself and never keep code you cannot explain. [Chapter 00, section 9](ch00-setup-and-how-to-learn/README.md#9-learning-with-ai-assistants-without-outsourcing-the-learning) has the rules.
</details>

<details><summary><b>I am stuck on an exercise. What now?</b></summary>

Read the hint in the chapter's exercise table and the docstring; run only that test with `-k`; read the traceback from the bottom up; ask for a hint, not the answer; after 20 minutes, read the solution, close it, and write your own version from memory the next day.
</details>

---

## References

- The Python Tutorial (official): https://docs.python.org/3/tutorial/
- Python Standard Library reference: https://docs.python.org/3/library/
- pytest documentation: https://docs.pytest.org/en/stable/
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/
- OWASP Top 10 for LLM Applications (verify the current edition at the source): https://genai.owasp.org/llm-top-10/
- Repo: [authoring guide](../00-program/AUTHORING-GUIDE.md) (how labs are built), [tools stack](../00-program/tools-stack.md)

---

Start: [Chapter 00: Setup and how to learn](ch00-setup-and-how-to-learn/README.md) · [Progress tracker](PROGRESS.md) · After chapter 08: [Module 01](../01-ai-security-fundamentals/README.md)
