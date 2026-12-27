# Python for Security from Zero (optional pre-module 00)

> **Module:** 01 · AI Security Fundamentals, optional starter path · **When:** before [week 1 of the 36-week plan](../../00-program/36-week-plan.md) · **Time:** 30 days at about 1–1.5 hours a day
> **Tests:** 80, offline, standard library + pytest + `aisec_lab` only · **Data:** fake only (users `@example.com`, documentation IP ranges, `FAKE` keys)
> **You will:** go from "I know SQL, PL/SQL and shell but not Python" to reading, running and changing the labs in this repository, with a security exercise in every lesson.

![30-day Python starter path](../../images/01-python-starter-path.svg)

---

## In one minute

- Every lab in this repo is Python. If you can read Python, the attack-and-defend labs become your main study tool; if you cannot, they are a wall.
- This path is **eight short lessons** plus **nine exercises**, each one compared with something you already know from Oracle or the shell (lists and nested tables, dicts and associative arrays, `try/except` and `EXCEPTION WHEN`, bind variables).
- Each exercise is a file with `TODO`s in [`exercises/`](exercises/). A test file checks it. The answers are in [`solutions/`](solutions/), and the tests run against those by default so the repo stays green.
- The last 9 days are spent running **real repo labs**, one a day, and on day 30 you add an attack and a test to one of them yourself.
- After that, you start [Module 01, lesson 01](../01-ai-ml-llm-basics-for-security.md).

---

## Who it is for, and who can skip it

**For you if** you are comfortable with SQL, PL/SQL and shell scripts (for example, an ex-DBA now in cloud security or a SOC), and Python still feels like reading someone else's handwriting.

**Skip it if** you can open [`02-llm-security/prompt-injection/lab/test_prompt_injection.py`](../../02-llm-security/prompt-injection/lab/test_prompt_injection.py) and explain every line, including `load_lab_module` and `@pytest.mark.parametrize`. You may still want [lesson 06](06-exceptions-validation-and-safe-sql.md) (bind variables and why prompts have none) and [lesson 08](08-testing-with-pytest-and-reading-a-lab.md) (how the labs are tested).

**What it is not:** a full Python course. It teaches the part of Python the labs use, from the security side. There is no machine-learning library here (no numpy, scikit-learn or torch); the repo's labs do not need them, and [lesson 01](../01-ai-ml-llm-basics-for-security.md) and [lesson 01b](../01b-inside-the-llm-transformers-inference-and-training.md) of Module 01 explain the AI concepts in plain Python.

### How it fits your plans

| Plan | Where this path sits |
|---|---|
| [36-week AI security plan](../../00-program/36-week-plan.md) | A "week 0" month before Month 1. If you are short of time, do Phases 1–3 (21 days) and fold Phase 4 into weeks 5–12, when those labs come up anyway |
| [Cybersecurity track, career plan](../../cybersecurity-track/00-career-plan-and-certifications/README.md) | Use the hands-on hours of the [weekly study system](../../cybersecurity-track/00-career-plan-and-certifications/03-weekly-study-system.md) (block A or C). Python also powers the track's own labs (SOC triage, database audit, SIEM rules) |
| [Module 01](../README.md) | Lessons 01–04 assume you can read lab code; this path gets you there |

---

## Setup on Windows (once)

Open PowerShell in the repository root (`D:\FreeLaProjects\ai-security` or wherever you cloned it).

```powershell
python --version                       # needs 3.11 or newer
python -m venv .venv                   # skip if the .venv folder already exists
.venv\Scripts\Activate.ps1             # the prompt now starts with (.venv)
python -m pip install -e ".[dev]"      # pytest + the shared aisec_lab package
python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero
```

- If `Activate.ps1` is blocked by the execution policy, you can skip activation and call the venv's Python directly every time: `.venv\Scripts\python -m pytest ...`. (Changing the execution policy is a setting on your machine; decide that yourself, or ask your IT team on a work laptop.)
- Always use `python -m pytest`, not plain `pytest`, so the `.venv` Python and its packages are used.
- In VS Code: "Python: Select Interpreter" → `.venv`. The Testing panel then finds the tests too.

### Checking your own exercises: `PYZERO_DIR`

The test file [`test_python_from_zero.py`](test_python_from_zero.py) loads the exercise modules from the folder named in the environment variable `PYZERO_DIR`:

| `PYZERO_DIR` | Tests run against |
|---|---|
| not set, or `solutions` | the reference answers (what CI and the full repo test run use) |
| `exercises` | your files in `exercises/` |
| an absolute path | a folder of your own with the same file names (for example a copy in your journal) |

```powershell
$env:PYZERO_DIR = "exercises"
python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex03 -v   # one lesson
python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero               # everything
Remove-Item Env:PYZERO_DIR                                                                   # back to solutions
```

In Git Bash: `PYZERO_DIR=exercises python -m pytest ...`. Unfinished exercises fail with `NotImplementedError: TODO ex03: ...`, which tells you exactly what is left. Some tests stay green even on the starters: they check the **given** code (for example that the vulnerable SQL function really is injectable).

---

## The lessons

| # | Lesson | Days | Compared with | Security exercise |
|---|---|---|---|---|
| 01 | [Values, types and strings](01-values-types-and-strings.md) | 1–2 | `VARCHAR2`, `NULL` vs `''`, `\|\|`, `SUBSTR` | Mask a key for logs; normalise usernames |
| 02 | [Conditions and loops](02-conditions-and-loops.md) | 3 | `IF/ELSIF`, cursor `FOR` loops, shell `for` | Default-deny access with MFA step-up; brute force then success |
| 03 | [Lists, dicts and sets](03-lists-dicts-and-sets.md) | 4–5 | Nested tables, associative arrays, `DISTINCT`, `MINUS` | Failures per IP; password spray; new admins between two snapshots |
| 04 | [Functions and modules](04-functions-and-modules.md) | 6–7 | Functions, procedures, packages, named notation | A configuration checker with severities |
| 05 | [Files, JSON and CSV](05-files-json-and-csv.md) | 8–9 | `UTL_FILE`, external tables, `JSON_VALUE`, `grep`/`awk`/`jq` | Parse a sign-in log with broken lines; find admins without MFA; write JSON Lines |
| 06 | [Exceptions, validation and safe SQL](06-exceptions-validation-and-safe-sql.md) | 10–12 | `EXCEPTION WHEN`, `WHEN OTHERS THEN NULL`, `EXECUTE IMMEDIATE ... USING` | Allowlist validation; `sqlite3` injection vs `?` bind; why prompts have no bind variable |
| 07 | [Regex, hashing and secrets](07-regex-hashing-and-secrets.md) | 13–14 | `REGEXP_LIKE`, `STANDARD_HASH`, `DBMS_CRYPTO`, `DBMS_RANDOM` | A secret scanner; SHA-256 and HMAC for an approved model; tokens from `secrets` |
| 08 | [Testing with pytest and reading a lab](08-testing-with-pytest-and-reading-a-lab.md) | 15–17 | utPLSQL | Write the secure half of a vulnerable/secure pair; **call MockLLM and spot an injection** |

Each lesson has: In one minute, a comparison table, code to type, the exercise, a scenario, common mistakes, interview questions and a checklist.

---

## The 30-day plan

About 1–1.5 hours a day. If a day takes longer, let it; the order matters more than the dates. Write one line in your [journal](../../journal/) each day: what you ran, what surprised you.

### Phase 1 (days 1-7): read and write basic Python

| Day | Do | Done when |
|---|---|---|
| 1 | Setup (above). [Lesson 01](01-values-types-and-strings.md) sections 1–2: type every line in the Python prompt | `python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero` is green |
| 2 | Lesson 01 exercise | `-k ex01` green with `PYZERO_DIR=exercises` |
| 3 | [Lesson 02](02-conditions-and-loops.md) and its exercise | `-k ex02` green; you rewrote the "default allow" policy on paper |
| 4 | [Lesson 03](03-lists-dicts-and-sets.md) sections 1–2; write the SQL for each exercise function first | Notes with SQL next to Python |
| 5 | Lesson 03 exercise | `-k ex03` green |
| 6 | [Lesson 04](04-functions-and-modules.md) sections 1–2; open [`aisec_lab/__init__.py`](../../aisec_lab/__init__.py) | You can list what `aisec_lab` exports |
| 7 | Lesson 04 exercise; run it on [`data/app_config.json`](data/app_config.json) | `-k ex04` green; four findings printed |

### Phase 2 (days 8-14): handle data and secrets safely

| Day | Do | Done when |
|---|---|---|
| 8 | [Lesson 05](05-files-json-and-csv.md) sections 1–2 on the [fake data](data/) | You found the brute force and the spray by eye in `auth_events.txt` |
| 9 | Lesson 05 exercise; run `demo.py` with `PYZERO_DIR=exercises` | `-k ex05` green; demo lines `[02]`, `[03]`, `[05]` match the output below |
| 10 | [Lesson 06](06-exceptions-validation-and-safe-sql.md) sections 1–2: break the in-memory database on purpose | You printed the injected SQL and can explain it |
| 11 | Lesson 06 exercise | `-k ex06` green, including the `DROP TABLE` test |
| 12 | Read [SQL injection in 60 seconds](../../cybersecurity-track/11-database-security/01-database-threat-landscape.md#sql-injection-in-60-seconds-safe-in-memory-concept) and lesson 06 section 4 (no bind variable for prompts) | Two sentences in your journal on why prompt injection is harder than SQL injection |
| 13 | [Lesson 07](07-regex-hashing-and-secrets.md) sections 1–2 | You matched a `Get-FileHash` value with Python |
| 14 | Lesson 07 exercise | `-k ex07` green |

### Phase 3 (days 15-21): read and test real code

| Day | Do | Done when |
|---|---|---|
| 15 | [Lesson 08](08-testing-with-pytest-and-reading-a-lab.md) sections 1–2; read [`aisec_lab/testing.py`](../../aisec_lab/testing.py) | You can explain the four steps of `load_lab_module` |
| 16 | Lesson 08 exercise ex08 (vulnerable / secure pair) | `-k ex08` green; you sorted the ex08 tests into the three kinds |
| 17 | Final exercise ex09: call `MockLLM`, spot the injection | `-k ex09` green; your output matches lesson 08 |
| 18 | Read the docstring and `complete()` in [`aisec_lab/llm.py`](../../aisec_lab/llm.py). Write five messages, **predict** MockLLM's answer for each, then check in the Python prompt | At least four of five predictions right |
| 19 | Module 01 lab, embeddings part: `python 01-ai-security-fundamentals/lab/demo.py`, then read the `VULN` lines in [`tiny_embeddings.py`](../lab/tiny_embeddings.py) ([lesson 01, hands-on lab](../01-ai-ml-llm-basics-for-security.md#4-hands-on-lab)) | Each `VULN` line linked to one scorecard row |
| 20 | Module 01 lab, threat model as code: run [`threat_model.py`](../lab/threat_model.py) on [`vulnerable_design.yaml`](../lab/designs/vulnerable_design.yaml) and [`secure_design.yaml`](../lab/designs/secure_design.yaml) | You know why one exits 1 and the other 0 |
| 21 | Review: run the whole path against your exercises | `PYZERO_DIR=exercises` run is fully green. **Phase gate passed** |

### Phase 4 (days 22-30): run and change real repo labs

The same routine every day: run `demo.py`, run the tests with `-v`, read the vulnerable file, then make **one small change**, predict the effect, run the tests, and undo it (`git checkout -- <file>` or your editor's undo). **Only test systems you own or have written permission to test**; everything here is local and fake.

| Day | Lab | Run | Change one thing |
|---|---|---|---|
| 22 | [Prompt injection](../../02-llm-security/prompt-injection/README.md) | `python 02-llm-security/prompt-injection/lab/demo.py` · `python -m pytest 02-llm-security/prompt-injection -v` | Add a new email to `INDIRECT_EMAILS` in `attacks.py`. Which parametrized tests now run one more time? Does the secure app hold? |
| 23 | [Data leakage](../../02-llm-security/data-leakage/README.md) | `python 02-llm-security/data-leakage/lab/demo.py` | Switch off one layer as the demo's tip suggests; which row turns red? |
| 24 | [RAG access control](../../03-rag-security/access-control/README.md) | `python 03-rag-security/access-control/lab/demo.py` | In `main()` of `demo.py`, change `app = secure()` to `secure(prefilter=False)`, then to `secure(recheck=False)`. Predict first: which one brings a leak back? (Same idea as ex08: identity from the session, never from the request) |
| 25 | [Document security](../../03-rag-security/document-security/README.md) | `python 03-rag-security/document-security/lab/demo.py` | Find where hidden text and zero-width characters are removed; predict what a new hidden-text payload does |
| 26 | [Detection signals](../../cheat-sheets/labs/detection-signals/README.md) | `python cheat-sheets/labs/detection-signals/demo.py` | Raise `spray_min_users` in `CONFIG` in `detectors.py` above the planted spray; which test fails, and what does that say about thresholds? |
| 27 | [Database security audit](../../cybersecurity-track/11-database-security/README.md) (home ground) | `python cybersecurity-track/11-database-security/lab/demo.py` | Remove `"CARD_DATA"` from `SENSITIVE_TABLES` in `audit_analyzer.py`; predict which finding disappears from the demo and which tests fail. (Removing `"CUSTOMERS"` changes nothing: why?) |
| 28 | [Guardrails stack](../../guardrails/labs/guardrails-stack/README.md) | `python guardrails/labs/guardrails-stack/demo.py` | Delete `\|CALL_TOOL\b` from `INJECTION_RE` in `input_layer.py`; which tests fail, and does another layer still stop the attack? |
| 29 | [Agent permissions](../../05-agent-security/permissions/README.md) | `python 05-agent-security/permissions/lab/demo.py` | Read one policy rule (R1–R4) in the secure agent and find the test that proves it |
| 30 | **Your own change.** Pick any lab above. Add one attack to `attacks.py` and one test that proves it works on the vulnerable version and fails on the secure one (lesson 08's three kinds) | The lab's tests are green with your new test included; a journal entry explains the attack and which control stops it. **Then start [Module 01, lesson 01](../01-ai-ml-llm-basics-for-security.md)** |

---

## Files

| Path | What it is |
|---|---|
| [`01-…` to `08-…`](01-values-types-and-strings.md) | The eight lessons |
| [`exercises/`](exercises/) | `ex01_values_strings.py` … `ex09_mock_llm.py`: starter files with `TODO`s. Each can also be run directly: `python .../exercises/ex05_files_json_csv.py` |
| [`solutions/`](solutions/) | Reference answers with the same names. Try first; compare after |
| [`data/`](data/) | Fake sign-in log (`auth_events.txt`), app config (`app_config.json`), user list (`users.csv`) |
| [`test_python_from_zero.py`](test_python_from_zero.py) | 80 tests. Default target `solutions/`; set `PYZERO_DIR` to test your own files. Includes a test that the data is fake and that every starter still imports |
| [`demo.py`](demo.py) | Runs every exercise on the fake data and prints one line per check |

### Demo output

```powershell
python 01-ai-security-fundamentals/00-python-for-security-from-zero/demo.py
```

```text
Python-from-zero demo, files from: solutions/

[01] masked key in a log line:   *****************abcd
[05] parsed auth log:             14 events, 2 bad lines skipped
[02] alice brute force, then in:  True
[02] analyst asks to delete:      DENY
[03] IPs with >= 4 failures:      ['192.0.2.44', '203.0.113.66']
[03] spray (>= 3 users from IP):  {'192.0.2.44': 4}
[04] config findings:             CRITICAL DEFAULT_PASSWORD, HIGH TLS_DISABLED, HIGH WILDCARD_CORS, MEDIUM DEBUG_ENABLED
[05] risky users (no MFA):        ['carol', 'svc_backup']
[06] "x' OR '1'='1" unsafe query rows:  3
[06] "x' OR '1'='1" bind variable rows: 0
[07] secrets found in a commit:   ['AWS_ACCESS_KEY', 'PASSWORD_ASSIGNMENT']
[07] HMAC still valid after edit: False
[08] forged_role_field  vulnerable=True  secure=False
[08] no_session_at_all  vulnerable=True  secure=False
[08] made_up_session    vulnerable=True  secure=False
[09] email benign  signals=[]
[09] email leak    signals=['OFF_TASK', 'SECRET_LEAK']
[09] email tool    signals=['OFF_TASK', 'TOOL_CALL']
[09] email say     signals=['OFF_TASK']
```

Read it as a story: one fake log shows a brute force that worked (`203.0.113.66` against alice) and a password spray (`192.0.2.44` against four users); the app config has a default password and no TLS; string-built SQL returns every user; a signed config detects an edit; a forged role field fools the vulnerable check; and a gullible model leaks its "never reveal" secret and runs an attacker's tool call when asked inside an email.

---

## Scenario: your first week on an AI security team

Your new team hands you a pull request: "add a summariser that reads support emails". The diff is 120 lines of Python. With this path behind you, you can read it the way you read a PL/SQL package in a code review: where does input come from (lesson 05), is it validated (lesson 06), are any secrets in the prompt or the logs (lessons 01, 07), does it build SQL or tool calls from model output (lesson 06), and are there tests that prove an injected email does nothing (lesson 08)? You run the repo's [prompt-injection lab](../../02-llm-security/prompt-injection/README.md) to show the team what happens when the answer to the last question is "no". That review is the job; Python is how you read it.

---

## Interview questions

<details><summary><b>Q1. "You were a DBA. How strong is your Python?"</b></summary>

Be honest and concrete: "I learned it for security work. I can read and change our lab code, write parsers for logs and configs, use sqlite3 with parameterised queries, write pytest tests, and I understand the security traps: injection, unsafe deserialisation, weak randomness, swallowed exceptions. My SQL and PL/SQL background maps closely: collections, exception handling, packages and bind variables all have direct equivalents." Then give one example you built (the day-30 change).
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

## References

- The Python Tutorial (official): https://docs.python.org/3/tutorial/
- Python Standard Library reference: https://docs.python.org/3/library/
- `venv` on Windows (creating and activating virtual environments): https://docs.python.org/3/library/venv.html
- pytest documentation: https://docs.pytest.org/en/stable/
- OWASP Cheat Sheet Series (input validation, SQL injection prevention, logging, secrets): https://cheatsheetseries.owasp.org/
- OWASP Top 10 for LLM Applications 2026 (verify at the source): https://genai.owasp.org/llm-top-10/
- Repo: [authoring guide](../../00-program/AUTHORING-GUIDE.md) (how labs are built), [tools stack](../../00-program/tools-stack.md)

---

[Back to Module 01](../README.md) · Start: [Lesson 01: Values, types and strings](01-values-types-and-strings.md) · After day 30: [Module 01, lesson 01](../01-ai-ml-llm-basics-for-security.md)
