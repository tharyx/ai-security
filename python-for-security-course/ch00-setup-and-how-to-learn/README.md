# Chapter 00: Setup and How to Learn

> **Chapter 00** · ~3 hours · Prerequisites: none · Part of [Python for Security](../README.md)
> **You will:** install Python on Windows, use the repo's `.venv`, run a file, use the interactive prompt, run pytest, check your own exercise answers with `PYSEC_ANSWERS`, read an error traceback from the bottom up, and set a study rhythm that uses AI assistants without letting them do the learning for you.

| | |
|---|---|
| **Exercise** | [`exercises/ex00_first_steps.py`](exercises/ex00_first_steps.py) (answer: [`solutions/ex00_first_steps.py`](solutions/ex00_first_steps.py)) |
| **Check** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch00-setup-and-how-to-learn -v` |
| **Bash** | `PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch00-setup-and-how-to-learn -v` |

---

## In one minute

- Install **Python 3.11 or newer** from python.org, then create one virtual environment, `.venv`, in the repository root. Every command in this course uses that Python.
- Use `python -m pytest`, never plain `pytest`, so the right Python and its packages are used.
- Each chapter has `exercises/` (your work, with `TODO`s), `solutions/` (reference answers) and a `test_pysec_chNN.py`. The tests check `solutions/` by default; set **`PYSEC_ANSWERS=exercises`** to check your own files.
- A traceback is read **from the bottom up**: last line = what went wrong, the line above = where.
- Use AI assistants as a tutor, not as a typist: ask for explanations and hints, write the code yourself, and **never paste secrets, real logs or company code** into them.

---

## Why a security engineer cares

- Every lab in this repo is Python. A working environment is the difference between reading about an attack and running it, breaking it and fixing it.
- A virtual environment is also a security control: it keeps each project's packages separate, so one project's dependency cannot quietly change another's.
- Reading tracebacks is incident work too: error output often contains paths, versions, hostnames and sometimes secrets. Knowing what is in it tells you what must never reach a user or a public chat.

---

## 1. Install Python 3.11+ on Windows

1. Download the Windows installer from <https://www.python.org/downloads/windows/> (choose the latest 3.x release; this course is tested on 3.11 and needs at least 3.10).
2. Run it. Tick **"Add python.exe to PATH"**. The default options are fine.
3. Open a **new** PowerShell window and check:

```powershell
python --version        # Python 3.11.x or newer
py --list               # the Python launcher lists every installed version
```

If `python` opens the Microsoft Store instead, either turn off the "App execution aliases" for `python.exe` in Windows Settings, or use `py -3.11` wherever this course says `python` (decide that yourself; on a work laptop, ask your IT team). Install only from python.org or your company's software portal.

## 2. The repo's `.venv`

A **virtual environment** is a private copy of Python with its own packages, in a folder. Think of it as a separate Oracle home for one project. From the repository root (for example `D:\FreeLaProjects\ai-security`):

```powershell
python -m venv .venv                   # once; skip if .venv already exists
.venv\Scripts\Activate.ps1             # the prompt now starts with (.venv)
python -m pip install -e ".[dev]"      # pytest + the shared aisec_lab package
python -m pytest python-for-security-course/ch00-setup-and-how-to-learn
```

```bash
# Git Bash
python -m venv .venv
source .venv/Scripts/activate
python -m pip install -e ".[dev]"
```

- If `Activate.ps1` is blocked by the execution policy, skip activation and call the venv's Python directly every time: `.venv\Scripts\python -m pytest ...`. Changing the execution policy is a setting on your machine; decide that yourself.
- `pip install -e ".[dev]"` installs the repo's own `aisec_lab` package in "editable" mode (changes to its files take effect at once) plus pytest. It downloads packages from PyPI; that is the only network step in the course.
- `deactivate` leaves the venv. The `.venv` folder is in `.gitignore`; never commit it.

## 3. VS Code and the Python extension

1. Install VS Code from <https://code.visualstudio.com/> and the **Python** extension (publisher: Microsoft) from the Extensions view.
2. `File → Open Folder` on the repository root.
3. `Ctrl+Shift+P` → **Python: Select Interpreter** → choose the one inside `.venv`.
4. The **Testing** panel (flask icon) now finds the `test_*.py` files. You can run one test with the green arrow next to it.
5. Settings worth turning on: "Editor: Insert Spaces" with tab size 4, and "Files: Trim Trailing Whitespace".

Any editor works; VS Code is just the one these notes describe. Be careful with extensions: they run with your user's rights, so install only well-known ones.

## 4. Run a file

```powershell
python python-for-security-course/ch00-setup-and-how-to-learn/solutions/ex00_first_steps.py
```

```text
python=3.11.2 venv=True os=Windows
```

(That is the real output on the machine these notes were written on; your version may differ.) A Python file runs from top to bottom. The `if __name__ == "__main__":` block at the end of each exercise runs only when you run the file directly; chapter 04 explains it.

Always run commands **from the repository root**, so the paths in this course work as written.

## 5. The REPL (interactive prompt)

Type `python` with no file name. You get the `>>>` prompt: type a line, press Enter, see the result. It is the SQL*Plus of Python.

```python
>>> 7 / 2
3.5
>>> "Alice".lower()
'alice'
>>> import sys; sys.version_info[:2]
(3, 11)
>>> help(str.strip)        # built-in help; q to quit the pager
>>> exit()
```

Use it to test one idea before you put it in a file. Type every example in chapters 01–08 here and **predict the result before you press Enter**: that habit is how you learn.

## 6. pytest basics

A test is a function named `test_...` in a file named `test_...py`, with `assert` lines that must be true.

| Command | What it does |
|---|---|
| `python -m pytest python-for-security-course/ch01-values-types-and-strings` | Run one chapter |
| `... -v` | One line per test (verbose) |
| `... -k ex01` | Only tests whose name contains `ex01` |
| `... -k project` | Only the mini-project tests |
| `... -x` | Stop at the first failure |
| `... -p no:cacheprovider` | Do not write a `.pytest_cache` folder |

Green dots mean passed; `F` means failed, followed by a report that shows the values. Chapter 08 teaches pytest properly.

## 7. How to do the exercises

Every chapter folder has the same layout:

| Path | What it is |
|---|---|
| `README.md` | The lesson |
| `exercises/exNN_*.py` | Starter files: read the docstring, replace each `raise NotImplementedError(...)` with code |
| `solutions/exNN_*.py` | Reference answers. Try first; compare after |
| `test_pysec_chNN.py` | The tests. They load the answers from the folder named by **`PYSEC_ANSWERS`** |

| `PYSEC_ANSWERS` | Tests run against |
|---|---|
| not set, or `solutions` | the reference answers (what CI and the full repo test run use) |
| `exercises` | your files in that chapter's `exercises/` |
| an absolute path | a folder of your own with the same file names (for example a copy in your journal) |

```powershell
# PowerShell, from the repository root
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch01-values-types-and-strings -v
Remove-Item Env:PYSEC_ANSWERS          # back to solutions
```

```bash
# Git Bash: the variable applies to this one command only
PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch01-values-types-and-strings -v
```

Unfinished exercises fail with `NotImplementedError: TODO ex01: ...`, which tells you exactly what is left. One test per chapter (`..._every_starter_file_imports_and_still_has_todos`) stays green on the starters on purpose: it checks the starter files are intact. The old variable name `PYZERO_DIR` from the earlier 8-lesson starter path still works if `PYSEC_ANSWERS` is not set.

**The routine for every chapter:** read the lesson and type its code in the REPL → do the exercises one function at a time, running `-k` on each → do the mini-project → compare with `solutions/` → open one linked repo lab and change one thing → tick the chapter in [PROGRESS.md](../PROGRESS.md).

## 8. How to read an error traceback

Save this as `port_check.py` anywhere outside the repo and run it:

```python
def parse_port(text):
    return int(text)


def main():
    port = parse_port("44x3")
    print("connecting to port", port)


main()
```

Real output (Python 3.11; the folder is shortened to `...`):

```text
Traceback (most recent call last):
  File "...\port_check.py", line 10, in <module>
    main()
  File "...\port_check.py", line 6, in main
    port = parse_port("44x3")
           ^^^^^^^^^^^^^^^^^^
  File "...\port_check.py", line 2, in parse_port
    return int(text)
           ^^^^^^^^^
ValueError: invalid literal for int() with base 10: '44x3'
```

Read it **from the bottom up**:

1. **Last line:** the error type (`ValueError`) and the message. Most of the time this alone tells you the problem: `'44x3'` is not a number.
2. **The frame above it:** the exact file, line and code where it happened (`line 2, in parse_port`). The `^^^^` marks the failing expression (Python 3.11+).
3. **Further up:** who called it (`main`, line 6), back to the start of the program. Find the first frame that is **your** code; frames inside Python or a library are rarely where the bug is.

Common types: `NameError` (typo in a name), `TypeError` (wrong type, for example `"a" + 3`), `KeyError` (missing dict key), `AttributeError` (no such method, for example `None.lower()`), `IndentationError` / `SyntaxError` (the file did not even parse), `ModuleNotFoundError: aisec_lab` (wrong Python: use the `.venv`).

**Security note:** a traceback shows paths, user names, library versions and sometimes values such as connection strings. That is why services show users a short fixed message and keep the detail in a protected log (chapter 06), and why you should read a traceback before you paste it anywhere.

## 9. Learning with AI assistants, without outsourcing the learning

AI assistants are excellent tutors and poor substitutes for practice. If the assistant writes the exercise, the test goes green and you learn nothing; the interview, the incident and the code review will find that out.

| Do | Do not |
|---|---|
| Ask "explain this traceback" or "what does `setdefault` do, with a tiny example" | Paste the exercise and ask for the answer |
| Ask for a **hint**, then a smaller hint | Accept code you cannot explain line by line |
| Write your answer first, then ask "review this for bugs and security issues" | Let it rewrite your file wholesale |
| Ask it to quiz you on the chapter's interview questions | Trust its facts about versions, APIs or standards without checking the docs |
| Ask for test cases you have not thought of (especially "deny" cases) | Turn off a failing test because the assistant said so |

**Never paste** into any external AI tool: passwords, keys, tokens, connection strings, real logs, customer data, or your employer's code, unless your company has approved that tool for that data. Everything in this course is fake on purpose, so you can paste course code safely; get into the habit of checking anyway. AI output can also be wrong in confident ways (invented functions, outdated advice, insecure shortcuts such as `verify=False`); the tests and the docs are the judge.

## 10. Study rhythm

- **Little and often beats long and rare:** about 1–1.5 hours a day, 5–6 days a week. A chapter is 3–6 hours, so one or two chapters a week.
- **Type, do not copy-paste** the lesson code. Predict, run, compare.
- **One journal line a day** in the repo's [`journal/`](../../journal/): what you ran, what surprised you, one question.
- **Explain it to someone** (or to the rubber duck): if you cannot explain the interview answers aloud, read that section again.
- **Weekly review:** re-run the previous chapters' tests on your exercises; re-do one exercise from memory.
- Stuck for more than 20 minutes? Read the hint in the exercise table, then the docstring, then ask for a hint (section 9), and only then look at `solutions/`.

---

## Compared with what you know

| You know | Python | Note |
|---|---|---|
| `sqlplus user/...` then typing statements | `python` (the REPL) | Try one line at a time |
| `@script.sql` | `python script.py` | Runs top to bottom |
| An Oracle home per version, `ORACLE_HOME` | A virtual environment per project, `.venv` | Activate it, or call `.venv\Scripts\python` |
| `ORA-01722: invalid number` with a line number | `ValueError: invalid literal for int()` with a traceback | Bottom line first |
| utPLSQL suites | pytest files `test_*.py` | Chapter 08 |
| `export VAR=x` (shell) | `$env:VAR = "x"` (PowerShell) | `Remove-Item Env:VAR` to unset |

## Scenario: the error message that leaked a password

A teammate's script failed and they pasted the full traceback into a public forum to ask for help. The last frames showed the call `connect("app_user", "FAKE-Passw0rd", "db01.example.com:1521/ORCL")`, because the exception printed the arguments. Within a day the credentials had to be rotated and the database's access log reviewed. The habits from this chapter prevent it: read the traceback before sharing it, remove paths, hosts and anything secret, and keep credentials out of code in the first place (chapter 07 and chapter 10 show where they belong).

## Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| Running plain `pytest` | `ModuleNotFoundError: No module named 'aisec_lab'` | `python -m pytest` with the `.venv` Python |
| Running from inside a chapter folder | Paths in the commands do not match | Run from the repository root |
| Forgetting to unset `PYSEC_ANSWERS` | Later runs test your half-finished files | `Remove-Item Env:PYSEC_ANSWERS` |
| Two Pythons, wrong one selected in VS Code | Tests pass in the terminal, fail in the editor | Select the `.venv` interpreter |
| Reading a traceback from the top | You get lost in frames you did not write | Bottom line first, then the first frame that is yours |
| Pasting real logs or keys into an AI chat | A data leak you cannot take back | Fake data only; check before you paste |
| Copying the answer from `solutions/` "to see" | Green tests, no skill | Try first; compare after |

## Exercises

| Exercise | What you practise | Hint |
|---|---|---|
| `ex00_first_steps.py`: `python_version_ok` | tuples compare item by item | `tuple(version) >= minimum` |
| `ex00_first_steps.py`: `in_virtualenv` | `sys.prefix` vs `sys.base_prefix` | They differ inside a venv |
| `ex00_first_steps.py`: `environment_report` | an f-string from `platform` values | `platform.python_version()` |

**Mini-project: your setup proof.** Make the chapter 00 tests green on your own file (`$env:PYSEC_ANSWERS = "exercises"`), run `python python-for-security-course/demo.py` with the default `solutions`, and write a journal entry with your `environment_report()` line, the number of tests that passed, and one thing in the demo output you do not understand yet. You will understand it by chapter 08.

## Interview questions

<details><summary><b>Q1. Why use a virtual environment for every project?</b></summary>

Each project gets its own Python packages and versions, so upgrading one project cannot break another, and the environment can be rebuilt from a file (`pyproject.toml` or `requirements.txt`). It is also hygiene against supply-chain risk: you see exactly which packages a project pulls in, and a malicious or broken package in one project does not spread into others.
</details>

<details><summary><b>Q2. Why `python -m pytest` and not `pytest`?</b></summary>

`python -m` runs pytest with the Python you named, so it uses that environment's packages. A bare `pytest` may come from another installation on the PATH, which leads to "module not found" or, worse, tests running against the wrong versions.
</details>

<details><summary><b>Q3. How do you read a Python traceback?</b></summary>

From the bottom: the last line has the error type and message; the frame above it shows the file, line and code that failed; further up is the chain of callers. Look for the first frame in your own code. In Python 3.11+ the `^^^` markers show the exact expression.
</details>

<details><summary><b>Q4. What should never go into an AI assistant or a public forum?</b></summary>

Secrets (passwords, keys, tokens, connection strings), personal or customer data, real logs, and internal code or configuration, unless your organisation has approved that tool for that data. Error output counts: tracebacks often contain hosts, paths and argument values. Redact first, or reproduce the problem with fake data.
</details>

<details><summary><b>Q5. How do you use AI tools when learning a language without losing the learning?</b></summary>

Write the code yourself; use the assistant for explanations, hints, reviews and extra test cases; and never keep code you cannot explain. Verify facts against the official docs, because assistants can be confidently wrong about APIs and versions. Use tests as the judge, not the assistant.
</details>

## Checklist

- [ ] `python --version` shows 3.11 or newer (3.10 is the minimum).
- [ ] `.venv` exists and `python -m pytest python-for-security-course/ch00-setup-and-how-to-learn` is green.
- [ ] VS Code uses the `.venv` interpreter and its Testing panel finds the tests.
- [ ] My `ex00_first_steps.py` passes with `PYSEC_ANSWERS=exercises`, and I unset the variable afterwards.
- [ ] I can read a traceback from the bottom up and name four common error types.
- [ ] I wrote my own rules for using AI assistants (what I ask for, what I never paste) in my journal.

## References

- Python on Windows (official): https://docs.python.org/3/using/windows.html
- `venv` (virtual environments): https://docs.python.org/3/library/venv.html
- VS Code, Python tutorial: https://code.visualstudio.com/docs/python/python-tutorial
- pytest, "Get started": https://docs.pytest.org/en/stable/getting-started.html
- Python tutorial, "Errors and exceptions" (tracebacks): https://docs.python.org/3/tutorial/errors.html
- OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

---

[Course home](../README.md) · [Chapter 01: Values, types and strings →](../ch01-values-types-and-strings/README.md)
