# Chapter 01: Values, Types and Strings

> **Chapter 01** · ~3.5 hours · Prerequisites: [ch00](../ch00-setup-and-how-to-learn/README.md) · Part of [Python for Security](../README.md)
> **You will:** store values in variables, know the five types the labs use most, and build and clean strings safely, including a function that masks a secret before it reaches a log.

| | |
|---|---|
| **Exercise** | [`exercises/ex01_values_strings.py`](exercises/ex01_values_strings.py) (answer: [`solutions/ex01_values_strings.py`](solutions/ex01_values_strings.py)) |
| **Check** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch01-values-types-and-strings -v` |
| **Mini-project** | [`exercises/ex01_project_audit_line.py`](exercises/ex01_project_audit_line.py) (answer: [`solutions/ex01_project_audit_line.py`](solutions/ex01_project_audit_line.py)) |
| **Bash** | `PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch01-values-types-and-strings -v` |

---

## In one minute

- A **variable** is a name for a value. You do not declare its type: `failures = 3` is enough. Python works out that `3` is an `int`.
- The five types you will see in every lab: `str` (text), `int` (whole number), `float` (decimal), `bool` (`True` / `False`) and `None` (no value, like SQL `NULL`).
- Strings have **methods**: `.strip()`, `.lower()`, `.replace()`, `.startswith()`. They never change the original string; they return a new one.
- Build text with an **f-string**: `f"user={user} failures={failures}"`. It is Python's version of `'user=' || v_user`.
- Security habit from day 1: **normalise before you compare** (case, spaces), and **never print a full secret**.

---

## Why a security engineer cares

- Usernames, IPs, tokens, prompts and log lines are all **strings**. Most input-handling bugs start with a string you did not clean or a type you did not expect.
- Comparing `Alice` with `alice` (or `" alice"`) is how lockout counters and allowlists get bypassed.
- A secret in a log line is a leaked secret. Masking is a one-line habit that saves an incident.
- You will read f-strings in every lab; you must know when they are fine (log text) and when they are dangerous (SQL, shell, prompts).

---

## 1. The idea, compared with what you know

| You know (PL/SQL or shell) | Python | Watch out |
|---|---|---|
| `v_count NUMBER := 0;` | `count = 0` | No declaration and no `:=`. Plain `=` assigns. |
| `v_name VARCHAR2(30) := 'alice';` | `name = "alice"` | Single or double quotes both work. No length limit. |
| `NULL` | `None` | Oracle treats `''` as `NULL`. **Python does not**: `"" is None` is `False`. |
| `'user=' \|\| v_user` | `f"user={v_user}"` or `"user=" + v_user` | `"a" + 3` is an error. Convert first: `"a" + str(3)`, or use an f-string. |
| `UPPER`, `LOWER`, `TRIM` | `.upper()`, `.lower()`, `.strip()` | Methods go after the value, with a dot and brackets. |
| `SUBSTR(s, 1, 3)` | `s[0:3]` | Python counts from **0**, and the end index is **not included**. |
| `SUBSTR(s, -4)` | `s[-4:]` | Negative index counts from the end. |
| `INSTR(s, 'x') > 0` | `"x" in s` | `in` reads like English. |
| `REPLACE(s, 'a', 'b')` | `s.replace("a", "b")` | |
| `LENGTH(s)` | `len(s)` | `len` is a function, not a method. |
| shell `name="alice"; echo "$name"` | `name = "alice"; print(name)` | No `$` to read a variable. Spaces around `=` are fine in Python. |
| `TRUE` / `FALSE` | `True` / `False` | Capital first letter. `true` is an error. |

**Integer and decimal maths.** `7 / 2` is `3.5` (always a float). `7 // 2` is `3` (whole-number division). `7 % 2` is `1` (remainder, like `MOD`).

**Truthiness.** In an `if`, these count as false: `False`, `0`, `""`, `None`, `[]`, `{}`. Everything else is true. This is handy, but chapter 02 shows how it can hide a bug.

---

## 2. Code to type and run

Open a Python prompt from the repository root (`python`), type each line, and watch the result. Exit with `exit()`.

```python
user = "  Alice@Example.COM "
failures = 6
locked = True
risk = 7.5
reason = None

type(user), type(failures), type(locked), type(risk), type(reason)
# (<class 'str'>, <class 'int'>, <class 'bool'>, <class 'float'>, <class 'NoneType'>)

clean = user.strip().lower()     # chain methods: strip spaces, then lower case
clean                            # 'alice@example.com'
user                             # unchanged: strings are immutable

f"user={clean} failures={failures} locked={locked}"
# 'user=alice@example.com failures=6 locked=True'

key = "sk-test-FAKE-1234abcd"
key[-4:]                         # 'abcd'
"*" * 5                          # '*****'
int("42") + 1                    # 43  (text from a file or form is ALWAYS a str first)
```

Run the exercise file directly to see what it prints (it stops at the first `TODO` until you finish it):

```powershell
python python-for-security-course/ch01-values-types-and-strings/exercises/ex01_values_strings.py
```

---

## 3. Exercise: mask secrets, normalise usernames

### Exercises at a glance

| Exercise | What you practise | Hint |
|---|---|---|
| `ex01_values_strings.py`: `normalise_username` | `.strip()`, `.lower()`, method chaining | Two methods, chained |
| `ex01_values_strings.py`: `mask_secret` | `len`, slicing `value[-4:]`, `"*" * n` | Short values become all stars |
| `ex01_values_strings.py`: `login_summary` | f-strings | Copy the expected line exactly |
| `ex01_values_strings.py`: `is_long_enough` | comparison, `bool`, default arguments | One line |
| Mini-project `ex01_project_audit_line.py` | replace, truncate, mask, quote: a safe log line | Build `clean_value` first, then `field` |

Work in `exercises/`; the answers in `solutions/` are for comparing **after** you try. How to run the checks: [chapter 00](../ch00-setup-and-how-to-learn/README.md#7-how-to-do-the-exercises).

Open [`exercises/ex01_values_strings.py`](exercises/ex01_values_strings.py). Replace each `raise NotImplementedError(...)` with code:

| Function | What it must do | Why it matters for security |
|---|---|---|
| `normalise_username(raw)` | `" Alice@Example.COM "` → `"alice@example.com"` | If `Alice` and `alice` count as two users, an attacker gets twice the lockout attempts, or slips past an allowlist |
| `mask_secret(value, keep=4)` | Show only the last 4 characters | Logs are read by many people and kept for years. A masked key still lets you tell keys apart |
| `login_summary(user, failures, locked)` | Return `user=... failures=... locked=...` exactly | `key=value` lines are easy for a SIEM to parse |
| `is_long_enough(password, minimum=12)` | `len(password) >= minimum` | Length is the strongest single password rule. A real policy also checks breached-password lists |

Then run the check from the table at the top. Green means done.

**Stretch:** what does `mask_secret("")` return? What should it return? Add a line to your journal.

---

## 4. Scenario: the help-desk script that logged API keys

A team wrote a small Python script that calls an AI provider. While debugging, someone added `print(f"calling with key {api_key}")`. The script ran in a CI job whose logs were visible to the whole engineering group, and kept for 90 days. A key in a log is a leaked key: anyone who can read the log can use it.

The fix has three parts: rotate the key (it is already exposed), mask any value that might be secret before it is logged (`mask_secret(api_key)`), and add a secret-scanning step to CI (see [AI DevSecOps: CI/CD](../../06-ai-devsecops/cicd/README.md)). Chapter 07 builds a tiny scanner.

---

## 5. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `if name == None:` when the value is `""` | An empty string from a form is not `None`, so the check passes | `if not name:` catches both, or check each case on purpose |
| `"Failures: " + failures` | `TypeError: can only concatenate str (not "int") to str` | `f"Failures: {failures}"` |
| Forgetting brackets: `name.lower` | You get the method itself, not the lower-case text | `name.lower()` |
| Counting from 1 like `SUBSTR` | `s[1:3]` misses the first character | Python starts at 0 |
| Comparing user names without normalising | Duplicate accounts, bypassed allowlists | `normalise_username` before every compare and store |
| `print(password)` "just for now" | It ends up in a log, a screenshot or CI output | Mask it, or do not print it at all |
| Using `input()` text as a number | `"5" > "10"` is `True` (text compares letter by letter) | `int(text)`, with error handling (chapter 06) |

---

## Mini-project: A safe audit-log line

You join everything from this chapter into one function that a real service could use: `audit_line(user, action, api_key)` returns one log line in which the user is normalised, the action cannot start a new (forged) line, and the key is masked.

| Function | Job |
|---|---|
| `clean_value(value, limit=40)` | `str()` of anything; CR, LF and TAB become spaces; strip; cut long values and add `...` |
| `is_sensitive(field_name)` | `True` if the name contains `password`, `secret`, `token`, `api_key`... in any case |
| `field(name, value)` | `name=value`, masked when sensitive, quoted when the value has a space or `=` |
| `audit_line(user, action, api_key)` | The three fields joined with spaces |

Why the quoting? Removing the newline stops a forged **line**, but `action=export user=admin` would still give a `key=value` parser a second `user` field. Quoting keeps the attacker's text inside one value. Chapter 05 explains log injection (CWE-117) in full.

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch01-values-types-and-strings -k project -v
python python-for-security-course/ch01-values-types-and-strings/exercises/ex01_project_audit_line.py
Remove-Item Env:PYSEC_ANSWERS
```

Expected output of the finished file (real output of `solutions/ex01_project_audit_line.py`):

```text
user=alice@example.com action=export api_key=*****************abcd
user=bob@example.com action="login 2026-12-01T09:00:00Z SUCCESS user=..." api_key=*****************zzzz
```

---

## Use it in a repo lab

The point of this course is to read and change the repo's labs. After this chapter, open one of these, run its demo and tests, then make **one** small change, predict the effect, run the tests and undo it.

| Lab | What to look for |
|---|---|
| [Data leakage](../../02-llm-security/data-leakage/README.md) | Find where the lab masks or redacts values before output; compare with `mask_secret` |
| [Secure logging (syslog and ELK)](../../appsec-course/15-implementing-api-security-mechanisms/labs/secure-logging-syslog-elk/README.md) | Find how it handles newlines and secrets in log fields; compare with your `audit_line` |
| [Detection signals](../../cheat-sheets/labs/detection-signals/README.md) | Look for `.lower()` and `.strip()` before comparisons in `detectors.py` |

---

## 6. Interview questions

<details><summary><b>Q1. What is the difference between None and an empty string, and why does a DBA need to care?</b></summary>

`None` means "no value". `""` is a real string with length 0. In Oracle, `''` is stored as `NULL`, so DBAs are used to them being the same. In Python they are different, so `if value is None` will not catch an empty field from a form or a CSV. Validation code must decide what each case means: is an empty password "missing" or "invalid"? Both should usually be rejected.
</details>

<details><summary><b>Q2. Why should a security tool normalise usernames before comparing them?</b></summary>

Many systems treat `Alice` and `alice` as the same login, but a naive string comparison does not. A lockout counter keyed by the raw text can be bypassed by changing the case each time, and an allowlist or blocklist can be bypassed the same way. Normalise once (strip spaces, lower case, and for email domains often Unicode normalisation) at the boundary, and store and compare only the normal form.
</details>

<details><summary><b>Q3. Strings in Python are immutable. What does that mean in practice?</b></summary>

A string method never changes the original; it returns a new string. `name.lower()` on its own does nothing useful: you must keep the result, `name = name.lower()`. A side effect is that you cannot reliably "wipe" a secret string from memory in Python, which is one reason to keep secrets out of long-lived variables and logs.
</details>

<details><summary><b>Q4. Why mask a secret instead of just not logging it?</b></summary>

Often you should not log it at all. But when you must show which key or token was used (for example, during an incident to see which of three keys was abused), the last four characters let you tell them apart without exposing anything usable. That is the same idea as showing only the last four digits of a card.
</details>

<details><summary><b>Q5. What is an f-string and why is it not safe for building SQL or prompts?</b></summary>

An f-string inserts values into text: `f"user={user}"`. It is perfect for log lines and messages. It is dangerous for SQL, shell commands or anything another program will parse, because the value becomes part of the code. Chapter 06 shows SQL injection with an f-string and the fix (bind variables). For LLM prompts there is no bind variable at all, which is why prompt injection exists ([02 prompt injection](../../02-llm-security/prompt-injection/README.md)).
</details>

<details><summary><b>Q6. Removing newlines from a logged value stops forged lines. Why quote the value as well?</b></summary>

Because the reader of a `key=value` log does not only split on lines, it splits on spaces and `=`. A value such as `export user=admin` would give the parser a second `user` field. Quoting (or logging structured JSON, where every value stays inside a JSON string) keeps the attacker's text inside one value. The writer neutralises; the reader still validates each field.
</details>

---

## 7. Checklist

- [ ] I typed every line of section 2 and predicted each result before pressing Enter.
- [ ] `-k ex01` passes against my own `exercises/` file.
- [ ] I can explain `None` vs `""` and `/` vs `//` without notes.
- [ ] My mini-project `ex01_project_audit_line.py` passes and I can explain why the value is quoted.

## References

- Python tutorial, "An informal introduction to Python" (numbers, text): https://docs.python.org/3/tutorial/introduction.html
- Python docs, string methods: https://docs.python.org/3/library/stdtypes.html#string-methods
- Python docs, f-strings (formatted string literals): https://docs.python.org/3/reference/lexical_analysis.html#f-strings
- OWASP Logging Cheat Sheet (what never to log): https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

---

[← Chapter 00: Setup and how to learn](../ch00-setup-and-how-to-learn/README.md) · [Course home](../README.md) · [Chapter 02: Conditions and loops →](../ch02-conditions-and-loops/README.md)
