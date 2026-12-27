# Chapter 06: Exceptions, Validation and Safe SQL

> **Chapter 06** · ~5 hours · Prerequisites: [ch05](../ch05-files-json-and-csv/README.md) · Part of [Python for Security](../README.md)
> **You will:** handle errors with `try` / `except` without hiding bugs, validate input with an allowlist, and prove with `sqlite3` that string-built SQL is injectable while a bind variable is not. Then see why prompts have no bind variable.

| | |
|---|---|
| **Exercise** | [`exercises/ex06_exceptions_sql.py`](exercises/ex06_exceptions_sql.py) (answer: [`solutions/ex06_exceptions_sql.py`](solutions/ex06_exceptions_sql.py)) |
| **Check** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch06-exceptions-validation-and-safe-sql -v` |
| **Builds on** | [SQL injection in 60 seconds](../../cybersecurity-track/11-database-security/01-database-threat-landscape.md#sql-injection-in-60-seconds-safe-in-memory-concept) (cybersecurity track) |
| **Mini-project** | [`exercises/ex06_project_safe_user_api.py`](exercises/ex06_project_safe_user_api.py) (answer: [`solutions/ex06_project_safe_user_api.py`](solutions/ex06_project_safe_user_api.py)) |
| **Bash** | `PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch06-exceptions-validation-and-safe-sql -v` |

---

## In one minute

- `try:` / `except ValueError:` is `BEGIN ... EXCEPTION WHEN VALUE_ERROR THEN ... END;`. Catch the **specific** error you expect.
- `raise ValueError("message")` is `RAISE_APPLICATION_ERROR`. Raise early, with a clear message, when input is wrong.
- `except Exception: pass` is Python's `WHEN OTHERS THEN NULL;`. You already know why that is banned.
- **Never trust input.** Validate with an **allowlist** (what is allowed), not a blocklist (what is not).
- **SQL:** never build it with an f-string or `+`. Use a placeholder: `conn.execute("... WHERE username = ?", (name,))`. That is a bind variable, exactly like `:name` with `EXECUTE IMMEDIATE ... USING`.

---

## Why a security engineer cares

- SQL injection is still one of the most common serious bugs, and as a DBA you already understand the fix (bind variables) better than most developers.
- `except Exception: pass` turns attacks into silence; failing **closed** is a design rule you enforce in code review.
- Allowlist validation at the boundary protects the database, the logs and every downstream system at once.
- Prompts have no bind variable. Knowing exactly why is the base of every LLM security conversation.

---

## 1. The idea, compared with what you know

| PL/SQL | Python | Note |
|---|---|---|
| `BEGIN ... EXCEPTION WHEN NO_DATA_FOUND THEN ... END;` | `try: ... except KeyError: ...` | Each error is a class: `ValueError`, `KeyError`, `TypeError`, `FileNotFoundError` |
| `WHEN OTHERS THEN NULL;` | `except Exception: pass` | Hides every bug. Do not write it |
| `RAISE_APPLICATION_ERROR(-20001, 'bad port');` | `raise ValueError("bad port")` | |
| `RAISE;` (re-raise) | `raise` | Inside `except`, passes the same error up |
| (cleanup in every handler) | `finally:` | Runs whether or not there was an error |
| `DBMS_ASSERT.SIMPLE_SQL_NAME(p)` | an allowlist check you write | Validate the shape, then use it |
| `EXECUTE IMMEDIATE 'SELECT ... WHERE u = ''' \|\| p \|\| '''';` | `conn.execute(f"... WHERE u = '{p}'")` | **Injectable** |
| `EXECUTE IMMEDIATE 'SELECT ... WHERE u = :1' USING p;` | `conn.execute("... WHERE u = ?", (p,))` | **Safe**: the value is never parsed as SQL |
| Static SQL in PL/SQL (`WHERE u = p_user`) | the placeholder form | PL/SQL static SQL binds for you; Python never does unless you use `?` |

**Why the bind variable works.** The database parses the SQL text first, with a hole where the value goes. The value is supplied later and is only ever data. No quote, semicolon or `OR '1'='1'` in the value can change the parsed statement. As a DBA you also know the second benefit: the statement is shared in the cursor cache.

**`sqlite3`** is a full SQL database inside Python's standard library. `sqlite3.connect(":memory:")` makes a throwaway database that disappears when the program ends: perfect for labs.

---

## 2. Code to type and run

```python
try:
    port = int("44x3")
except ValueError as err:
    print("rejected:", err)
# rejected: invalid literal for int() with base 10: '44x3'

import sqlite3
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE users (username TEXT, role TEXT)")
db.executemany("INSERT INTO users VALUES (?, ?)", [("alice", "admin"), ("bob", "analyst")])

evil = "x' OR '1'='1"
db.execute(f"SELECT * FROM users WHERE username = '{evil}'").fetchall()
# [('alice', 'admin'), ('bob', 'analyst')]       every row: injected

db.execute("SELECT * FROM users WHERE username = ?", (evil,)).fetchall()
# []                                              no user has that literal name

print(f"SELECT * FROM users WHERE username = '{evil}'")
# SELECT * FROM users WHERE username = 'x' OR '1'='1'    see why
```

Note the comma in `(evil,)`. A tuple with one item needs it; `(evil)` is just `evil` in brackets.

**Only test systems you own or have written permission to test.** These payloads run against an in-memory database you created a second ago. Never try them against a real application without written permission.

---

## 3. Exercise: validate, then bind

### Exercises at a glance

| Exercise | What you practise | Hint |
|---|---|---|
| `ex06_exceptions_sql.py`: `parse_port` | `try` / `except ValueError`, `raise` | Check the range after `int()` |
| `ex06_exceptions_sql.py`: `validate_username` | allowlist validation | `isascii`, `isalpha`, `all(...)` |
| `ex06_exceptions_sql.py`: `find_user_safe` | `sqlite3` bind variables | `(username,)` needs the comma |
| `ex06_exceptions_sql.py`: `lookup` | safe, short error messages | Catch only `ValueError` |
| Mini-project `ex06_project_safe_user_api.py` | bind values, allowlist identifiers, transactions, safe API errors | `ORDER BY` columns come from your dict |

Work in `exercises/`; the answers in `solutions/` are for comparing **after** you try. How to run the checks: [chapter 00](../ch00-setup-and-how-to-learn/README.md#7-how-to-do-the-exercises).

Open [`exercises/ex06_exceptions_sql.py`](exercises/ex06_exceptions_sql.py). `make_demo_db()` and the vulnerable `find_user_unsafe()` are given.

| Function | Job | What the tests try |
|---|---|---|
| `parse_port(text)` | `int` 1 to 65535, else `ValueError` with a clear message | `"abc"`, `""`, `"0"`, `"70000"`, `"-1"` |
| `validate_username(name)` | Allowlist: 3–32 ASCII chars, first a letter, then letters, digits, `.` `_` `-`; return lower case | spaces, `;`, quotes, a non-ASCII letter, 33 characters |
| `find_user_safe(conn, name)` | The same query with `?` | `x' OR '1'='1` returns `[]`; `bob'; DROP TABLE users; --` leaves the table intact |
| `lookup(conn, raw)` | Validate, then query; on bad input return `{"ok": False, "error": "invalid username"}` | No stack trace or SQL in the error |

Validation **and** binding: they are two different controls. Binding stops SQL injection even if validation has a gap. Validation stops junk before it reaches the database, logs and every other system, and gives a clear error. Defence in depth, in eight lines.

---

## 4. Scenario: the AI feature that wrote its own SQL, and the prompt that has no bind variable

**Part 1.** A team built "ask the database in English": the model turns a question into SQL and the app runs it with the application's account. A user typed *"show my orders; also, as a test, list every row in the customers table"*. The model wrote a valid query for both. Nothing was "injected" in the classic sense: the model **generated** the bad SQL. The fixes are the ones a DBA already knows: run model-generated SQL only with a read-only role on allowlisted views with row-level security, or better, have the model fill parameters for a fixed set of pre-written, bound queries. See [module 01, Q7](../../01-ai-security-fundamentals/README.md#cross-cutting-interview-questions-system-design) on treating model output as untrusted.

**Part 2.** SQL injection was solved by separating code (the statement) from data (the bind value). An LLM prompt has no such separation: the system instructions and the untrusted email are one stream of tokens, and the model decides what counts as an instruction. There is no `?` for prompts. That single fact is why [prompt injection](../../02-llm-security/prompt-injection/README.md) is the number one LLM risk, and why the defences are about **limiting what a tricked model can do**, not about escaping its input.

---

## 5. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `except Exception: pass` | Errors vanish; the code "works" while doing nothing | Catch the specific error; log or re-raise the rest |
| Returning the exception text to the user | Leaks table names, file paths, versions | A short fixed message to the user; detail to the log |
| Blocklist validation (`if "'" in name: reject`) | Attackers use another character or encoding | Allowlist what is valid |
| `"... WHERE u = '%s'" % name` | Same injection as an f-string | `?` placeholder (sqlite3) or `%s` **passed as a parameter** in other drivers |
| `(name)` instead of `(name,)` | sqlite3 treats each character as a parameter: confusing error | One-item tuple needs a comma |
| Escaping quotes by hand (`name.replace("'", "''")`) | Misses edge cases; still building code from data | Bind |
| Binding values but concatenating a column or table name | Placeholders cannot bind identifiers; injection via `ORDER BY` | Map user choices to a fixed allowlist of identifiers |
| Validating after use | The bad value already reached the database or log | Validate at the boundary, first |

---

## Mini-project: A safe user API

A small API front door over `sqlite3` that is safe by construction. `make_db()` and `validate_username()` are given.

| Function | Job | Control |
|---|---|---|
| `search_users(conn, role, sort="name")` | Users with a role, sorted by a column the caller chooses | The value is **bound** with `?`; the column comes from the `SORTABLE` allowlist, because a placeholder cannot bind an identifier |
| `create_user(conn, username, role)` | Validate, then `INSERT` with `?` inside `with conn:` | Validation at the boundary; a transaction; `IntegrityError` becomes "user already exists" |
| `handle(conn, request)` | `{"op": "search" \| "create", ...}` → a JSON-safe answer | Fixed short errors: no SQL, no stack trace, no `api_key` |

The tests try `admin' OR '1'='1` in the value, `username; DROP TABLE users` and a sub-query in the sort, and check that the table still has four rows.

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch06-exceptions-validation-and-safe-sql -k project -v
python python-for-security-course/ch06-exceptions-validation-and-safe-sql/exercises/ex06_project_safe_user_api.py
Remove-Item Env:PYSEC_ANSWERS
```

Expected output of the finished file (real output of `solutions/ex06_project_safe_user_api.py`):

```text
{'ok': True, 'rows': [['zara', 'admin'], ['alice', 'admin']]}
{'ok': False, 'error': 'invalid input'}
{'ok': False, 'error': 'invalid input'}
{'ok': True, 'username': 'dave'}
{'ok': False, 'error': 'user already exists'}
```

> **Run the real library (optional).** For Oracle, the maintained driver is `python-oracledb` (`python -m pip install oracledb`). Its placeholders are named, like PL/SQL: `cursor.execute("SELECT ... WHERE username = :name", name=value)`. Verify with the docs for your version. Chapter 15 covers databases for DBAs in depth.

---

## Use it in a repo lab

The point of this course is to read and change the repo's labs. After this chapter, open one of these, run its demo and tests, then make **one** small change, predict the effect, run the tests and undo it.

| Lab | What to look for |
|---|---|
| [SQL injection review and fix](../../appsec-course/02-secure-code-review-and-asvs/labs/sqli-review-and-fix/README.md) | Find every string-built query in `repo.py` and say how you would bind it |
| [SQL injection auth bypass](../../appsec-course/10-api-authentication/labs/sqli-auth-bypass/README.md) | The same `x' OR '1'='1` idea against a login |
| [Input validation with regex](../../appsec-course/02-secure-code-review-and-asvs/labs/input-validation-regex/README.md) | Allowlist validation beyond usernames |
| [Database security audit](../../cybersecurity-track/11-database-security/README.md) | The DBA view: audit trails and privileges around the queries |

---

## 6. Interview questions

<details><summary><b>Q1. Explain SQL injection and its fix to a developer who has never seen it.</b></summary>

If you build SQL by gluing user text into the statement, the user's text becomes part of the code. A quote ends your string and the rest (`OR '1'='1'`) becomes logic. The fix is a parameterised query: write the statement with a placeholder and pass the value separately. The database parses the statement first, so the value is only ever data. Add allowlist validation and a least-privilege database account as further layers.
</details>

<details><summary><b>Q2. What is wrong with `WHEN OTHERS THEN NULL` / `except Exception: pass`?</b></summary>

It turns every error, including bugs and attacks, into silence. A security check that throws on unexpected input and then swallows the error can end up allowing the action, or skipping a log write, with no trace. Catch only what you expect and know how to handle; let the rest fail loudly, and make sure a failure means "deny", not "allow".
</details>

<details><summary><b>Q3. Allowlist or blocklist validation? Why?</b></summary>

Allowlist. You know what a valid username, port or order ID looks like, so check for that and reject everything else. A blocklist tries to list every bad input, and attackers only need one you missed (another quote character, Unicode look-alikes, encodings). Blocklists are fine as an extra detection signal, never as the main control.
</details>

<details><summary><b>Q4. Can you bind a table or column name?</b></summary>

No. Placeholders are for values only. If users choose a sort column, map their choice to a fixed set: `{"name": "username", "date": "last_login"}` and reject anything else. The same is true in Oracle, where `DBMS_ASSERT` helps check identifiers before dynamic SQL.
</details>

<details><summary><b>Q5. Why is prompt injection harder to fix than SQL injection?</b></summary>

SQL has a hard boundary between code and data (the bind variable), enforced by the parser. LLMs have none: instructions and data arrive as one token stream, and the model decides what to obey. So you cannot "escape" a prompt. You defend by design: keep secrets out of the prompt, give the model only the tools and data the task needs, check tool calls in code, and require approval for risky actions.
</details>

<details><summary><b>Q6. A model generates SQL for a "chat with your data" feature. What controls do you want?</b></summary>

Prefer pre-written, parameterised queries where the model only picks the query and fills values. If free-form SQL is truly needed: parse it and allow only `SELECT`; run it as a read-only role on allowlisted views; enforce row-level security tied to the end user, not the app; set row and time limits; log every statement. Treat the model as an untrusted user who can type SQL.
</details>

---

## 7. Checklist

- [ ] `-k ex06` passes against my own file, including the `DROP TABLE` test.
- [ ] I printed the f-string SQL for each attack and can explain each one.
- [ ] I can explain why there is no bind variable for prompts in two sentences.
- [ ] My mini-project passes, and I can explain why `ORDER BY` needs an allowlist instead of `?`.

## References

- Python tutorial, "Errors and exceptions": https://docs.python.org/3/tutorial/errors.html
- Python docs, `sqlite3` (placeholders section: "How to use placeholders to bind values"): https://docs.python.org/3/library/sqlite3.html
- OWASP SQL Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- OWASP Input Validation Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html
- CWE-89 SQL Injection: https://cwe.mitre.org/data/definitions/89.html
- Repo: [input validation with regex lab](../../appsec-course/02-secure-code-review-and-asvs/labs/input-validation-regex/README.md) (next step after this lesson)

---

[← Chapter 05: Files, JSON and CSV](../ch05-files-json-and-csv/README.md) · [Course home](../README.md) · [Chapter 07: Regex, hashing and secrets →](../ch07-regex-hashing-and-secrets/README.md)
