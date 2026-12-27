# Lesson 04: Functions and Modules

> **Starter path:** [Python for security from zero](README.md) · **Days:** 6–7 · **Time:** ~3 hours
> **You will:** package logic into functions with default and keyword-only arguments, understand what a module is and what `import` does, and build a small configuration checker that reports findings by severity.

| | |
|---|---|
| **Exercise** | [`exercises/ex04_functions_modules.py`](exercises/ex04_functions_modules.py) (answer: [`solutions/ex04_functions_modules.py`](solutions/ex04_functions_modules.py)) |
| **Check** | `$env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex04` |

---

## In one minute

- `def name(args):` defines a **function**. It returns a value with `return`. With no `return` it gives back `None`, so a Python function also plays the role of a PL/SQL **procedure**.
- Arguments can have **defaults** (`threshold=5`) and can be passed **by name** (`check_config(cfg, allow_debug=True)`), like PL/SQL named notation `p_debug => TRUE`.
- A **module** is one `.py` file. `import json` loads Python's `json` module; `json.loads(...)` calls a function in it, like `pkg.proc` in PL/SQL.
- A folder of modules with an `__init__.py` is a **package**. The repo's shared helpers live in the `aisec_lab` package.
- `if __name__ == "__main__":` holds code that runs only when you run the file directly, not when it is imported. Every exercise file uses it.

---

## 1. The idea, compared with what you know

| PL/SQL | Python | Note |
|---|---|---|
| `FUNCTION f(p IN NUMBER) RETURN NUMBER IS ... END;` | `def f(p): ... return x` | No types needed; type hints like `p: int` are optional notes |
| `PROCEDURE p(...)` | `def p(...):` with no `return` | Returns `None` |
| `p_threshold NUMBER DEFAULT 5` | `threshold=5` | |
| `f(p_debug => TRUE)` | `f(debug=True)` | Keyword arguments, in any order |
| (no equivalent) | `def f(config, *, allow_debug=False)` | The `*` forces `allow_debug` to be passed **by name**: clearer at the call site |
| Package spec + body | One `.py` file (module) | No separate spec. Names starting with `_` mean "private, do not use from outside" |
| `pkg.function(...)` | `import module` then `module.function(...)` | Or `from module import function` |
| Package constants in the spec | Upper-case names at the top of the module | `SEVERITY = {...}` |
| Schema holding many packages | A **package** folder with `__init__.py` | `aisec_lab/` in this repo |
| shell `source helpers.sh` | `import helpers` | Import runs the file once, then caches it |

**What `import` really does.** Python finds the file, runs it from top to bottom once, and keeps the result in `sys.modules`. A second `import` reuses that. So any code at the top level of a module runs at import time. Keep the top level to constants, functions and classes; put "do something" code under `if __name__ == "__main__":`.

**Why the repo labs do not use plain `import`.** Lab folders have names like `prompt-injection`, and a hyphen is not allowed in a Python import name. Many labs also reuse the same file names (`vulnerable_app.py`, `attacks.py`). So tests load files by path with `aisec_lab.load_lab_module(__file__, "attacks")`. Lesson 08 opens that function.

---

## 2. Code to type and run

```python
def mask(value, keep=4):
    """Hide all but the last `keep` characters (assumes value is longer than keep)."""
    hidden = len(value) - keep
    return "*" * hidden + value[-keep:]

mask("FAKE-12345678")             # '*********5678'
mask("FAKE-12345678", keep=2)     # '***********78'

def check(config, *, allow_debug=False):
    findings = []
    if config.get("debug") and not allow_debug:
        findings.append("DEBUG_ENABLED")
    return findings

check({"debug": True})                    # ['DEBUG_ENABLED']
check({"debug": True}, allow_debug=True)  # []
# check({"debug": True}, True)            # TypeError: the * makes you name it

import json
json.dumps({"rule": "TLS_DISABLED"})      # '{"rule": "TLS_DISABLED"}'
```

**Functions are values.** You can put them in a list and loop over them. Detection labs often do this: a list of rule functions, each run on the same data. `rules = [check_tls, check_debug]` then `for rule in rules: rule(config)`.

---

## 3. Exercise: a configuration checker

Open [`exercises/ex04_functions_modules.py`](exercises/ex04_functions_modules.py). The constants `DEFAULT_PASSWORDS` and `SEVERITY` are given. The sample config is [`data/app_config.json`](data/app_config.json) (fake).

| Function | Job |
|---|---|
| `check_config(config, *, allow_debug=False)` | Return sorted codes: `DEBUG_ENABLED`, `TLS_DISABLED`, `DEFAULT_PASSWORD`, `WILDCARD_CORS` |
| `severity_of(code)` | Look up `SEVERITY`, `"medium"` if unknown |
| `report(config)` | Lines like `CRITICAL DEFAULT_PASSWORD`, most severe first |

Two rules that the tests check on purpose:

1. **A missing `tls` section means TLS is off.** The safe default for a security flag is "not protected" until proven otherwise.
2. **`"Tiger"` is a default password.** Compare in lower case. (DBAs will recognise `tiger` and `manager` from old demo accounts.)

When it passes, run the file on the sample config:

```powershell
python 01-ai-security-fundamentals/00-python-for-security-from-zero/exercises/ex04_functions_modules.py
```

---

## 4. Scenario: the shared checker that drifted

Three teams each copied a "config lint" script into their repos. One team fixed a bug (missing `tls` section treated as safe); the other two copies kept the bug for a year. The fix is the reason modules exist: one function, in one place, imported by everyone, with its own tests. In this repo that is why `aisec_lab` holds `MockLLM`, `make_canary` and `load_lab_module` once, instead of each lab writing its own. The same idea scales up to the "paved road" in the [module 01 interview questions](../README.md#cross-cutting-interview-questions-system-design): shared, tested building blocks make the secure way the easy way.

---

## 5. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| Forgetting `return` | Function gives `None`; the caller's `if findings:` is always false | Return the value; test the return, not the print |
| `def f(items=[]):` | The same list is shared across calls and grows forever | `def f(items=None): items = items or []` |
| Naming your file `json.py`, `random.py` or `secrets.py` | `import json` loads **your** file, not Python's | Never reuse standard-library names for your files |
| Code with side effects at module top level | Importing the module sends email, deletes files, calls an API | Put it under `if __name__ == "__main__":` |
| Positional booleans: `check(cfg, True, False)` | Nobody can tell what `True` means | Keyword-only arguments (`*`) |
| A checker that prints instead of returning | Cannot be tested or reused | Return data (a list of codes); print only at the edge |
| Catching every error inside a helper | Bugs vanish silently | Let unexpected errors rise (lesson 06) |

---

## 6. Interview questions

<details><summary><b>Q1. What is the mutable default argument trap, and can it be a security bug?</b></summary>

Default values are created once, when the function is defined. `def add(user, seen=[])` reuses one list for every call that does not pass `seen`, so data from one call leaks into the next. In a web service that can mean one user's data appears in another user's response. Use `None` as the default and create a new list inside the function.
</details>

<details><summary><b>Q2. Why would naming a file `secrets.py` break your security code?</b></summary>

Python searches the script's own folder before the standard library. A local `secrets.py` shadows the real `secrets` module, so `secrets.token_urlsafe` either fails or, worse, calls whatever your file defines. Attackers use the same trick on purpose: a planted file with a standard-library name in a folder you run code from. That is why the repo's notes say to run Python that reads untrusted downloads with `-I` (isolated mode) and from a different folder.
</details>

<details><summary><b>Q3. What does `if __name__ == "__main__":` do?</b></summary>

When you run a file, Python sets its `__name__` to `"__main__"`. When another file imports it, `__name__` is the module name. So code under that `if` runs only when the file is the program, not when it is used as a library. It keeps imports free of side effects and lets one file be both a tool and a tested module.
</details>

<details><summary><b>Q4. How is a Python module like a PL/SQL package, and how is it different?</b></summary>

Both group related functions and constants under one name, and callers use `name.function`. Differences: Python has no separate spec, so "private" is a naming convention (`_helper`) rather than enforced; a module is loaded and run once per process; and there is no grant model, so anyone who can import the file can call anything in it. Access control belongs in the service around the code, not in the module.
</details>

<details><summary><b>Q5. Why return findings instead of printing them?</b></summary>

Returned data can be tested (`assert check(cfg) == [...]`), combined (sorted by severity, written to JSON for a SIEM) and reused by other code. Printed text can only be read by a human. Every repo lab returns structured results and prints only in `demo.py`.
</details>

---

## 7. Checklist

- [ ] `-k ex04` passes against my own file, including the missing-TLS and `"Tiger"` cases.
- [ ] I can explain what happens step by step when Python runs `import json`.
- [ ] I opened [`aisec_lab/__init__.py`](../../aisec_lab/__init__.py) and listed the names it exports.

## References

- Python tutorial, "Defining functions" and keyword arguments: https://docs.python.org/3/tutorial/controlflow.html#defining-functions
- Python tutorial, "Modules" and packages: https://docs.python.org/3/tutorial/modules.html
- Python docs, `__main__` (top-level code environment): https://docs.python.org/3/library/__main__.html
- OWASP Web Security Testing Guide, "Testing for default credentials" (WSTG-ATHN-02; verify the id at the source): https://owasp.org/www-project-web-security-testing-guide/

---

Previous: [Lesson 03: Lists, dicts and sets](03-lists-dicts-and-sets.md) · [Starter path home](README.md) · Next: [Lesson 05: Files, JSON and CSV](05-files-json-and-csv.md)
