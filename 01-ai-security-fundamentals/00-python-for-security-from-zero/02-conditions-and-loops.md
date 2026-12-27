# Lesson 02: Conditions and Loops

> **Starter path:** [Python for security from zero](README.md) · **Day:** 3 · **Time:** ~2 hours
> **You will:** turn an access policy into `if` / `elif` / `else` that **denies by default**, and walk through login results with a `for` loop to spot "many failures, then a success".

| | |
|---|---|
| **Exercise** | [`exercises/ex02_conditions_loops.py`](exercises/ex02_conditions_loops.py) (answer: [`solutions/ex02_conditions_loops.py`](solutions/ex02_conditions_loops.py)) |
| **Check** | `$env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex02` |

---

## In one minute

- Python has no `END IF` or `END LOOP`. **Indentation is the block.** Four spaces, every time.
- `if` / `elif` / `else` is `IF` / `ELSIF` / `ELSE`. A colon `:` ends the line that opens a block.
- `for item in collection:` walks through anything: a list, the lines of a file, the rows of a query. `range(1, 11)` gives 1 to 10.
- `break` leaves a loop (`EXIT`), `continue` jumps to the next item (`CONTINUE`).
- Security habit: the **last branch must deny**. If no rule matched, the answer is "no".

---

## 1. The idea, compared with what you know

| PL/SQL or shell | Python | Note |
|---|---|---|
| `IF v_role = 'admin' THEN ... ELSIF ... ELSE ... END IF;` | `if role == "admin": ... elif ...: ... else: ...` | `==` compares, `=` assigns. Mixing them up is the classic first bug. |
| `v_role IN ('admin', 'analyst')` | `role in ("admin", "analyst")` | Same idea, lower-case `in`. |
| `AND`, `OR`, `NOT` | `and`, `or`, `not` | Lower case. `&&` and `\|\|` are shell, not Python. |
| `FOR i IN 1..10 LOOP ... END LOOP;` | `for i in range(1, 11):` | `range` stops **before** the end number. |
| `FOR rec IN (SELECT ...) LOOP` | `for row in rows:` | The cursor loop and the Python loop feel the same. |
| `WHILE v_n < 5 LOOP` | `while n < 5:` | Make sure something changes, or it never stops. |
| `EXIT WHEN v_found;` | `if found: break` | |
| shell `for f in *.txt; do ...; done` | `for f in Path(".").glob("*.txt"):` | Lesson 05 covers files. |
| shell `if [ "$a" = "b" ]; then ... fi` | `if a == "b":` | No brackets, no `fi`. |

**A loop that keeps state.** Many detections are "count something while you walk". The pattern is: set a counter before the loop, change it inside, read it after. That is the same as a PL/SQL variable updated inside a cursor loop.

---

## 2. Code to type and run

```python
role, action, mfa = "analyst", "write", False

if role == "admin":
    allowed = action in ("read", "write", "delete")
elif role == "analyst":
    allowed = action in ("read", "write")
else:
    allowed = False            # default deny: every unknown role lands here

if not allowed:
    print("DENY")
elif action in ("write", "delete") and not mfa:
    print("STEP_UP")           # allowed, but ask for MFA first
else:
    print("ALLOW")
# STEP_UP

results = ["FAIL", "FAIL", "FAIL", "SUCCESS"]
streak = 0
for result in results:
    if result == "FAIL":
        streak += 1            # same as streak = streak + 1
    elif result == "SUCCESS":
        print("success after", streak, "failures")
        streak = 0
# success after 3 failures
```

Notice that the `print` inside the loop is indented twice: once for the `for`, once for the `elif`. If you indent it once, it runs on every item. Python's error for a wrong indent is `IndentationError`; read it as "your block is in the wrong place".

---

## 3. Exercise: default-deny access and brute-force detection

Open [`exercises/ex02_conditions_loops.py`](exercises/ex02_conditions_loops.py):

| Function | Rule | Security idea |
|---|---|---|
| `decide(role, action, mfa_passed)` | viewer reads; analyst reads and writes; admin reads, writes, deletes. Write and delete need MFA (else `"STEP_UP"`). Anything unknown: `"DENY"` | **Default deny** and **step-up authentication** |
| `count_failures(results)` | Count `"FAIL"` | The SQL `COUNT(*) WHERE result = 'FAIL'` as a loop |
| `brute_force_then_success(results, threshold=5)` | `threshold` or more FAILs **in a row**, then SUCCESS | A brute force that worked is the alert that matters; failures alone are noise |

The tests include `"Admin"` (capital A) and `"drop_table"`. Both must be denied. Ask yourself why the test expects that.

---

## 4. Scenario: the policy that allowed by accident

A team wrote an approval check like this:

```python
if role == "viewer" and action != "read":
    return "DENY"
if role == "analyst" and action == "delete":
    return "DENY"
return "ALLOW"
```

It lists what is forbidden and allows the rest. A new role, `contractor`, was added in the identity system a month later. Nobody updated the check, so contractors could delete records. This is **default allow**, and it fails every time the world changes. The `decide` function you write turns it around: it lists what is allowed and denies everything else. The same rule appears later in tool permissions for AI agents ([05 agent permissions](../../05-agent-security/permissions/README.md)): the agent gets an allowlist of tools, not a blocklist.

---

## 5. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `if role = "admin":` | `SyntaxError` | `==` to compare |
| Missing colon after `if`, `for`, `else` | `SyntaxError: expected ':'` | Every block opener ends with `:` |
| Mixing tabs and spaces | `TabError` or a block that is silently wrong | Set your editor to "insert 4 spaces" |
| Listing what is forbidden (default allow) | New roles and actions are allowed automatically | Allowlist, then a final `else` that denies |
| `if role == "admin" or "analyst":` | Always true: `"analyst"` on its own is a non-empty (true) string | `role in ("admin", "analyst")` |
| Forgetting to reset a counter | One success in the morning hides an attack in the afternoon | Reset the streak on every non-FAIL result |
| `while True:` with no `break` | Script hangs; in an agent this is a runaway loop | A clear exit condition and a maximum number of steps |

---

## 6. Interview questions

<details><summary><b>Q1. What is "default deny" and how do you see it in code?</b></summary>

Access is refused unless a rule explicitly allows it. In code it shows up as an allowlist checked first and a final `else` (or a final `return False`) that denies. A code review red flag is a function that ends with `return True` or `"ALLOW"` after a series of "deny if" checks: that is default allow, and it breaks when new roles, actions or inputs appear.
</details>

<details><summary><b>Q2. Why is `if role == "admin" or "analyst":` a security bug, not just a style issue?</b></summary>

Python reads it as `(role == "admin") or ("analyst")`. A non-empty string is true, so the whole condition is always true and every user passes. It looks right in a quick review. Tests with a role that should fail (like `"viewer"` or `"intern"`) catch it at once, which is why negative tests matter more than positive ones in security code.
</details>

<details><summary><b>Q3. Why alert on "failures then a success" rather than on failures alone?</b></summary>

Failures happen all day: typos, expired passwords, old devices. Alerting on every burst floods the SOC. A long run of failures followed by a success from the same source suggests the attacker found the password. That is the event that needs action now: reset the password, kill sessions, check what the account did next. Lesson 03 adds the other view: one IP failing against many users (password spraying).
</details>

<details><summary><b>Q4. What is step-up authentication?</b></summary>

Asking for stronger proof (usually MFA) only when the action is sensitive. Reading a document might need only a session; deleting records or approving a payment asks the user to prove again. In the exercise it is the `"STEP_UP"` answer. For AI agents the same idea is "human approval for irreversible actions".
</details>

<details><summary><b>Q5. A colleague says loops are fine for log analysis. When would you not use a Python loop?</b></summary>

When the data is already in a database or SIEM that can do the work: a `GROUP BY` or a KQL `summarize` runs closer to the data and scales better. Python loops are right for small files, for logic that is awkward in SQL (state across rows, like a failure streak), for tests, and for glue between systems. For very large files, a loop that reads line by line (lesson 05) keeps memory low.
</details>

---

## 7. Checklist

- [ ] `-k ex02` passes against my own file, including the `"Admin"` and `"drop_table"` cases.
- [ ] I rewrote the "policy that allowed by accident" as default deny on paper.
- [ ] I can explain why the indentation of one `print` changes what a loop does.

## References

- Python tutorial, "More control flow tools" (`if`, `for`, `range`, `break`): https://docs.python.org/3/tutorial/controlflow.html
- OWASP Authorization Cheat Sheet (deny by default): https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- MITRE ATT&CK T1110 Brute Force: https://attack.mitre.org/techniques/T1110/

---

Previous: [Lesson 01: Values, types and strings](01-values-types-and-strings.md) · [Starter path home](README.md) · Next: [Lesson 03: Lists, dicts and sets](03-lists-dicts-and-sets.md)
