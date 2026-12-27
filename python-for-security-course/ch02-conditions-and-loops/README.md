# Chapter 02: Conditions and Loops

> **Chapter 02** · ~3 hours · Prerequisites: [ch01](../ch01-values-types-and-strings/README.md) · Part of [Python for Security](../README.md)
> **You will:** turn an access policy into `if` / `elif` / `else` that **denies by default**, and walk through login results with a `for` loop to spot "many failures, then a success".

| | |
|---|---|
| **Exercise** | [`exercises/ex02_conditions_loops.py`](exercises/ex02_conditions_loops.py) (answer: [`solutions/ex02_conditions_loops.py`](solutions/ex02_conditions_loops.py)) |
| **Check** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch02-conditions-and-loops -v` |
| **Mini-project** | [`exercises/ex02_project_lockout_and_rate_limit.py`](exercises/ex02_project_lockout_and_rate_limit.py) (answer: [`solutions/ex02_project_lockout_and_rate_limit.py`](solutions/ex02_project_lockout_and_rate_limit.py)) |
| **Bash** | `PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch02-conditions-and-loops -v` |

---

## In one minute

- Python has no `END IF` or `END LOOP`. **Indentation is the block.** Four spaces, every time.
- `if` / `elif` / `else` is `IF` / `ELSIF` / `ELSE`. A colon `:` ends the line that opens a block.
- `for item in collection:` walks through anything: a list, the lines of a file, the rows of a query. `range(1, 11)` gives 1 to 10.
- `break` leaves a loop (`EXIT`), `continue` jumps to the next item (`CONTINUE`).
- Security habit: the **last branch must deny**. If no rule matched, the answer is "no".

---

## Why a security engineer cares

- Every access decision is an `if`. A policy that ends in "allow" instead of "deny" fails silently every time a new role or action appears.
- Detections are loops that keep state: failure streaks, lockouts, rate limits, back-off. You will write all four in this chapter.
- Wrong indentation or `or "analyst"` gives you code that looks right in review and lets everyone in.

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
| shell `for f in *.txt; do ...; done` | `for f in Path(".").glob("*.txt"):` | Chapter 05 covers files. |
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

### Exercises at a glance

| Exercise | What you practise | Hint |
|---|---|---|
| `ex02_conditions_loops.py`: `decide` | `if` / `elif` / `else`, `in`, default deny | Decide `allowed` first, then MFA |
| `ex02_conditions_loops.py`: `count_failures` | a `for` loop with a counter | `total += 1` |
| `ex02_conditions_loops.py`: `brute_force_then_success` | state across loop items | Any non-FAIL resets the streak |
| Mini-project `ex02_project_lockout_and_rate_limit.py` | lockout, fixed-window rate limit, back-off with `while` | Check `locked` before anything else |

Work in `exercises/`; the answers in `solutions/` are for comparing **after** you try. How to run the checks: [chapter 00](../ch00-setup-and-how-to-learn/README.md#7-how-to-do-the-exercises).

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

## Mini-project: Lockout, rate limit and back-off

Three loops that every login service needs:

| Function | Job | Security idea |
|---|---|---|
| `lockout_states(results, max_failures=5)` | The state after each attempt: `OK`, `FAILED`, `LOCKED`, then `BLOCKED` for everything after the lock | After lockout even the right password is refused, so a guess that finally works is useless. Unknown results count as failures (default deny) |
| `allowed_requests(times, limit=3, window=60)` | A fixed-window rate limiter: at most `limit` requests per window | Slows guessing and API abuse; the same idea protects LLM endpoints from denial of wallet |
| `retry_delays(failures, base=1, cap=60)` | Exponential back-off with a `while` loop | Progressive delays hurt attackers more than users |

Trade-off to discuss in your journal: a hard lockout lets an attacker lock out a victim on purpose (a denial of service). Real systems combine back-off, rate limits per IP and per account, and alerting.

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch02-conditions-and-loops -k project -v
python python-for-security-course/ch02-conditions-and-loops/exercises/ex02_project_lockout_and_rate_limit.py
Remove-Item Env:PYSEC_ANSWERS
```

Expected output of the finished file (real output of `solutions/ex02_project_lockout_and_rate_limit.py`):

```text
['FAILED', 'FAILED', 'FAILED', 'FAILED', 'LOCKED', 'BLOCKED']
[True, True, True, False, True, True]
[1, 2, 4, 8, 16, 32, 60, 60]
```

---

## Use it in a repo lab

The point of this course is to read and change the repo's labs. After this chapter, open one of these, run its demo and tests, then make **one** small change, predict the effect, run the tests and undo it.

| Lab | What to look for |
|---|---|
| [Request throttling](../../appsec-course/15-implementing-api-security-mechanisms/labs/request-throttling/README.md) | Compare its limiter with your `allowed_requests`; change the limit and predict which test fails |
| [Weak password login](../../appsec-course/10-api-authentication/labs/weak-password-login/README.md) | Find the lockout or throttling control and the test that proves it |
| [Agent permissions](../../05-agent-security/permissions/README.md) | Read one default-deny rule in the secure agent |

---

## 6. Interview questions

<details><summary><b>Q1. What is "default deny" and how do you see it in code?</b></summary>

Access is refused unless a rule explicitly allows it. In code it shows up as an allowlist checked first and a final `else` (or a final `return False`) that denies. A code review red flag is a function that ends with `return True` or `"ALLOW"` after a series of "deny if" checks: that is default allow, and it breaks when new roles, actions or inputs appear.
</details>

<details><summary><b>Q2. Why is `if role == "admin" or "analyst":` a security bug, not just a style issue?</b></summary>

Python reads it as `(role == "admin") or ("analyst")`. A non-empty string is true, so the whole condition is always true and every user passes. It looks right in a quick review. Tests with a role that should fail (like `"viewer"` or `"intern"`) catch it at once, which is why negative tests matter more than positive ones in security code.
</details>

<details><summary><b>Q3. Why alert on "failures then a success" rather than on failures alone?</b></summary>

Failures happen all day: typos, expired passwords, old devices. Alerting on every burst floods the SOC. A long run of failures followed by a success from the same source suggests the attacker found the password. That is the event that needs action now: reset the password, kill sessions, check what the account did next. Chapter 03 adds the other view: one IP failing against many users (password spraying).
</details>

<details><summary><b>Q4. What is step-up authentication?</b></summary>

Asking for stronger proof (usually MFA) only when the action is sensitive. Reading a document might need only a session; deleting records or approving a payment asks the user to prove again. In the exercise it is the `"STEP_UP"` answer. For AI agents the same idea is "human approval for irreversible actions".
</details>

<details><summary><b>Q5. A colleague says loops are fine for log analysis. When would you not use a Python loop?</b></summary>

When the data is already in a database or SIEM that can do the work: a `GROUP BY` or a KQL `summarize` runs closer to the data and scales better. Python loops are right for small files, for logic that is awkward in SQL (state across rows, like a failure streak), for tests, and for glue between systems. For very large files, a loop that reads line by line (chapter 05) keeps memory low.
</details>

<details><summary><b>Q6. Account lockout stops brute force. What is its downside, and what do you add?</b></summary>

An attacker can lock out real users on purpose by sending wrong passwords: a denial of service, and a noisy one for the help desk. Add progressive delays (back-off), rate limits per source IP and per account, MFA, breached-password checks and alerting on lockout bursts. Lock for a short time rather than forever, and give users a safe self-service unlock.
</details>

---

## 7. Checklist

- [ ] `-k ex02` passes against my own file, including the `"Admin"` and `"drop_table"` cases.
- [ ] I rewrote the "policy that allowed by accident" as default deny on paper.
- [ ] I can explain why the indentation of one `print` changes what a loop does.
- [ ] My mini-project passes, and I wrote one journal line on the lockout denial-of-service trade-off.

## References

- Python tutorial, "More control flow tools" (`if`, `for`, `range`, `break`): https://docs.python.org/3/tutorial/controlflow.html
- OWASP Authorization Cheat Sheet (deny by default): https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- MITRE ATT&CK T1110 Brute Force: https://attack.mitre.org/techniques/T1110/

---

[← Chapter 01: Values, types and strings](../ch01-values-types-and-strings/README.md) · [Course home](../README.md) · [Chapter 03: Lists, dicts and sets →](../ch03-lists-dicts-and-sets/README.md)
