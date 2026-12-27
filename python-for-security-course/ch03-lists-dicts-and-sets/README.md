# Chapter 03: Lists, Dicts and Sets

> **Chapter 03** · ~4 hours · Prerequisites: [ch02](../ch02-conditions-and-loops/README.md) · Part of [Python for Security](../README.md)
> **You will:** hold many values in a **list**, look things up by key in a **dict**, and compare two snapshots with a **set**, then use all three to count failures per IP, spot password spraying and find new admins.

| | |
|---|---|
| **Exercise** | [`exercises/ex03_collections.py`](exercises/ex03_collections.py) (answer: [`solutions/ex03_collections.py`](solutions/ex03_collections.py)) |
| **Check** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -v` |
| **Mini-project** | [`exercises/ex03_project_grant_diff.py`](exercises/ex03_project_grant_diff.py) (answer: [`solutions/ex03_project_grant_diff.py`](solutions/ex03_project_grant_diff.py)) |
| **Bash** | `PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -v` |

---

## In one minute

- **List** `[a, b, c]`: ordered, can grow, allows duplicates. Index from 0. Think of a nested table that grows with `.append()`.
- **Dict** `{"key": value}`: look up by key. Think of an associative array (`INDEX BY VARCHAR2`). Every log event in the repo labs is a dict.
- **Set** `{a, b}`: no duplicates, no order, very fast "is it in here?". Think `DISTINCT`, and `MINUS`, `UNION`, `INTERSECT` between two result sets.
- **Tuple** `(a, b)`: a list that cannot change. Query rows from `sqlite3` come back as tuples.
- Most of the labs are "a list of dicts", which is a result set in memory: each dict is a row, each key is a column.

---

## Why a security engineer cares

- Logs, alerts, API payloads and query results arrive as **lists of dicts**. This is the shape of almost every repo lab.
- Sets answer the questions an investigator asks most: "who is new?", "who is missing?", "who holds both roles?".
- Brute force and password spraying look different only if you group the data the right way.
- A shared mutable list or a crash on a missing key can blind a detector.

---

## 1. The idea, compared with what you know

| PL/SQL or SQL | Python | Example |
|---|---|---|
| Nested table / VARRAY | `list` | `ips = ["203.0.113.66", "192.0.2.44"]` |
| `t.EXTEND; t(t.LAST) := x;` | `ips.append(x)` | No size to manage |
| `t(1)` (first element) | `ips[0]` | 0-based! `ips[-1]` is the last |
| `t.COUNT` | `len(ips)` | |
| Associative array `INDEX BY VARCHAR2(50)` | `dict` | `counts = {"203.0.113.66": 6}` |
| `IF t.EXISTS('k') THEN` | `if "k" in counts:` | |
| `NVL(t('k'), 0)` | `counts.get("k", 0)` | `counts["k"]` raises `KeyError` if missing; `.get` does not |
| `SELECT DISTINCT user` | `set(users)` | Duplicates vanish |
| `A MINUS B` | `a - b` | In A, not in B |
| `A UNION B` / `A INTERSECT B` | `a \| b` / `a & b` | |
| `%ROWTYPE` record | `dict` or `tuple` | `{"user": "alice", "ip": "..."}` |
| `SELECT ... WHERE ... ORDER BY` | `sorted(x for x in rows if ...)` | A **comprehension** is a one-line SELECT |
| shell `sort \| uniq -c` | a dict counter, or `collections.Counter` | |

A **comprehension** reads like SQL written backwards:

```python
# SELECT ip FROM counts WHERE n >= 4 ORDER BY ip
noisy = sorted(ip for ip, n in counts.items() if n >= 4)
```

---

## 2. Code to type and run

```python
events = [
    {"result": "FAIL", "user": "alice@example.com", "ip": "203.0.113.66"},
    {"result": "FAIL", "user": "carol@example.com", "ip": "192.0.2.44"},
    {"result": "FAIL", "user": "dave@example.com", "ip": "192.0.2.44"},
]

events[0]["ip"]                         # '203.0.113.66'  (row 0, column ip)
len(events)                             # 3

counts = {}
for e in events:
    counts[e["ip"]] = counts.get(e["ip"], 0) + 1
counts                                  # {'203.0.113.66': 1, '192.0.2.44': 2}

for ip, n in counts.items():            # loop over key and value together
    print(ip, n)

users = {e["user"] for e in events}     # a set comprehension: distinct users
len(users)                              # 3

before = {"alice", "carol"}             # members of the admin group yesterday
after = {"alice", "carol", "svc_backup"}
after - before                          # {'svc_backup'}  the new admin to investigate
```

---

## 3. Exercise: per-IP failures, password spray, new admins

### Exercises at a glance

| Exercise | What you practise | Hint |
|---|---|---|
| `ex03_collections.py`: `failures_by_ip` | dict counting with `.get` | `GROUP BY ip` |
| `ex03_collections.py`: `noisy_ips` | comprehensions, `sorted` | `HAVING ... ORDER BY` |
| `ex03_collections.py`: `users_per_ip` | dict of sets, `setdefault` | Spray = many users per IP |
| `ex03_collections.py`: `new_privileged` | set difference | `MINUS` |
| Mini-project `ex03_project_grant_diff.py` | set algebra on two role snapshots, separation of duties | `{a, b} <= roles` |

Work in `exercises/`; the answers in `solutions/` are for comparing **after** you try. How to run the checks: [chapter 00](../ch00-setup-and-how-to-learn/README.md#7-how-to-do-the-exercises).

Open [`exercises/ex03_collections.py`](exercises/ex03_collections.py). It has `SAMPLE_EVENTS` at the top: a list of dicts.

| Function | SQL you would write | What it finds |
|---|---|---|
| `failures_by_ip(events)` | `SELECT ip, COUNT(*) ... WHERE result='FAIL' GROUP BY ip` | Noisy sources |
| `noisy_ips(counts, threshold)` | `HAVING COUNT(*) >= :t ORDER BY ip` | Sources worth an alert |
| `users_per_ip(events)` | `SELECT ip, COUNT(DISTINCT user) ... GROUP BY ip` (but keep the names) | **Password spraying**: one IP, many users, few tries each |
| `new_privileged(before, after)` | `SELECT grantee FROM today MINUS SELECT grantee FROM yesterday` | Privilege escalation since the last snapshot |

Look at the result for `203.0.113.66`: many failures but **one** user. That is brute force. `192.0.2.44` has few failures per user but **many** users. That is spraying. The same data, two different questions, two different collection types.

---

## 4. Scenario: the nightly role snapshot

As a DBA you may have compared `DBA_ROLE_PRIVS` between two days to find new grants. The same job in Python: load yesterday's admins into one set and today's into another; `today - yesterday` is the list to review, `yesterday - today` is removed access (also worth a look: was it an attacker covering tracks, or an approved leaver?). The repo's [database audit lab](../../cybersecurity-track/11-database-security/README.md) does a bigger version for privilege grants and audit tampering, and the "Use it in a repo lab" section below sends you there.

---

## 5. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `counts[ip] += 1` on a new key | `KeyError` | `counts[ip] = counts.get(ip, 0) + 1`, or `collections.Counter` |
| `b = a` then changing `b` | `a` changes too: both names point at the **same** list | `b = list(a)` or `a.copy()` |
| `{}` for an empty set | That is an empty **dict** | `set()` |
| Expecting a set to keep order | Output order changes | `sorted(the_set)` before printing or comparing |
| Putting a list inside a set | `TypeError: unhashable type: 'list'` | Use a tuple: `(user, ip)` |
| Changing a list while looping over it | Items are skipped | Build a new list with a comprehension |
| `event["ip"]` when some events have no IP | Crash at 3 a.m. on one odd log line | `event.get("ip", "unknown")` |

---

## Mini-project: A privilege snapshot diff

As a DBA you have compared `DBA_ROLE_PRIVS` between two days. Here a snapshot is a dict: user → set of roles. `BEFORE` and `AFTER` are given (fake).

| Function | Job | SQL you would write |
|---|---|---|
| `diff_grants(before, after)` | Added and removed roles per user, new and gone users | Two `MINUS` queries plus a `FULL OUTER JOIN` on user |
| `sod_violations(grants, pairs)` | Users who hold both roles of a separation-of-duties pair | A self-join on the grants table |
| `privileged_users(grants)` | Users with `dba` or `grant_role` | `WHERE granted_role IN (...)` |
| `top_roles(grants, n=2)` | The most granted roles | `GROUP BY role ORDER BY COUNT(*) DESC FETCH FIRST n ROWS ONLY` |

Look at the result: `carol` can now create **and** approve payments, and the new `svc_etl` account can create users **and** grant roles. Both are the kind of finding an auditor asks about first.

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -k project -v
python python-for-security-course/ch03-lists-dicts-and-sets/exercises/ex03_project_grant_diff.py
Remove-Item Env:PYSEC_ANSWERS
```

Expected output of the finished file (real output of `solutions/ex03_project_grant_diff.py`):

```text
{'added': {'bob': ['dba'], 'carol': ['approve_payment'], 'svc_etl': ['create_user', 'grant_role', 'read']}, 'removed': {'dave': ['read']}, 'new_users': ['svc_etl'], 'gone_users': ['dave']}
[('carol', 'create_payment', 'approve_payment'), ('svc_etl', 'create_user', 'grant_role')]
['alice', 'bob', 'svc_etl']
[('read', 3), ('dba', 2)]
```

---

## Use it in a repo lab

The point of this course is to read and change the repo's labs. After this chapter, open one of these, run its demo and tests, then make **one** small change, predict the effect, run the tests and undo it.

| Lab | What to look for |
|---|---|
| [Database security audit](../../cybersecurity-track/11-database-security/README.md) | Run `python cybersecurity-track/11-database-security/lab/demo.py`; find the set and dict logic that flags privilege grants |
| [Detection signals](../../cheat-sheets/labs/detection-signals/README.md) | Find the spray detector; it counts distinct users per source, like `users_per_ip` |
| [RAG access control](../../03-rag-security/access-control/README.md) | Find where a document's allowed groups are compared with the user's groups (a set intersection) |

---

## 6. Interview questions

<details><summary><b>Q1. When would you use a set instead of a list in a security script?</b></summary>

When you need membership tests or comparisons, not order: "is this IP on the blocklist?", "which users are new admins?", "which hosts reported yesterday but not today?". A set answers `x in s` in constant time even with millions of items, while a list checks item by item. Set operators (`-`, `&`, `|`) express snapshot comparisons in one line.
</details>

<details><summary><b>Q2. How do password spraying and brute force look different in data?</b></summary>

Brute force: many attempts against **one** account (high count per user). Spraying: a few common passwords tried against **many** accounts from one source (many distinct users per IP, low count per user), to stay under lockout limits. So you group by user for one and count distinct users per source for the other. A detection that only counts failures per user will never see a careful spray.
</details>

<details><summary><b>Q3. Why does `b = a` surprise people coming from PL/SQL?</b></summary>

In PL/SQL, assigning a collection copies it. In Python, `b = a` makes a second name for the **same** list or dict. Changing `b` changes `a`. In security code this can mean a "copy" of an allowlist, edited for one request, quietly changes the allowlist for every request. Copy on purpose: `list(a)`, `dict(a)`, `a.copy()`.
</details>

<details><summary><b>Q4. Why do the labs use `.get()` so much?</b></summary>

Logs and API payloads are untrusted and often incomplete. `event["ip"]` crashes when the key is missing; an attacker who can make your detector crash can blind it. `event.get("ip", "unknown")` keeps going and lets you count the odd event. The choice of default matters: for a security flag, the default should be the **safe** one (for example `config.get("tls", {}).get("enabled", False)`, so "missing" means "off").
</details>

<details><summary><b>Q5. What does a list of dicts have to do with SQL?</b></summary>

It is a result set in memory. Each dict is a row and each key is a column. A loop is a cursor; a comprehension with `if` is a `WHERE`; a dict counter is a `GROUP BY`; `sorted(..., key=...)` is an `ORDER BY`. Thinking in SQL first, then translating, is a fast way for a DBA to write correct Python.
</details>

<details><summary><b>Q6. What is `collections.Counter` and when is a plain dict better?</b></summary>

`Counter` is a dict built for counting: `Counter(e["ip"] for e in events)`, with `.most_common(5)` for the top five. Use it once you are comfortable with the plain-dict pattern. The exercise uses a plain dict so that you see how counting works; the repo labs use both.
</details>

---

## 7. Checklist

- [ ] `-k ex03` passes against my own file.
- [ ] I wrote the SQL for each exercise function next to my Python in my journal.
- [ ] I can explain brute force vs spraying using the two IPs in `SAMPLE_EVENTS`.
- [ ] My mini-project passes and I can name both separation-of-duties findings in `AFTER`.

## References

- Python tutorial, "Data structures" (lists, comprehensions, sets, dicts, tuples): https://docs.python.org/3/tutorial/datastructures.html
- Python docs, `collections.Counter`: https://docs.python.org/3/library/collections.html#collections.Counter
- MITRE ATT&CK T1110.003 Password Spraying: https://attack.mitre.org/techniques/T1110/003/

---

[← Chapter 02: Conditions and loops](../ch02-conditions-and-loops/README.md) · [Course home](../README.md) · [Chapter 04: Functions and modules →](../ch04-functions-and-modules/README.md)
