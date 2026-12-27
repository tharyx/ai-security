# Chapter 15: Databases for DBAs

> **Chapter 15** · ~6 hours · Prerequisites: [ch06](../ch06-exceptions-validation-and-safe-sql/README.md), [ch09](../ch09-classes-and-dataclasses/README.md), [ch10](../ch10-cli-tools-logging-and-config/README.md)

This is the chapter that should feel like home. You already know cursors, bind variables, `COMMIT`, `DBA_USERS` and why `PUBLIC` grants keep auditors awake. Here you do the same work from Python, so your DBA knowledge turns into tools: scanners, audit reports and safe exports.

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch15-databases-for-dbas -k ex01` |
| **Fake data** | [`fake_dictionary.py`](fake_dictionary.py) builds a FAKE Oracle-style data dictionary in `sqlite3` from [`data/fake_dictionary.sql`](data/fake_dictionary.sql) |
| **Demo** | `python python-for-security-course/ch15-databases-for-dbas/demo.py` |

---

## In one minute

- Python talks to every database through the same small API, **DB-API 2.0** ([PEP 249](https://peps.python.org/pep-0249/)): `connect()`, `cursor()`, `execute()`, `fetchone/fetchmany/fetchall()`, `commit()`, `rollback()`. `sqlite3` (built in) and `python-oracledb` (Oracle) both follow it.
- **Bind variables, always.** `cur.execute("... WHERE id = :id", {"id": x})` is `EXECUTE IMMEDIATE ... USING`. An f-string in SQL is `'...' || p_input || '...'`: injectable.
- **Identifiers cannot be bound.** Table names, column names and `ORDER BY` columns come from an allowlist.
- **Transactions:** `with conn:` in `sqlite3` commits on success and rolls back on an exception. That is your `EXCEPTION WHEN OTHERS THEN ROLLBACK; RAISE;` block.
- **No passwords in code.** For Oracle, use a wallet or external authentication, or a secrets manager. A least-privilege app account, never `DBA`.
- **Audit from Python:** the `DBA_*` views are just tables to query. Python turns the answers into a findings report, a ticket or a SIEM event.
- **Export safely:** mask PII before it leaves the database, and stop CSV formula injection.

---

## Why a security engineer cares

- Most breaches end at a database. You will review application code for SQL injection, check who can read the customer table, and answer the auditor's "who has DBA?" question with evidence.
- Cloud security and SOC work are full of database questions too: an RDS snapshot made public, an Azure SQL firewall open to the world, an app account with `SELECT ANY TABLE`. The pattern is always the same: **query the facts, compare them to a rule, report the gap**.
- AI features make it worse. "Chat with your data" lets a model write SQL. The defences are DBA defences: read-only roles, allowlisted views, bind variables and audit (see [ch06, scenario part 1](../ch06-exceptions-validation-and-safe-sql/README.md)).

---

## 1. DB-API 2.0, compared with what you know

| PL/SQL / SQL*Plus | Python DB-API 2.0 | Note |
|---|---|---|
| `CONNECT app_user@FAKEPDB` | `conn = sqlite3.connect("app.db")` / `oracledb.connect(...)` | One connection = one session |
| `DBMS_SQL.OPEN_CURSOR` | `cur = conn.cursor()` | `conn.execute(...)` in `sqlite3` is a shortcut that makes a cursor for you |
| `EXECUTE IMMEDIATE sql USING v1, v2` | `cur.execute(sql, (v1, v2))` | qmark style `?` |
| `EXECUTE IMMEDIATE sql USING p_id` with `:id` | `cur.execute(sql, {"id": p_id})` | named style `:id`: `sqlite3` and `python-oracledb` both accept it |
| `FETCH c INTO r` | `cur.fetchone()` | Returns a tuple, or `None` when there are no more rows |
| `FETCH c BULK COLLECT INTO t LIMIT 500` | `cur.fetchmany(500)` | Use this for big results |
| `SQL%ROWCOUNT` | `cur.rowcount` | Rows changed by the last `UPDATE`/`DELETE` |
| `FORALL i IN 1..n INSERT ...` | `cur.executemany(sql, rows)` | One round trip, many rows |
| `DBMS_SQL.DESCRIBE_COLUMNS` | `cur.description` | A tuple per column; `[d[0] for d in cur.description]` gives the names |
| `COMMIT;` / `ROLLBACK;` | `conn.commit()` / `conn.rollback()` | Nothing is saved until you commit |
| `EXCEPTION WHEN OTHERS THEN ROLLBACK; RAISE;` | `with conn:` (sqlite3) | Commits on success, rolls back on error, does **not** close |
| `CLOSE c;` / `DISCONNECT` | `cur.close()` / `conn.close()` | `contextlib.closing(conn)` closes for you |

Type this:

```python
import sqlite3
conn = sqlite3.connect(":memory:")                 # a throwaway database
conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")

with conn:                                          # BEGIN ... COMMIT (or ROLLBACK on error)
    conn.executemany("INSERT INTO t (name) VALUES (:name)", [{"name": "asha"}, {"name": "ben"}])

cur = conn.cursor()
cur.execute("SELECT id, name FROM t WHERE name = :n", {"n": "ben"})
print([d[0] for d in cur.description], cur.fetchall())
# ['id', 'name'] [(2, 'ben')]

try:
    with conn:
        conn.execute("INSERT INTO t (name) VALUES ('carl')")
        raise RuntimeError("something failed half-way")
except RuntimeError:
    pass
print(conn.execute("SELECT COUNT(*) FROM t").fetchone())
# (2,)            carl was rolled back
```

---

## 2. Bind variables vs string formatting

You met this in [ch06](../ch06-exceptions-validation-and-safe-sql/README.md). Here is the DBA's view.

```python
evil = "x' OR '1'='1"
conn.execute(f"SELECT * FROM t WHERE name = '{evil}'").fetchall()   # [(1, 'asha'), (2, 'ben')]  injected
conn.execute("SELECT * FROM t WHERE name = :n", {"n": evil}).fetchall()  # []                   safe
```

Why the bind is safe: the database **parses** the statement with a hole in it, then supplies the value. The value is never parsed as SQL. As a DBA you also know the bonus: one shared cursor instead of a hard parse for every literal.

| Pattern | Injectable? | Use it? |
|---|---|---|
| `f"... WHERE id = {x}"` | yes | never |
| `"... WHERE id = " + x` | yes | never |
| `"... WHERE id = '%s'" % x` | yes | never (this is **not** a bind, even though `%s` looks like one) |
| `"... WHERE id = {}".format(x)` | yes | never |
| `cur.execute("... WHERE id = %s", (x,))` | no | only in drivers whose `paramstyle` is `format` (for example psycopg); the driver binds it |
| `cur.execute("... WHERE id = ?", (x,))` | no | yes (`sqlite3`) |
| `cur.execute("... WHERE id = :id", {"id": x})` | no | yes (`sqlite3`, `python-oracledb`) |
| `f"... ORDER BY {SORTS[key]}"` | no, if `SORTS` is a fixed dict | yes, and leave a `# reviewed:` note |
| `"... IN (" + ", ".join("?" * n) + ")"` | no: only `?` marks are joined | yes; the values are still bound |

**Only test systems you own or have written permission to test.** Every attack string in this chapter runs against an in-memory database you made a second ago.

Go deeper: the [SQL injection review-and-fix lab](../../appsec-course/02-secure-code-review-and-asvs/labs/sqli-review-and-fix/README.md) and [injection vulnerabilities](../../appsec-course/12-input-validation-and-injection/02-injection-vulnerabilities.md) in the appsec course.

---

## 3. Run the real library: `python-oracledb`

> **Run the real library.** Nothing in the exercises needs Oracle. When you have a lab database you own, try this. The names below match python-oracledb 2.x; **verify with the docs for your version**.
>
> ```powershell
> python -m pip install oracledb
> ```
>
> **Thin vs Thick mode.** By default python-oracledb runs in *Thin* mode: pure Python, no Oracle Client needed. Calling `oracledb.init_oracle_client()` switches to *Thick* mode, which uses Oracle Instant Client and supports some extra features. Check the feature comparison table in the docs before you choose; external (OS or wallet) authentication has historically needed Thick mode.
>
> ```python
> import os
> import oracledb
>
> # Option 1: wallet / Secure External Password Store, no password in code (Thick mode).
> # The wallet maps the alias "fakepdb_app" to the credentials; protect the wallet files with OS permissions.
> oracledb.init_oracle_client(config_dir=r"C:\oracle\network\admin")
> conn = oracledb.connect(externalauth=True, dsn="fakepdb_app")
>
> # Option 2: the password comes from the environment or a secrets manager, never from source code.
> conn = oracledb.connect(user="app_user", password=os.environ["APP_DB_PASSWORD"], dsn="dbhost.example.com/FAKEPDB")
>
> with conn.cursor() as cur:
>     cur.arraysize = 1000                         # rows per network round trip when fetching
>     cur.execute("SELECT order_id, status FROM orders WHERE customer_id = :cid", cid=42)
>     for order_id, status in cur:                 # streams; never fetchall() a huge table
>         ...
>     cur.executemany("INSERT INTO audit_note (id, text) VALUES (:1, :2)", [(1, "a"), (2, "b")])
> conn.commit()
>
> # Connection pools: what an app server should use instead of one connect() per request.
> pool = oracledb.create_pool(user="app_user", password=os.environ["APP_DB_PASSWORD"],
>                             dsn="dbhost.example.com/FAKEPDB", min=1, max=4, increment=1)
> with pool.acquire() as conn:
>     ...
> ```
>
> Notes: with `with oracledb.connect(...) as conn:` the connection is **closed** at the end of the block (uncommitted work is rolled back), unlike `sqlite3`, where `with conn:` only commits or rolls back. Cloud databases (for example Autonomous Database) use a wallet for mutual TLS; newer versions also support token-based (IAM / Entra ID) authentication. Check what your version and your database support.

---

## 4. Least-privilege application accounts

The rule you already enforce as a DBA, now written for developers:

| Account | What it gets | What it must not have |
|---|---|---|
| Schema owner (`APP_OWNER`) | Owns the tables; used only by deployment pipelines | `DBA`, logins from the app servers. Lock it between releases |
| App runtime user (`APP_USER`) | `CREATE SESSION` + object grants (`SELECT, INSERT, UPDATE` on named tables) through a role such as `APP_RW` | `ANY` privileges, `DROP`, `ALTER`, direct grants to `PUBLIC` |
| Reporting user | `SELECT` on views only, ideally with redaction or a VPD policy | `SELECT ANY TABLE` (it reads `SYS`-owned data too) |
| Humans (DBAs) | Named accounts, `DBA` only for the approved list, strong profile, MFA at the bastion | Shared `SYSTEM` logins |
| Monitoring (`MONITOR_SVC`) | External authentication, `SELECT_CATALOG_ROLE` or a narrow custom role | A password in a config file |

The fake dictionary is built to break these rules in realistic ways. `APP_OWNER` has `DBA`. `RPT_USER` reaches `DBA` through two nested roles. `SCOTT` and `DBSNMP` still use their default passwords. `APP_PROFILE` has no lockout. Your audit tool will find all of it. For the controls themselves, see [Oracle security controls](../../cybersecurity-track/11-database-security/02-oracle-security-controls.md).

---

## 5. Auditing the data dictionary from Python

The queries are the ones you run in SQL*Plus. Python adds three things: **repeatable** checks, **rules** in code, and **evidence** (a report or JSON you can attach to a ticket).

```python
import importlib.util
spec = importlib.util.spec_from_file_location("fake_dictionary", "python-for-security-course/ch15-databases-for-dbas/fake_dictionary.py")
fd = importlib.util.module_from_spec(spec); spec.loader.exec_module(fd)
conn = fd.build()

conn.execute("SELECT USERNAME, ACCOUNT_STATUS FROM DBA_USERS WHERE ACCOUNT_STATUS = :s", {"s": "OPEN"}).fetchmany(3)
# [('SYS', 'OPEN'), ('SYSTEM', 'OPEN'), ('DBSNMP', 'OPEN')]
```

| Audit question | Oracle (real) | Fake dictionary (exercise 3) |
|---|---|---|
| Who has DBA, even through nested roles? | `SELECT ... FROM DBA_ROLE_PRIVS CONNECT BY PRIOR GRANTEE = GRANTED_ROLE START WITH GRANTED_ROLE = 'DBA'` | the same walk with `WITH RECURSIVE` |
| What can `PUBLIC` execute? | `DBA_TAB_PRIVS WHERE GRANTEE = 'PUBLIC' AND PRIVILEGE = 'EXECUTE'` | the same |
| Who has `... ANY ...` privileges? | `DBA_SYS_PRIVS WHERE PRIVILEGE LIKE '% ANY %'` | the same |
| Which accounts still use default passwords? | `DBA_USERS_WITH_DEFPWD` | verifiers compared with a FAKE default list |
| Weak password profiles? | `DBA_PROFILES WHERE RESOURCE_TYPE = 'PASSWORD'` | the same |
| Stale accounts? | `DBA_USERS.LAST_LOGIN` (12c and later) | the same column |

**About the default-password check.** The fake verifiers copy a weakness of old Oracle 10g verifiers: they came from username + password with no random salt. So `SCOTT/TIGER` gave the same verifier in every database, and a list of known verifiers worked. Modern verifiers are salted. On a real database use `DBA_USERS_WITH_DEFPWD` and check which verifier versions are still allowed (`SQLNET.ALLOWED_LOGON_VERSION_SERVER`). Verify with the Oracle docs for your version.

A DBA-to-Python tip: `WITH RECURSIVE` is the ANSI form of `CONNECT BY`. Oracle supports it too (recursive subquery factoring, since 11gR2).

---

## 6. Exporting results safely

Every audit, incident or "can you send me the list?" ends in a CSV. Three rules:

1. **Mask before export.** Ask "does the reader need the value, or only its shape?" Emails become `a***@example.com`, cards keep the last four digits, national IDs are dropped.
2. **Pseudonymise with a key, not a plain hash.** `sha256(customer_ref)` can be reversed by hashing every possible ID. `HMAC-SHA256(key, customer_ref)` cannot without the key (more in [ch17](../ch17-cryptography-done-right/README.md)).
3. **Stop CSV formula injection.** A cell such as `=HYPERLINK(...)` runs when the file is opened in a spreadsheet. Prefix cells that start with `=`, `+`, `-`, `@`, tab or CR with `'`.

```python
import csv
with open("out.csv", "w", newline="", encoding="utf-8") as fh:   # newline="" stops blank lines on Windows
    w = csv.writer(fh)
    w.writerow(["name", "email"])
    w.writerow(["'=HYPERLINK(...)", "a***@example.com"])
```

---

## 7. Scenario: the "temporary" grant and the audit that found it

**Situation.** A reporting team needed data from one view for a quarter-end report. A busy DBA ran `GRANT ANALYTICS_ADMIN TO REPORTING` because "it has the right grants". Nobody noticed that `ANALYTICS_ADMIN` had been granted `DBA` two years before, for a migration. So `RPT_USER` was now effectively a DBA. The reporting app's password sat in a config file on a shared file server.

**What a Python audit shows.** `users_with_role(conn, "DBA")` prints the path `RPT_USER -> REPORTING -> ANALYTICS_ADMIN -> DBA`. A query of only the direct grants (`WHERE GRANTED_ROLE = 'DBA'`) would miss it. That is the whole value of the recursive walk.

**Response.**

1. Contain: revoke `DBA` from `ANALYTICS_ADMIN`, rotate the reporting password, move the account to a wallet.
2. Investigate: check Unified Audit for what `RPT_USER` did since the grant. The [database audit lab](../../cybersecurity-track/11-database-security/lab/audit_analyzer.py) shows the detection rules.
3. Prevent: run the mini-project audit nightly, and fail the change ticket if a new DB-01 finding appears.
4. Govern: feed the findings into the quarterly user access review (UAR). The [GRC UAR lab](../../cybersecurity-track/19-grc-and-audit/lab/uar.py) joins HR data with an Oracle account export, the same data you query here.

---

## 8. Exercises

Run one exercise at a time against your own file:

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch15-databases-for-dbas -k ex03
Remove-Item Env:PYSEC_ANSWERS
```

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_parameterised_crud.py`](exercises/ex01_parameterised_crud.py) | CRUD with `:name` binds, `rowcount`, `lastrowid`, an atomic transfer with `with conn:`, an allowlisted `ORDER BY` | Raise *inside* the `with` block to roll back both updates |
| [`ex02_find_injectable_sql.py`](exercises/ex02_find_injectable_sql.py) | Read Python code with `ast` and flag string-built SQL (f-string, `+`, `%`, `.format`, tainted variables) | `print(ast.dump(ast.parse(src), indent=2))` shows the node types |
| [`ex03_privilege_audit.py`](exercises/ex03_privilege_audit.py) | Audit queries on the fake `DBA_*` tables: nested DBA, `PUBLIC` execute, `ANY` privileges, weak profiles | `WITH RECURSIVE` is `CONNECT BY`; build `IN (?, ?, ?)` from placeholders only |
| [`ex04_mask_pii_export.py`](exercises/ex04_mask_pii_export.py) | Masking policy, keyed pseudonyms, CSV formula injection, CSV/JSON export | `apply_policy` returns a new dict; `csv.DictWriter` with `newline=""` |
| **Mini-project:** [`ex05_audit_report.py`](exercises/ex05_audit_report.py) | An Oracle-style security audit report: six checks, severity order, Markdown and JSON | Copy your ex03 queries in; sort by `(-rank, check_id, subject)` |

### Demo output (real)

```text
== 1. Bind variables: the attack is only a string
find_by_email("x' OR '1'='1") -> []

== 2. String-built SQL in the sample code
  orders_repo.py:7   f-string
  orders_repo.py:12  concatenation
  orders_repo.py:17  percent-format
  orders_repo.py:21  format
  report_job.py:15   variable:sql
  report_job.py:21   variable:query
  safe_repo.py:18    variable:sql

== 3. Audit of the FAKE data dictionary
  summary: {'critical': 4, 'high': 5, 'medium': 4, 'low': 1}
  DB-01 critical APP_OWNER      holds DBA via APP_OWNER -> DBA
  DB-01 critical RPT_USER       holds DBA via RPT_USER -> REPORTING -> ANALYTICS_ADMIN -> DBA
  DB-03 critical DBSNMP         default password in use (status OPEN)
  DB-03 critical SCOTT          default password in use (status OPEN)
  DB-02 high     SYS.UTL_FILE   EXECUTE granted to PUBLIC
  ... 9 more
```

Note `safe_repo.py:18`. It builds only `"?, ?, ?"`, so it is safe, but the scanner cannot know that. A human reviews it and adds `# reviewed: placeholders only`. Our own solutions do exactly that, and a test checks that the scanner finds nothing in `solutions/`.

### Now go read and change a real lab

- [`cybersecurity-track/11-database-security/lab`](../../cybersecurity-track/11-database-security/lab/audit_analyzer.py): detection rules over Unified-Audit-style records. Add a rule that flags `GRANT ... TO PUBLIC`.
- [`cybersecurity-track/19-grc-and-audit/lab`](../../cybersecurity-track/19-grc-and-audit/lab/uar.py): the user access review. Feed it your DB-04 stale accounts as evidence.

---

## 9. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `"... WHERE id = '%s'" % x` because "`%s` is a placeholder" | String formatting, not binding: injectable | Pass the value as the second argument to `execute` |
| Binding a column or table name | `sqlite3.OperationalError` or a constant; people then fall back to f-strings | Map user choices through a fixed dict |
| Forgetting `commit()` | Changes vanish when the connection closes | `with conn:` or an explicit `conn.commit()` |
| Thinking `with conn:` closes a `sqlite3` connection | Open connections and locked files | `contextlib.closing(conn)` or `conn.close()` |
| `fetchall()` on a 50-million-row table | The script eats all the memory | Iterate the cursor or use `fetchmany()`; set `arraysize` in oracledb |
| App connects as the schema owner or with `DBA` | One injection = the whole database | A runtime user with object grants through a role |
| Password in `config.ini` or in the script | Leaks through git, backups, screenshots | Wallet / external auth, environment, or a secrets manager |
| Plain `sha256(id)` as a "pseudonym" | Reversible by hashing every possible ID | HMAC with a key held in a vault |
| Exporting raw rows "just this once" | PII in email and on laptops | Masking policy in the export code itself |
| Only checking direct `DBA` grants | Nested roles hide real DBAs | Recursive role walk |

---

## 10. Interview questions

<details><summary><b>Q1. What is DB-API 2.0 and why does it matter?</b></summary>

PEP 249 is the standard interface Python database drivers follow: `connect`, `cursor`, `execute` with parameters, `fetch*`, `commit`, `rollback`, `description`, `rowcount`. Because `sqlite3`, `python-oracledb`, `psycopg` and others follow it, the same code shape and the same security habits work everywhere. The main difference between drivers is the placeholder style (`paramstyle`: `qmark`, `named`, `format`...).
</details>

<details><summary><b>Q2. A developer says "we escape quotes, so we are safe from SQL injection". Your answer?</b></summary>

Escaping is still building code from data. It breaks with other encodings, numeric contexts (no quotes at all), identifiers, and the next developer who forgets one call. Use bind variables for every value, an allowlist for identifiers, and a least-privilege account so that a mistake cannot become `DROP` or a full dump. Then prove it with a scanner in CI and a test with attack strings.
</details>

<details><summary><b>Q3. How do you keep database passwords out of Python code?</b></summary>

For Oracle: a wallet / Secure External Password Store with external authentication, or token-based cloud authentication where it is supported. Otherwise, read the secret at runtime from a secrets manager (Key Vault, Secrets Manager, Vault) or a protected environment variable injected by the platform. Never in source code, config files in git, or logs. Rotate it, and give it only the grants it needs.
</details>

<details><summary><b>Q4. How do you find every user who effectively has DBA?</b></summary>

Walk the role graph, not just direct grants: `CONNECT BY PRIOR GRANTEE = GRANTED_ROLE START WITH GRANTED_ROLE = 'DBA'` (or recursive `WITH`), then join to `DBA_USERS` to keep only users. Also check powerful system privileges outside roles (`... ANY ...`, `GRANT ANY ROLE`), `SYSDBA` grants in the password file (`V$PWFILE_USERS`), and `PUBLIC`.
</details>

<details><summary><b>Q5. Why is `EXECUTE` on `UTL_FILE` or `UTL_HTTP` granted to `PUBLIC` a finding?</b></summary>

Every account, including a low-privileged app account an attacker took over through SQL injection, could read or write server files through directory objects (`UTL_FILE`), or send data out of the network (`UTL_HTTP`, `UTL_TCP`, `UTL_SMTP`). Benchmarks such as CIS recommend revoking these from `PUBLIC` and granting them to the few accounts that need them, after testing, because some Oracle components depend on them.
</details>

<details><summary><b>Q6. You must send a customer list to a vendor. What do you do in the export code?</b></summary>

Export only the columns the vendor needs. Mask or drop direct identifiers. Use keyed pseudonyms where they must match records later, with the key kept by you. Neutralise spreadsheet formulas. Write UTF-8 with an explicit schema. Log what was exported, by whom and why. Send it over an approved encrypted channel with a data-sharing agreement in place.
</details>

<details><summary><b>Q7. Your scanner flags `"IN (" + ", ".join("?" * n) + ")"`. Is it a false positive?</b></summary>

Yes: only placeholders are joined, and the values are still bound. But a scanner cannot prove that, so the fix is to record the review (`# reviewed: placeholders only`) rather than to weaken the rule. Static tools flag; humans decide; the decision is written down where the next reviewer will see it.
</details>

---

## 11. Checklist

- [ ] I can map `cursor`, `fetchmany`, `rowcount`, `description` and `with conn:` to their PL/SQL equivalents.
- [ ] Every value in my SQL is bound; every identifier comes from an allowlist.
- [ ] I can explain why `'%s' % x` is not a bind variable.
- [ ] `-k ex01` to `-k ex04` pass against my own files, and the mini-project report finds all 14 findings.
- [ ] I can explain the nested-role path to `DBA` and write the `CONNECT BY` version from memory.
- [ ] I know how python-oracledb can connect without a password in code, and I would check the docs for my version before using it.
- [ ] My exports mask PII and stop formula injection.

---

## 12. References

- [PEP 249: Python Database API Specification v2.0](https://peps.python.org/pep-0249/)
- [`sqlite3` documentation](https://docs.python.org/3/library/sqlite3.html), including transaction control
- [python-oracledb documentation](https://python-oracledb.readthedocs.io/) (Thin/Thick modes, pools, wallets, binds, fetch tuning): verify against your installed version
- [Oracle Database Security Guide](https://docs.oracle.com/en/database/oracle/oracle-database/19/dbseg/) (profiles, privileges, `DBA_USERS_WITH_DEFPWD`)
- [CIS Oracle Database benchmarks](https://www.cisecurity.org/benchmark/oracle_database)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection)
- [Python `ast` module](https://docs.python.org/3/library/ast.html)
- In this repo: [database security module](../../cybersecurity-track/11-database-security/README.md), [user access reviews](../../cybersecurity-track/19-grc-and-audit/03-user-access-reviews-and-segregation-of-duties.md)

---

[← Chapter 14: Log parsing and detection scripts](../ch14-log-parsing-and-detection-scripts/README.md) · [Course home](../README.md) · [Chapter 16: Cloud automation and misconfiguration checks →](../ch16-cloud-automation-and-misconfig-checks/README.md)
