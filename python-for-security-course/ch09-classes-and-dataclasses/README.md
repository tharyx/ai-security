# Chapter 09: Classes and Dataclasses

> **Chapter 09** · ~4 hours · Prerequisites: [ch08](../ch08-testing-with-pytest-and-reading-a-lab/README.md)

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Tests** | [`test_pysec_ch09.py`](test_pysec_ch09.py), 25 tests |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch09-classes-and-dataclasses -k ex01` |
| **Demo** | `python python-for-security-course/ch09-classes-and-dataclasses/demo.py` |

---

## In one minute

- A **class** is a blueprint for objects that carry **data** (attributes) and **behaviour** (methods) together. `Finding("TLS_DISABLED", "web-01", Severity.HIGH)` makes one object from the `Finding` blueprint.
- `__init__` fills in a new object. `self` is "this object", like the implicit row in a PL/SQL object type member function.
- A **dataclass** (`@dataclass`) writes `__init__`, `__repr__` and `__eq__` for you from a list of typed fields. Most security tools need "a record with a few fields", so most of your classes will be dataclasses.
- `@dataclass(frozen=True)` makes objects **read-only** after creation. Use it for audit records, findings and anything that must not change behind your back.
- An **enum** (`IntEnum`) gives severities names **and** an order: `Severity.CRITICAL > Severity.HIGH` is `True`, while `"critical" > "high"` (text) is `False`.
- `__repr__` decides what `print`, the debugger, tracebacks and log lines show. A secret-holding class must override it, or the secret leaks.

---

## Why a security engineer cares

Every lab in this repo models security things as objects: a `Finding` in the [threat-model lab](../../01-ai-security-fundamentals/lab/threat_model.py), a frozen `Score` in the [AI vulnerability scoring lab](../../02-llm-security/ai-vuln-scoring-and-disclosure/lab/aivss.py), an `Item` and a `RiskException` register in the [vulnerability-management lab](../../cybersecurity-track/08-vulnerability-management/lab/vm_prioritizer.py), and a `TokenService` plus `AuditLog` in the [agent identity lab](../../05-agent-security/agent-identity/lab/secure_runtime.py). If you can read a class, you can read those labs. If you can write one, you can add a new rule or record type to them.

Classes also carry three security habits that are hard to get any other way:

1. **Immutability for evidence.** A frozen finding or audit entry cannot be edited in place by a buggy (or malicious) piece of code later in the pipeline.
2. **Safe display.** A custom `__repr__` stops secrets reaching logs, tracebacks and crash reports.
3. **Validation in one place.** `__post_init__` rejects a bad IP or an unknown severity at the moment the object is made, so nothing downstream sees bad data.

---

## 1. The idea, compared with what you know

| Oracle / PL/SQL | Python | Note |
|---|---|---|
| `CREATE TYPE finding_t AS OBJECT (rule_id VARCHAR2(50), ...)` | `@dataclass class Finding: rule_id: str ...` | A class is a row type with methods |
| A row in a table | One object (an **instance**) | `f = Finding(...)` |
| Constructor function `finding_t(...)` | `__init__` (dataclass writes it) | Called by `Finding(...)` |
| `MEMBER FUNCTION score RETURN NUMBER` | `def score(self): ...` | `self` = `SELF` |
| `CHECK (severity IN ('LOW','HIGH'))` | `__post_init__` validation, or an `Enum` | Reject bad data at creation |
| Primary key / unique key | A `key` property and a `dict` keyed by it | Used for dedup |
| `ORDER BY severity DESC, rule_id` | `sorted(items, key=lambda f: (-f.severity, f.rule_id))` | |
| Read-only view, or `INSERT`-only audit table | `@dataclass(frozen=True)`, returning a `tuple` copy | |
| `UNDER` (type inheritance) | `class B(A):` | Prefer **composition** (below) |
| Package-private variables in the body | Names starting with `_` (`self._items`) | A convention, not enforced |

---

## 2. Code to type and run

### A plain class

```python
class User:
    def __init__(self, name, email, is_admin=False):
        self.name = name
        self.email = email.lower()
        self.is_admin = is_admin

    def can_delete_logs(self):
        return self.is_admin

u = User("asha", "Asha@Example.com")
u.email                 # 'asha@example.com'
u.can_delete_logs()     # False
print(u)                # <__main__.User object at 0x...>  (not useful)
```

### The same thing as a dataclass

```python
from dataclasses import dataclass, field

@dataclass
class User:
    name: str
    email: str
    is_admin: bool = False
    groups: list[str] = field(default_factory=list)   # never `= []`

    def __post_init__(self):
        self.email = self.email.strip().lower()       # validation / normalising lives here

u = User("asha", "Asha@Example.com")
print(u)        # User(name='asha', email='asha@example.com', is_admin=False, groups=[])
u == User("asha", "asha@example.com")   # True: __eq__ compares the fields
```

The `name: str` parts are **type hints**. Python does not enforce them at run time; editors and tools like `mypy` read them. They are still worth writing: they are the column list of your "table".

### Enums for severity

```python
from enum import IntEnum

class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

Severity.HIGH > Severity.LOW          # True
Severity["HIGH"]                      # <Severity.HIGH: 3>  (lookup by name)
Severity(3)                           # <Severity.HIGH: 3>  (lookup by value)
sorted(["high", "low", "critical"])   # ['critical', 'high', 'low']  text order is wrong
```

### Frozen dataclasses and `replace`

```python
from dataclasses import dataclass, replace

@dataclass(frozen=True)
class AuditEntry:
    seq: int
    actor: str
    action: str

e = AuditEntry(1, "asha", "export_report")
e.action = "nothing"          # dataclasses.FrozenInstanceError
e2 = replace(e, seq=2)        # a NEW object; e is unchanged
```

Frozen objects are also **hashable**, so they can go in a `set` or be `dict` keys.

### A `__repr__` that hides a secret

```python
class RedactedSecret:
    __slots__ = ("_value",)
    def __init__(self, value): self._value = value
    def reveal(self): return self._value
    def __repr__(self): return "RedactedSecret('********')"
    __str__ = __repr__

pw = RedactedSecret("FAKE-password")
print({"db_password": pw})     # {'db_password': RedactedSecret('********')}
```

For a plain `str` field in a dataclass, `field(repr=False)` drops it from the generated repr.

### Composition over inheritance

Inheritance says "B **is an** A". Composition says "B **has** an A". Security code is easier to review when it uses composition:

```python
class Inventory:                     # has assets; is not an asset
    def __init__(self):
        self._by_host = {}
    def add(self, asset):
        self._by_host[asset.hostname] = asset
```

A deep chain like `class SecureAdminUser(AdminUser(User(Base)))` hides where a permission check really happens. Ask "which class decides?" and you may have to read five files. Keep classes small and pass objects in.

---

## 3. The shared-list trap (why `default_factory`)

```python
@dataclass
class Group:
    members: list = []        # ValueError: mutable default ... use default_factory
```

Dataclasses refuse this on purpose. In a plain function or class, a `[]` default is created **once** and shared by every call, so one object's data appears inside another's. In a multi-tenant service that is a data leak between customers. `field(default_factory=list)` makes a new list for every object. Exercise 02 tests it.

---

## 4. Exercises

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_severity_and_findings.py`](exercises/ex01_severity_and_findings.py) | `IntEnum` with a `parse` classmethod; frozen `Finding` with `__post_init__`, a `key` property, `to_dict`; sorting by severity | Frozen classes set fields in `__post_init__` with `object.__setattr__` |
| [`ex02_alert_dedup.py`](exercises/ex02_alert_dedup.py) | Grouping `Alert` objects into `AlertGroup` summaries by `(rule, host)` | A `dict` of key → group, like `GROUP BY` |
| [`ex03_redacted_secret.py`](exercises/ex03_redacted_secret.py) | A secret whose `repr`, `str`, f-string and pickle never reveal the value; constant-time `__eq__` | `hmac.compare_digest`; `__format__` covers f-strings |
| [`ex04_asset_inventory.py`](exercises/ex04_asset_inventory.py) | `Asset` validation with `ipaddress`; an `Inventory` with `__len__`, `__contains__`, lookups | Normalise the same way on write and on read |
| **Mini-project** [`ex05_findings_register.py`](exercises/ex05_findings_register.py) | Add, dedupe, escalate, prioritise, change status with a reason, export JSON, append-only audit log | `dataclasses.replace` and `asdict` |

Run your own work:

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch09-classes-and-dataclasses -k ex03
Remove-Item Env:PYSEC_ANSWERS
```

### Mini-project: a findings register

The register is the core of every vulnerability-management, audit or pentest-report tool. Rules the tests check:

- Same `(rule_id, asset)` (asset case-insensitive) = same finding. A duplicate **adds** occurrences.
- A duplicate with a **higher** severity escalates the stored finding. It never downgrades: a scanner that later reports "LOW" for a known "HIGH" must not quietly lower the risk.
- Accepting a risk or closing a finding needs a **reason**. Auditors will ask for it.
- Every change appends a frozen `AuditEntry`. `audit_log` returns a `tuple` so callers cannot delete history.
- `to_json()` / `from_json()` round-trip, so the register can feed a dashboard or a SIEM.

After it passes, compare it with the real thing: the `ExceptionRegister` in [`vm_prioritizer.py`](../../cybersecurity-track/08-vulnerability-management/lab/vm_prioritizer.py) and the `AuditLog` in [`secure_runtime.py`](../../05-agent-security/agent-identity/lab/secure_runtime.py). Then add one field (for example `due_date`) to your register and to its tests.

---

## 5. Demo output (real)

`python python-for-security-course/ch09-classes-and-dataclasses/demo.py` prints:

```text
== ex01: severity sorts as a number ==
text sort : ['critical', 'high', 'low', 'medium']
enum sort : ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
finding   : Finding(rule_id='TLS_DISABLED', asset='web-01.example.com', severity=<Severity.HIGH: 3>, title='TLS is off', tags=())
edit it   : FrozenInstanceError - cannot assign to field 'severity'

== ex02: 4 raw alerts -> 2 groups ==
  BRUTE_FORCE  vpn-01  x6  first=100 last=160
  NEW_ADMIN    dc-01   x1  first=120 last=120

== ex03: secrets in repr / str / f-string / dataclass ==
  repr   : RedactedSecret('********')
  f-str  : password=********
  account: ServiceAccount(name='svc-backup', db_password=RedactedSecret('********'))
  safe   : {'name': 'svc-backup', 'api_token': '********', 'db_password': '1881efc0'}

== ex04: inventory ==
  who owns 192.0.2.20?  team-dba
  internet-facing prod: ['web-01.example.com']
  duplicate ip        : duplicate ip: 192.0.2.10

== ex05: findings register ==
  CRITICAL DEFAULT_PASSWORD db-01.example.com    x1
  HIGH     TLS_DISABLED     web-01.example.com   x2
  summary: {'CRITICAL': 1, 'HIGH': 1, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
  audit log:
    1 added     TLS_DISABLED     MEDIUM
    2 escalated TLS_DISABLED     MEDIUM->HIGH
    3 added     DEFAULT_PASSWORD CRITICAL
    4 added     DEBUG_ON         LOW
    5 status    DEBUG_ON         open->accepted: dev only, ticket SEC-1
```

Notice the first line: plain text sorts `'low'` before `'medium'`. That bug has shipped in real dashboards.

---

## 6. Scenario: the token in the crash report

A team's alert-forwarder crashed on a malformed event. The error-tracking service captured the traceback **with local variables**, as these tools often do. One local was `settings`, a dataclass holding `splunk_hec_token: str`. The default dataclass repr printed the token into a third-party SaaS, where 40 developers could read it. Nobody "logged the secret"; `repr` did.

The fixes, in the order they help:

1. Wrap secrets in a type like `RedactedSecret` so **every** display path is masked (exercise 03).
2. For plain fields, `field(repr=False)`.
3. Turn off local-variable capture in the error tracker (a config setting; check your tool's docs).
4. Rotate the token. Masking stops the next leak, not the last one.

---

## 7. Run the real library: pydantic

Dataclasses do not check types. Libraries like **pydantic** validate and convert fields from the type hints, and have a `SecretStr` type that masks itself in repr, the same idea as exercise 03. The repo's [threat-model lab](../../01-ai-security-fundamentals/lab/threat_model.py) uses pydantic `BaseModel` classes.

```powershell
python -m pip install pydantic       # check the version your project pins
```

```python
# try_pydantic.py (outside the repo, or in a scratch folder)
from pydantic import BaseModel, SecretStr

class Settings(BaseModel):
    api_url: str
    api_token: SecretStr

s = Settings(api_url="https://intel.example.com", api_token="FAKE-token")
print(s)                              # api_token shows as SecretStr('**********')
print(s.api_token.get_secret_value()) # the deliberate "reveal"
Settings(api_url=123, api_token="x")  # v2: ValidationError (v1 quietly converted 123 to "123")
```

The API changed a lot between pydantic v1 and v2; verify with the docs for your version.

---

## 8. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `tags: list = []` on a dataclass | `ValueError` (dataclass) or a list shared by every object (plain class) | `field(default_factory=list)` |
| Sorting severities as text | `"low"` sorts above `"medium"` | `IntEnum`, or a rank dict |
| A default `__repr__` on a class holding a secret | Secret in logs, tracebacks, debugger | Custom `__repr__`, `field(repr=False)`, `RedactedSecret` |
| `frozen=True` but a `list` field | You cannot reassign the field, but `f.tags.append(...)` still works | Use a `tuple` or `frozenset` for frozen records |
| Comparing secrets with `==` on `str` | Time taken can leak how much matched | `hmac.compare_digest` |
| Normalising on write but not on read | `inv.get("WEB-01")` misses `web-01` | Same normaliser in both paths |
| Deep inheritance for permissions | Nobody can tell which class makes the decision | Composition; one small checker object |
| Forgetting `self` in a method | `TypeError: takes 0 positional arguments but 1 was given` | `def method(self, ...)` |

---

## 9. Interview questions

<details><summary><b>Q1. When would you use a dataclass instead of a dict?</b></summary>

When the record has a known set of fields. A dataclass gives a fixed field list (typos like `f.sevrity` fail loudly instead of silently creating a new key), a readable repr, equality, validation in `__post_init__`, and editor completion. A dict is fine for free-form data such as raw JSON from an API; convert it to a dataclass at the boundary after validating it.
</details>

<details><summary><b>Q2. Why make audit records immutable, and is <code>frozen=True</code> enough?</b></summary>

Evidence must not change after the fact, either by a bug or on purpose. `frozen=True` stops attribute assignment inside the process, which catches mistakes. It is not a security boundary: `object.__setattr__` can still change a frozen object, and anyone with access to the storage can edit the file or table. Real tamper evidence needs append-only storage, hash chaining or signing, and separation of duties (the [GRC and audit lab](../../cybersecurity-track/19-grc-and-audit/lab/) shows the controls side).
</details>

<details><summary><b>Q3. How can a secret leak through <code>__repr__</code>?</b></summary>

`repr` is used by the debugger, by tracebacks that capture locals, by `print(obj)`, by containers (`print([obj])` calls repr on each item), and by many logging calls like `log.info("cfg=%r", cfg)`. A dataclass's default repr lists every field. The fix is a type whose repr is masked, plus `field(repr=False)`, plus reviews that grep for `.reveal()`.
</details>

<details><summary><b>Q4. Why <code>IntEnum</code> for severity rather than strings?</b></summary>

Strings have the wrong order and allow typos (`"Hgih"`). An enum has a closed set of values, a real order for sorting and thresholds (`if f.severity >= Severity.HIGH: page_oncall()`), and a name for display and JSON. Parse text into the enum once, at the edge.
</details>

<details><summary><b>Q5. Composition or inheritance for an "admin user"?</b></summary>

Composition: a `User` with a set of roles or permissions, checked by one policy function. Inheritance (`AdminUser(User)`) multiplies classes for every combination of roles and spreads the authorisation logic across a class tree. Reviewers and auditors need one place that answers "can this user do this?".
</details>

<details><summary><b>Q6. Why should deduplication never downgrade severity?</b></summary>

Two sources can disagree, and the lower rating may come from a scanner that saw less (for example an unauthenticated scan). Silently lowering a known HIGH hides risk. Keep the highest rating, record the disagreement, and require a human decision with a reason to lower it.
</details>

---

## 10. Checklist

- [ ] All 25 tests pass against my own `exercises/` files.
- [ ] I can explain what `@dataclass` generates and what `frozen=True` does and does not protect.
- [ ] I can say why `field(default_factory=list)` exists.
- [ ] I can make a secret-holding class that is safe to print.
- [ ] I opened [`vm_prioritizer.py`](../../cybersecurity-track/08-vulnerability-management/lab/vm_prioritizer.py) and [`aivss.py`](../../02-llm-security/ai-vuln-scoring-and-disclosure/lab/aivss.py) and found each dataclass and what it models.
- [ ] I added one field to my findings register, with a test.

## References

- Python tutorial, Classes: https://docs.python.org/3/tutorial/classes.html
- `dataclasses` module: https://docs.python.org/3/library/dataclasses.html
- `enum` module and HOWTO: https://docs.python.org/3/howto/enum.html
- `hmac.compare_digest`: https://docs.python.org/3/library/hmac.html#hmac.compare_digest
- OWASP Logging Cheat Sheet (data to exclude from logs): https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- CIS Critical Security Controls, Control 1 (inventory of enterprise assets; verify numbering for your version): https://www.cisecurity.org/controls
- pydantic docs (verify for your version): https://docs.pydantic.dev/

---

← [Chapter 08: Testing with pytest and reading a lab](../ch08-testing-with-pytest-and-reading-a-lab/README.md) · [Course home](../README.md) · [Chapter 10: CLI tools, logging and config](../ch10-cli-tools-logging-and-config/README.md) →
