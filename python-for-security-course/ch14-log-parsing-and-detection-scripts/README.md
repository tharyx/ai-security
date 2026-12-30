# Chapter 14: Log Parsing and Detection Scripts

> **Chapter 14** · ~6 hours · Prerequisites: [ch05](../ch05-files-json-and-csv/README.md), [ch07](../ch07-regex-hashing-and-secrets/README.md), [ch09](../ch09-classes-and-dataclasses/README.md), [ch12](../ch12-networking-and-sockets/README.md)

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Data** (all FAKE) | [`auth.log`](data/auth.log), [`access.log`](data/access.log), [`windows_events.jsonl`](data/windows_events.jsonl), [`cloudtrail.json`](data/cloudtrail.json), [`oracle_audit.csv`](data/oracle_audit.csv), [`logins.jsonl`](data/logins.jsonl), [`ground_truth.json`](data/ground_truth.json) |
| **Tests** | [`test_pysec_ch14.py`](test_pysec_ch14.py), 27 test functions (36 cases with parameters) |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts -k ex01` |
| **Demo** | `python python-for-security-course/ch14-log-parsing-and-detection-scripts/demo.py` |

---

## In one minute

- **Read logs line by line.** `for line in open(path)` holds one line in memory; `open(path).read()` on a 10 GB file holds 10 GB. Wrap parsing in **generators** (`yield`) so a pipeline of steps still reads one line at a time.
- **Parse into one shape.** Every source (syslog, web access log, Windows event JSON, CloudTrail JSON, Oracle audit CSV) becomes a dict with the same keys: `ts`, `user`, `src`, `action`, `outcome`, ... That is what a SIEM calls **normalisation**.
- **Count** with `collections.Counter` and **group** with `defaultdict(list)`.
- **Time is the hard part.** Make every timestamp **timezone-aware** and convert to **UTC** before you compare. Refuse naive timestamps. Syslog has no year and no timezone: you must supply both.
- A **detection** is "filter, group, count in a time window, compare with a threshold". Write the rule as **data** (a dict) and one engine can run it, test it, and export it as Sigma, KQL or SPL.
- **Test detections like code**, with labelled data: **precision** = how many alerts were real, **recall** = how many real attacks you caught.

---

## Why a security engineer cares

A SOC lives on detections, and most detections are small programs over logs. Even when the SIEM runs them, someone has to:

- prototype the logic on a sample before writing KQL or SPL,
- parse a log format the SIEM does not know yet (an Oracle audit export, an app's own JSON),
- find out why a rule fires 400 times a day (precision) or why it missed last week's incident (recall),
- answer the auditor's question "how do you know this rule works?" with a test.

This chapter is the Python behind [detection engineering](../../cybersecurity-track/06-siem-sentinel-splunk/02-detection-engineering.md) and the [mini SIEM lab](../../cybersecurity-track/06-siem-sentinel-splunk/lab/minisiem.py). When you finish it you should be able to read every rule in the [detection-signals lab](../../cheat-sheets/labs/detection-signals/detectors.py) and add one.

---

## 1. The idea, compared with what you know

| Shell / SQL you know | Python | Note |
|---|---|---|
| `grep "Failed password" auth.log` | `for line in fh: if "Failed password" in line:` | Same streaming idea |
| `zcat auth.log.2.gz \| grep ...` | `gzip.open(path, "rt")` | Exercise 1 `open_log` |
| `awk '{print $11}' \| sort \| uniq -c \| sort -rn` | `Counter(...).most_common()` | |
| `SELECT ip, COUNT(*) ... GROUP BY ip` | `Counter(e.src_ip for e in events)` | |
| `GROUP BY ip HAVING COUNT(*) >= 10` | `[ip for ip, n in c.items() if n >= 10]` | A threshold rule |
| `COUNT(DISTINCT user)` | `len({e.user for e in group})` | A spray rule |
| `CAST(ts AS TIMESTAMP WITH TIME ZONE)`, `SYS_EXTRACT_UTC` | `dt.astimezone(timezone.utc)` | |
| Analytic window `COUNT(*) OVER (ORDER BY ts RANGE INTERVAL '5' MINUTE PRECEDING)` | a `deque` sliding window | Exercise 2 |
| `tail -f` | a generator that yields new lines | Real collectors also handle rotation |

---

## 2. Code to type and run

### 2.1 Generators: big logs in small memory

```python
def read_lines(path):
    with open(path, encoding="utf-8", errors="replace") as fh:   # bad bytes never stop the job
        for line in fh:
            yield line.rstrip("\r\n")

def only_sshd(lines):
    for line in lines:
        if " sshd[" in line:
            yield line

pipeline = only_sshd(read_lines("python-for-security-course/ch14-log-parsing-and-detection-scripts/data/auth.log"))
import itertools
list(itertools.islice(pipeline, 2))       # the first 2 sshd lines; the rest is never read
```

Nothing is read until someone asks for the next item. A three-step pipeline over a 10 GB file still holds only a few lines plus your counters. A generator can only be used **once**: if you need two passes, read the file twice or keep the small parsed results in a list.

### 2.2 Parsing syslog and auth.log

```text
Dec  1 10:05:00 db-01 sshd[1300]: Failed password for oracle from 203.0.113.50 port 52300 ssh2
```

```python
import re
SSHD = re.compile(r"(?P<res>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) "
                  r"from (?P<ip>\S+) port (?P<port>\d+)")
SSHD.search(line).groupdict()
# {'res': 'Failed', 'method': 'password', 'user': 'oracle', 'ip': '203.0.113.50', 'port': '52300'}
```

The timestamp `Dec  1 10:05:00` has **no year** and **no timezone**. Your parser must take them as parameters (exercise 1 `parse_auth_line(line, year=2026, tz=timezone.utc)`). Watch for the new-year rollover: a log that runs from `Dec 31` to `Jan 1` needs the year to go up by one. Modern systems can log RFC 5424 / ISO timestamps instead (rsyslog and journald options; verify for your distribution), which removes the guesswork.

### 2.3 Web access logs

```text
198.51.100.7 - - [01/Dec/2026:15:35:00 +0530] "GET /.env HTTP/1.1" 404 0 "-" "FAKE-scanner/1.0"
```

Do not parse the month with `strptime("%b")`: it depends on the machine's **locale**, so `Dec` fails on a German or French server. Map month names yourself (exercise 3). The `+0530` offset is part of the time: convert to UTC before you compare with other sources.

### 2.4 Windows event JSON, CloudTrail JSON and CSV

```python
import json, csv
from pathlib import PureWindowsPath

# Windows events exported as JSON lines (one object per line)
for line in open(".../windows_events.jsonl", encoding="utf-8"):
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        continue                              # one broken line must not stop the job
    if rec["EventID"] == 4688:                # process creation
        PureWindowsPath(rec["NewProcessName"]).name.lower()    # 'rclone.exe', even on Linux

# CloudTrail: one JSON document with a "Records" list. Nested fields may be missing or null.
trail = json.loads(open(".../cloudtrail.json", encoding="utf-8").read())
for r in trail["Records"]:
    user = r.get("userIdentity", {}).get("userName") or r.get("userIdentity", {}).get("arn", "")
    failed = bool(r.get("errorCode")) or (r.get("responseElements") or {}).get("ConsoleLogin") == "Failure"

# CSV exports (SIEM exports, Oracle audit): DictReader gives a dict per row, keyed by the header
with open(".../oracle_audit.csv", encoding="utf-8", newline="") as fh:
    for row in csv.DictReader(fh):
        row["RETURN_CODE"]                    # '1017' = ORA-01017, invalid username/password
```

`json.load` reads the whole document: fine for this small file. Real CloudTrail arrives as many small gzipped files, one per few minutes, so you loop over files rather than over one giant one.

### 2.5 Counter and defaultdict

```python
from collections import Counter, defaultdict
c = Counter(["203.0.113.50"] * 12 + ["198.51.100.23"] * 8)
c.most_common(1)                   # [('203.0.113.50', 12)]

by_ip = defaultdict(list)          # no KeyError on first use
for e in events:
    by_ip[e.src_ip].append(e)
```

### 2.6 Time windows and time zones

```python
from datetime import datetime, timedelta, timezone

utc_now = datetime.now(timezone.utc)                       # aware. Not datetime.utcnow() (naive, deprecated in 3.12)
a = datetime.fromisoformat("2026-12-01T06:00:00+05:30")    # Hyderabad
b = datetime.fromisoformat("2026-12-01T10:00:00+00:00")    # London
(b - a)                                                    # 9:30:00   aware maths is correct
(b.replace(tzinfo=None) - a.replace(tzinfo=None))          # 4:00:00   naive maths is WRONG
a.astimezone(timezone.utc)                                 # 2026-12-01 00:30:00+00:00
datetime(2026, 12, 1) < b                                  # TypeError: can't compare offset-naive and offset-aware
```

That `TypeError` is your friend: it stops a naive timestamp from sneaking in. Named zones (`zoneinfo.ZoneInfo("Asia/Kolkata")`) handle daylight-saving rules; on Windows they need the `tzdata` package (`pip install tzdata`; verify for your Python version). Fixed offsets, as in these logs, need nothing extra.

A **sliding window** (exercise 2) asks "were there 10 failures in **any** 5-minute span?":

```python
from collections import deque
win = deque()
for e in sorted_failures:
    win.append(e)
    while e.ts - win[0].ts > timedelta(minutes=5):
        win.popleft()
    if len(win) >= 10:
        print("brute force", e.src_ip)
        break
```

KQL `bin(TimeGenerated, 5m)` and SPL `bin _time span=5m` make **tumbling** windows (10:00-10:05, 10:05-10:10). A burst from 10:03 to 10:07 is split across two bins and can stay under the threshold in both. Know which one your SIEM rule uses (interview question 3).

---

## 3. Writing detections in Python

| Detection | Logic | Exercise |
|---|---|---|
| Brute force | failures for **one** (source, user) ≥ 10 in 5 minutes | ex02, ex05 `AUTH-BRUTE-001` |
| Password spray | failures from **one** source against ≥ 5 **distinct** users in 10 minutes, few tries per user | ex02, ex05 `AUTH-SPRAY-001` |
| Success after failures | a success from a source that just failed many times | ex02 |
| Impossible travel | consecutive logins of a user, distance / time > 900 km/h | ex04 |
| Rare process | a process name seen once across the fleet | ex05 `EDR-RARE-001` |
| Single high-risk event | `StopLogging`, `GRANT DBA` | ex05 `CLOUD-TAMPER-001`, `DB-PRIV-001` |

### Rules as data

```python
{"id": "AUTH-SPRAY-001", "title": "Password spray: one source fails against many accounts",
 "type": "threshold", "severity": "high", "attack": "T1110.003",
 "where": {"action": "logon", "outcome": "failure"},
 "group_by": ["src"], "distinct": "user", "window_minutes": 10, "threshold": 5}
```

One engine runs every rule of the same type. The rule is reviewable by someone who does not read Python, it can live in version control, and it can be **exported**:

```text
Events
| where action == "logon" and outcome == "failure"
| summarize n = dcount(user) by src, bin(ts, 10m)
| where n >= 5
```

```text
index=security action="logon" outcome="failure" | bin _time span=10m | stats dc(user) AS n BY _time src | where n >= 5
```

These run over a **normalised** table with this course's field names. In Sentinel the time column is usually `TimeGenerated` and field names depend on the table (`SigninLogs`, `SecurityEvent`, ASIM parsers); in Splunk they depend on the add-on and the CIM data model. Verify against your SIEM's schema and version. The [KQL/SPL cheat sheet](../../cybersecurity-track/06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md) has the real-table versions, and the lab's [query exercises](../../cybersecurity-track/06-siem-sentinel-splunk/lab/queries/exercises.md) let you practise them.

Real **Sigma** is YAML with `logsource`, `detection` (selections plus a `condition`) and metadata. Counting across events is done with separate **correlation rules** in current Sigma versions; the older `| count() by` syntax in a condition is deprecated. `to_sigma` returns a Sigma-like dict for teaching; compare it with the repo's [Sigma-like YAML rules](../../cybersecurity-track/06-siem-sentinel-splunk/lab/rules/password_spray.yml) and check the Sigma specification before you share a rule.

---

## 4. Testing detections with labelled data

`data/ground_truth.json` lists the (rule, entity) pairs that are real attacks. The engine's result:

| | Real attack | Not an attack |
|---|---|---|
| **Alert** | 7 true positives | 1 false positive (`msiexec.exe`, a patch install) |
| **No alert** | 1 false negative (slow brute force on `svc_backup`: 9 tries over 40 minutes) | everything else |

- **Precision** = TP / (TP + FP) = 7 / 8 = 0.875: one in eight alerts wastes an analyst's time.
- **Recall** = TP / (TP + FN) = 7 / 8 = 0.875: one attack in eight got through.

A test (`test_ex05_tuning_trades_precision_for_recall`) widens the brute-force window to 60 minutes and lowers the threshold to 9: recall becomes 1.0. In real data that change would also catch noisy service accounts, so precision drops. **Tuning is choosing the trade-off on purpose, with numbers**, and the labelled set is a regression test: rerun it after every rule change. The [AI-generated detection lab](../../cybersecurity-track/15-ai-for-security-operations/lab/detection_gen.py) applies exactly this gate to rules written by an LLM, and [ML anomaly evaluation](../../cybersecurity-track/15-ai-for-security-operations/lab/anomaly_eval.py) does it for models.

---

## 5. DBA angle: parsing Oracle audit trail exports

> Hedged: column names and types differ between Oracle versions. Verify with the docs for your version.

The mini-project's `oracle_audit.csv` follows columns of the `UNIFIED_AUDIT_TRAIL` view: `EVENT_TIMESTAMP`, `DBUSERNAME`, `USERHOST`, `CLIENT_PROGRAM_NAME`, `ACTION_NAME`, `RETURN_CODE`, `OBJECT_SCHEMA`, `OBJECT_NAME`, `SQL_TEXT`.

Make the export easy to parse **at the source**:

```sql
-- export timestamps in UTC with an explicit offset (newer releases also have EVENT_TIMESTAMP_UTC)
SELECT TO_CHAR(SYS_EXTRACT_UTC(CAST(event_timestamp AS TIMESTAMP WITH TIME ZONE)),
               'YYYY-MM-DD"T"HH24:MI:SS.FF3') || '+00:00' AS event_timestamp,
       dbusername, userhost, client_program_name, action_name, return_code,
       object_schema, object_name, sql_text
FROM   unified_audit_trail
WHERE  event_timestamp > SYSTIMESTAMP - INTERVAL '1' DAY;
```

Things a DBA knows that a generic parser does not:

| Signal | Why it matters |
|---|---|
| `RETURN_CODE = 1017` on `LOGON` | ORA-01017 invalid username/password; many on `SYS`/`SYSTEM` = `DB-BRUTE-001` |
| `RETURN_CODE = 28000` | ORA-28000 account locked: someone kept trying |
| `ACTION_NAME = 'GRANT'` and object `DBA` or `... ANY ...` privileges | privilege escalation, `DB-PRIV-001` |
| `NOAUDIT`, `ALTER/DROP AUDIT POLICY`, `DBMS_AUDIT_MGMT` cleanups | audit tampering |
| `SQL_TEXT` | can contain literals (even passwords in `ALTER USER ... IDENTIFIED BY`): treat the export as sensitive and redact before sharing |
| `CLIENT_PROGRAM_NAME` new for a user | a script or tool that has never connected before |

The [database security lab](../../cybersecurity-track/11-database-security/lab/audit_analyzer.py) implements five Oracle rules over records like these; read it next to [activity monitoring and SIEM](../../cybersecurity-track/11-database-security/03-activity-monitoring-and-siem.md).

---

## 6. Scenario: "we already have a brute-force rule"

Monday morning: an account `svc_backup` on a backup server was used to copy the database dumps to an unknown host on Saturday. The SIEM has a brute-force rule. Why no alert?

Run the mini-project and look at the false negative: the attacker tried 9 passwords, **5 minutes apart**, from `192.0.2.77`. The rule wants 10 in 5 minutes, so it never fired. Low-and-slow guessing is designed to stay under fixed thresholds.

What you would do, in the order a SOC would do it:

1. Confirm in the raw logs (exercise 1 parser, `failed_by_user`): 9 failures, then the success.
2. Add the case to the labelled set (`ground_truth.json`) so the miss becomes a failing test.
3. Add a second, slower rule (for example ≥ 8 failures in 60 minutes for service accounts that should **never** type a password), and use `success_after_failures` with a longer window.
4. Rerun the scoring. Check the new rule against a week of normal data for false positives before it pages anyone.
5. The real fix is not only detection: service accounts should use keys or managed identities, not passwords, and be blocked from interactive SSH.

---

## 7. Exercises

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_auth_log_parser.py`](exercises/ex01_auth_log_parser.py): `open_log`, `parse_syslog_ts`, `parse_auth_line`, `iter_auth_events`, `failed_by_ip`, `failed_by_user` | generators, gzip, regex, explicit year and timezone | A test feeds an **endless** iterator: if you call `list()` inside, it hangs |
| [`ex02_spray_vs_bruteforce.py`](exercises/ex02_spray_vs_bruteforce.py): `detect_bruteforce`, `detect_spray`, `success_after_failures`, `classify_attacks` | sliding windows with `deque`, `Counter` of distinct users | Spray = many users **and** few tries each |
| [`ex03_access_log_stats.py`](exercises/ex03_access_log_stats.py): `parse_access_ts`, `parse_access_line`, `top_talkers`, `status_ratios`, `suspicious_clients`, `error_paths` | combined log format, locale-safe dates, ratios | `status // 100` gives 4 or 5 |
| [`ex04_impossible_travel.py`](exercises/ex04_impossible_travel.py): `parse_ts`, `haversine_km`, `load_logins`, `impossible_travel` | aware datetimes, sorting in UTC, great-circle distance | Sort by `rec["utc"]`, never by the timestamp string |
| **Mini-project** [`ex05_detection_engine.py`](exercises/ex05_detection_engine.py) | loaders for 3 formats, a rule engine, scoring, KQL export | `to_spl` is given: copy its shape for `to_kql` |

### The mini-project: a mini detection engine

Given: six rules (`RULES`), the normalised `event()` shape, the Linux loader, `_alert()`, `to_sigma()` and `to_spl()`. You write:

1. `load_windows`, `load_cloudtrail`, `load_oracle_audit`: three formats into one schema.
2. `matches`: equality, or "one of" for a list.
3. `run_threshold` (sliding window, with optional `distinct`) and `run_rare`.
4. `run_rules`, which refuses an unknown rule type instead of silently skipping it.
5. `score` against `ground_truth.json`, and `to_kql`.

Success looks like the demo below: 8 alerts, precision 0.875, recall 0.875, with the false positive and the miss named.

---

## 8. Demo output (real)

`python python-for-security-course/ch14-log-parsing-and-detection-scripts/demo.py`:

```text
== 1. auth.log, parsed lazily
  37 lines -> 33 sshd auth events
  failed by ip: [('203.0.113.50', 12), ('192.0.2.77', 9), ('198.51.100.23', 8)]
== 2. Brute force vs spray (sliding windows)
   {'type': 'brute-force', 'src_ip': '203.0.113.50', 'user': 'oracle', 'count': 10, 'first': '10:05:00', 'last': '10:07:15'}
   {'type': 'password-spray', 'src_ip': '198.51.100.23', 'users': ['alice', 'bob', 'carol', 'dave', 'erin'], 'count': 5, 'first': '10:20:00', 'last': '10:21:20'}
   {'type': 'success-after-failures', 'src_ip': '198.51.100.23', 'user': 'heidi', 'failures': 8, 'at': '10:23:00'}
== 3. Access log
  top talkers: [('198.51.100.7', 30), ('203.0.113.10', 20), ('203.0.113.11', 8)]
  198.51.100.7    {'requests': 30, '4xx': 0.933, '5xx': 0.0}
  203.0.113.10    {'requests': 20, '4xx': 0.0, '5xx': 0.0}
  203.0.113.11    {'requests': 8, '4xx': 0.0, '5xx': 0.375}
  suspicious (4xx > 50%): ['198.51.100.7']
  error paths: [('/api/report', 0.375)]
== 4. Impossible travel (UTC-aware)
   {'user': 'dave', 'from': 'London', 'to': 'New York', 'km': 5570, 'hours': 5.5, 'kmh': 1012}
   {'user': 'erin', 'from': 'Sydney', 'to': 'Frankfurt', 'km': 16482, 'hours': 1.0, 'kmh': 16482}
  carol Hyderabad 06:00+05:30 -> London 10:00Z: naive gap 4.0 h, real gap 9.5 h, no alert
== 5. Mini-project: detection engine
  97 normalised events from 4 sources, 6 rules
  2026-12-01 10:05Z  high     AUTH-BRUTE-001   203.0.113.50|oracle          count=10
  2026-12-01 10:15Z  high     DB-BRUTE-001     db-jump-02|SYS               count=5
  2026-12-01 10:20Z  high     AUTH-SPRAY-001   198.51.100.23                count=5
  2026-12-01 10:41Z  medium   EDR-RARE-001     msiexec.exe                  count=1
  2026-12-01 10:44Z  medium   EDR-RARE-001     rclone.exe                   count=1
  2026-12-01 10:50Z  high     AUTH-BRUTE-001   203.0.113.99|administrator   count=10
  2026-12-01 11:01Z  critical CLOUD-TAMPER-001 temp-contractor              count=1
  2026-12-01 23:40Z  high     DB-PRIV-001      APP_ADMIN                    count=1
  precision=0.875 recall=0.875
  false positive: ['EDR-RARE-001:msiexec.exe']
  missed:         ['AUTH-BRUTE-001:192.0.2.77|svc_backup']
  -- AUTH-SPRAY-001 as KQL:
    Events
    | where action == "logon" and outcome == "failure"
    | summarize n = dcount(user) by src, bin(ts, 10m)
    | where n >= 5
  -- as SPL:
    index=security action="logon" outcome="failure" | bin _time span=10m | stats dc(user) AS n BY _time src | where n >= 5
  -- as a Sigma-like condition: selection | count(user) by src >= 5
```bash
# the classic one-liner your exercise 1 replaces: failed SSH logins per IP
grep "Failed password" /var/log/auth.log | grep -oE "from [0-9.]+" | sort | uniq -c | sort -rn | head
```

---

## 10. Now go read and modify these labs

| Lab | What to look for | Try this change |
|---|---|---|
| [Mini SIEM](../../cybersecurity-track/06-siem-sentinel-splunk/lab/minisiem.py) and its [rules](../../cybersecurity-track/06-siem-sentinel-splunk/lab/rules/brute_force.yml) | the same ingest → normalise → detect → alert pipeline with YAML rules | Add an "Oracle failed SYS logons" source and rule, borrowing your `load_oracle_audit` |
| [Detection signals](../../cheat-sheets/labs/detection-signals/detectors.py) (see its [README](../../cheat-sheets/labs/detection-signals/README.md)) | one detector per attack from the [attacks and detection signals cheat sheet](../../cheat-sheets/03-attacks-and-detection-signals.md) | Pick a rule and write its KQL with your `to_kql` |
| [AI-generated detections](../../cybersecurity-track/15-ai-for-security-operations/lab/detection_gen.py) | precision/recall gate and KQL/SPL conversion for LLM-written rules ([lesson](../../cybersecurity-track/15-ai-for-security-operations/04-detection-engineering-with-ai.md)) | Feed it one of your rules and see whether it passes |
| [Oracle audit analyzer](../../cybersecurity-track/11-database-security/lab/audit_analyzer.py) | Oracle-specific rules: grants outside the change window, mass SELECT, audit tampering | Add a `ORA-28000` (locked account) rule |
| [Windows + Linux log analyzer](../../cybersecurity-track/01-it-fundamentals/lab/log_analyzer.py) | failed-login bursts, new services, encoded PowerShell | Make it read a `.gz` file with your `open_log` |
| [CloudTrail detector](../../cybersecurity-track/10-cloud-security/lab/cloudtrail_detector.py) | cloud-specific detections over CloudTrail records | Compare its record handling with your `load_cloudtrail` |

---

## 11. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `open(path).read().splitlines()` on a big log | Out of memory on the real file | Iterate the file; generators |
| `list(generator)` in the middle of a pipeline | Same, and endless sources hang | Keep it lazy; collect only small results |
| Naive timestamps | Wrong order and wrong gaps across sources and offsets | Aware datetimes, UTC everywhere, refuse naive |
| `strptime("%b")` | Works on your laptop, fails on a server with another locale | Map month names yourself |
| Forgetting the syslog year | Every event lands in 1900 or the wrong year | Pass the year; handle Dec→Jan |
| Sorting timestamps as strings | `08:30Z` sorts before `09:00+05:30`, which is really 03:30Z | Sort parsed UTC datetimes |
| Counting per IP only | A spray (1 try per user) hides under a per-user threshold, a brute force under a per-IP distinct count | Separate rules for each pattern |
| One bad line crashes the parser | The job stops at 03:00 and you lose a night of detection | `None` for junk, `errors="replace"`, catch `JSONDecodeError` |
| No labelled test data | Nobody knows whether a rule works | Ground truth, precision and recall in CI |
| Printing whole raw events in alerts | Passwords in `SQL_TEXT` or tokens in URLs end up in tickets | Limit and redact evidence |

---

## 12. Interview questions

<details><summary><b>Q1. How do you tell a password spray from a brute-force attack in logs?</b></summary>

Brute force: one source, one (or few) accounts, many attempts in a short time, often hitting account lockout. Spray: one source (or a few), many accounts, one or two attempts each, slow enough to avoid lockout, often with a common password. So brute force is "count per (source, user)" and spray is "count of distinct users per source with a low per-user count". Both get much worse if a success follows the failures, so alert on success-after-failures with higher severity.
</details>

<details><summary><b>Q2. Why must a detection compare timestamps in UTC?</b></summary>

Sources log in different zones and formats (syslog in server local time without a year, web logs with an offset, cloud logs in UTC). Comparing local wall-clock times gives wrong ordering and wrong gaps: the impossible-travel example sees 4 hours where 9.5 really passed. Convert everything to aware UTC at ingest, keep the original string as evidence, and reject or flag naive timestamps.
</details>

<details><summary><b>Q3. What is the difference between a sliding and a tumbling window, and why does it matter?</b></summary>

A tumbling window cuts time into fixed buckets (10:00-10:05, 10:05-10:10); a sliding window considers every span of that length. A burst that crosses a bucket boundary can stay under the threshold in each bucket, so a tumbling-window rule can miss it. Mitigate with overlapping (hopping) windows, a smaller bin plus a sum over neighbouring bins, or the SIEM's sliding-window or correlation features.
</details>

<details><summary><b>Q4. Explain precision and recall for a detection rule. Which matters more?</b></summary>

Precision: of the alerts raised, what fraction were real. Recall: of the real attacks, what fraction raised an alert. Low precision burns analyst time and trains people to ignore the rule; low recall means attacks get through. Which matters more depends on the rule: a page-at-night rule needs high precision; a rule feeding a hunting dashboard can trade precision for recall. Measure both on labelled data and track them over time.
</details>

<details><summary><b>Q5. How would you parse a 50 GB log file in Python?</b></summary>

Stream it: iterate the file object line by line (or in fixed-size chunks for binary formats), use generators for each stage, keep only aggregates or the small matching subset in memory, compile regexes once, skip lines cheaply with a substring check before the regex, and use `gzip.open` for compressed files. Parallelise across files (one process per file), not by reading one file into memory. For repeated analysis, load it once into a columnar store or the SIEM.
</details>

<details><summary><b>Q6. What makes "rare process" detections noisy, and how do you tune them?</b></summary>

New software, updates and installers are rare by definition (the `msiexec.exe` false positive). Tune with a longer baseline period, counting rarity per host group rather than globally, allowlisting signed binaries from known publishers and known paths, and adding context: rare **and** from a user-writable path (`AppData\Local\Temp`) **and** with a suspicious parent (PowerShell) is much stronger than rare alone.
</details>

<details><summary><b>Q7. Why write detection rules as data instead of code?</b></summary>

Data rules can be reviewed by non-programmers, diffed in version control, validated against a schema, tested by one engine, converted to several SIEM languages, and shared (Sigma). Code is still needed for the engine and for logic that does not fit the rule language. Either way, every rule needs an owner, a test with labelled data, an ATT&CK mapping, and a runbook for the analyst who receives the alert.
</details>

---

## 13. Checklist

- [ ] All ch14 tests pass against my own `exercises/` files.
- [ ] I can explain why a generator lets me parse a 10 GB log, and I did not call `list()` on the endless iterator.
- [ ] Every timestamp in my code is aware and compared in UTC; I can show the carol example.
- [ ] I can write brute-force and spray logic in Python, KQL and SPL, and explain the sliding/tumbling difference.
- [ ] I computed precision and recall for the engine and can name the false positive and the miss.
- [ ] I know how to export an Oracle audit trail with UTC timestamps for parsing.

## References

- Python docs: `collections` (Counter, defaultdict, deque), `datetime` (aware and naive objects), `zoneinfo`, `gzip`, `csv`, `json`: https://docs.python.org/3/library/datetime.html#aware-and-naive-objects · https://docs.python.org/3/library/collections.html
- Python HOWTO, functional programming (generators and itertools): https://docs.python.org/3/howto/functional.html
- Sigma specification and pySigma (verify for your version): https://sigmahq.io/ · https://github.com/SigmaHQ/sigma-specification
- MITRE ATT&CK T1110 Brute Force (.001 guessing, .003 spraying): https://attack.mitre.org/techniques/T1110/ (verify IDs; techniques change between versions)
- MITRE ATT&CK T1685.002 Disable or Modify Cloud Log, tactic Defense Impairment: https://attack.mitre.org/techniques/T1685/002/. **Renamed/revoked in ATT&CK v19 (April 2026):** this was T1562.008 under *Defense Evasion*; v19 split that tactic into Stealth (TA0005) and Defense Impairment (TA0112) and revoked T1562.008, so older rules and Sigma tags (`attack.t1562.008`, `attack.defense_evasion`) still use the old names. Release notes: https://attack.mitre.org/resources/updates/updates-april-2026/
- Microsoft KQL reference (`summarize`, `bin`, `dcount`): https://learn.microsoft.com/azure/data-explorer/kusto/query/
- Splunk Search Reference (`bin`, `stats`, `dc`): https://docs.splunk.com/Documentation/Splunk/latest/SearchReference
- Oracle Database Security Guide, unified auditing (verify for your version): https://docs.oracle.com/en/database/
- RFC 5424, The Syslog Protocol: https://www.rfc-editor.org/rfc/rfc5424

---

← [Chapter 13: OS automation and subprocess](../ch13-os-automation-and-subprocess/README.md) · [Course home](../README.md) · [Chapter 15: Databases for DBAs](../ch15-databases-for-dbas/README.md) →
