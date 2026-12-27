# Chapter 05: Files, JSON and CSV

> **Chapter 05** · ~4 hours · Prerequisites: [ch04](../ch04-functions-and-modules/README.md) · Part of [Python for Security](../README.md)
> **You will:** read text, JSON and CSV files safely, parse a sign-in log that contains broken lines without crashing, and write findings as JSON Lines, the format SIEMs and the repo's labs use.

| | |
|---|---|
| **Exercise** | [`exercises/ex05_files_json_csv.py`](exercises/ex05_files_json_csv.py) (answer: [`solutions/ex05_files_json_csv.py`](solutions/ex05_files_json_csv.py)) |
| **Data (fake)** | [`data/auth_events.txt`](data/auth_events.txt), [`data/app_config.json`](data/app_config.json), [`data/users.csv`](data/users.csv) |
| **Check** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch05-files-json-and-csv -v` |
| **Mini-project** | [`exercises/ex05_project_log_pipeline.py`](exercises/ex05_project_log_pipeline.py) (answer: [`solutions/ex05_project_log_pipeline.py`](solutions/ex05_project_log_pipeline.py)) |
| **Bash** | `PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch05-files-json-and-csv -v` |

---

## In one minute

- Open files with `with open(path, encoding="utf-8") as fh:`. The `with` block closes the file for you, even after an error (no forgotten `UTL_FILE.FCLOSE`).
- `for line in fh:` reads **one line at a time**, so a 5 GB log does not need 5 GB of memory.
- `json.load(fh)` turns JSON into dicts and lists. `json.dumps(obj)` turns them back into text.
- `csv.DictReader(fh)` gives one dict per row, with the header row as keys. Open CSV files with `newline=""`.
- Security habit: **a log file is attacker-controlled input.** Expect missing fields, odd characters and lines built to break your parser. Count them; never crash on them; never `eval` them.

---

## Why a security engineer cares

- Logs, configs, exports and model files are **attacker-controlled input**. A parser that crashes or guesses on one crafted line blinds detection.
- JSON Lines is how SIEMs, the repo's detection labs and most log shippers move findings.
- `eval`, `pickle` and paths built from user input are classic code-execution and traversal bugs, and they matter for AI model files too.

---

## 1. The idea, compared with what you know

| You know | Python | Note |
|---|---|---|
| `UTL_FILE.FOPEN` / `GET_LINE` / `FCLOSE` | `with open(...) as fh: for line in fh:` | Closing is automatic |
| External table / SQL*Loader over a CSV | `csv.DictReader(fh)` | Every value comes back as a **string** |
| `JSON_VALUE(doc, '$.tls.enabled')` | `doc["tls"]["enabled"]` after `json.load` | Or `.get(...)` for optional keys |
| `JSON_TABLE` over many rows | a list of dicts | |
| shell `while read -r line; do ...; done < file` | `for line in fh:` | `line` keeps its `\n`; use `line.strip()` |
| shell `grep FAIL file \| awk '{print $4}'` | `if "FAIL" in line: parts = line.split()` | `split()` with no argument splits on any run of spaces |
| shell `jq '.tls.enabled' cfg.json` | `json.load(fh)["tls"]["enabled"]` | |
| Directory paths as strings | `pathlib.Path` | `Path("data") / "users.csv"` works on Windows and Linux |

**JSON Lines (`.jsonl`).** One JSON object per line. It is easy to append, easy to stream, and every SIEM can ingest it. The [detection-signals lab](../../cheat-sheets/labs/detection-signals/README.md) keeps its 18 log sources as `.jsonl` files.

**Never `eval` a file.** `eval(text)` runs the text as Python code. Use `json.loads` for JSON and `yaml.safe_load` for YAML (the repo's [threat-model lab](../../01-ai-security-fundamentals/lab/threat_model.py) does). Python's `pickle` format can also run code while loading, so never unpickle a file you did not create; this matters for AI because model files have used pickle ([model supply chain](../../02-llm-security/model-threats/README.md)).

---

## 2. Code to type and run

From the repository root:

```python
from pathlib import Path
import csv, json

data = Path("python-for-security-course/ch05-files-json-and-csv/data")

with open(data / "app_config.json", encoding="utf-8") as fh:
    cfg = json.load(fh)
cfg["tls"]["enabled"]                      # False
cfg.get("missing_key", "default")          # 'default'

with open(data / "users.csv", encoding="utf-8", newline="") as fh:
    users = list(csv.DictReader(fh))
users[1]                                   # {'username': 'bob', 'email': 'bob@example.com', 'role': 'analyst', 'mfa': 'no', ...}

with open(data / "auth_events.txt", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        print(line.split())
        break
# ['2026-12-01T08:58:10Z', 'SUCCESS', 'user=bob@example.com', 'ip=198.51.100.7']

"user=bob@example.com".split("=", 1)     # ['user', 'bob@example.com']  (split once only)
json.dumps({"rule": "BRUTE_FORCE", "ip": "203.0.113.66"}, sort_keys=True)
```

---

## 3. Exercise: parse a sign-in log and a user list

### Exercises at a glance

| Exercise | What you practise | Hint |
|---|---|---|
| `ex05_files_json_csv.py`: `load_config` | `with open`, `json.load` | `encoding="utf-8"` |
| `ex05_files_json_csv.py`: `read_users` / `risky_users` | `csv.DictReader`, strings not booleans | `newline=""`; `mfa` is `"yes"` |
| `ex05_files_json_csv.py`: `parse_auth_log` | line-by-line parsing that counts bad lines | `p.split("=", 1)` |
| `ex05_files_json_csv.py`: `write_jsonl` | JSON Lines output | `newline="\n"` |
| Mini-project `ex05_project_log_pipeline.py` | parse, detect, write; refuse path traversal | `target.is_relative_to(base)` |

Work in `exercises/`; the answers in `solutions/` are for comparing **after** you try. How to run the checks: [chapter 00](../ch00-setup-and-how-to-learn/README.md#7-how-to-do-the-exercises).

Open [`exercises/ex05_files_json_csv.py`](exercises/ex05_files_json_csv.py):

| Function | Job | Trap the tests check |
|---|---|---|
| `load_config(path)` | JSON file to dict | |
| `read_users(path)` | CSV file to list of dicts | Open with `newline=""` |
| `risky_users(users)` | Admin or service accounts without MFA | `mfa` is the **string** `"yes"`, not `True` |
| `parse_auth_log(path)` | Lines to dicts; return `(events, bad_count)` | The sample has one broken line and one line with no `ip=`: you must count **2** bad lines and keep **14** events. A Windows-style `\r\n` file must work too |
| `write_jsonl(records, path)` | One JSON object per line | The test reads it back and compares |

The parser is the important one. The sample log has a comment, a blank line, a line of junk and a `LOCKED` event without an IP. A parser that crashes on the junk line stops the whole run; one that guesses (for example, takes the 4th word as the IP whatever it is) invents data. Count it and move on.

When it passes, open [`data/auth_events.txt`](data/auth_events.txt) and find, by eye, the brute force and the spray. Then run the demo, which feeds your parser's output into chapters 02 and 03:

```powershell
$env:PYSEC_ANSWERS = "exercises"
python python-for-security-course/demo.py
Remove-Item Env:PYSEC_ANSWERS
```

The demo stops with `NotImplementedError: TODO ...` at the first exercise you have not finished yet (for example the chapter 02 mini-project); that is expected. The lines printed before it are yours.

---

## 4. Scenario: log injection

A web app logs `f"login failed for user={username}"`. An attacker sets the username to `bob\n2026-12-01T09:00:00Z SUCCESS user=admin@example.com ip=192.0.2.1`. The log now contains a **fake success line** that looks real, and a parser that trusts line structure will count it. Two lessons: the writer must encode or strip newlines and control characters in values before logging (or log structured JSON, where the newline stays inside a quoted string); the reader must validate each field (chapter 06) rather than trust the shape of the line. OWASP lists this as log injection (CWE-117).

---

## 5. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `open(path)` without `encoding` | Works on your PC, breaks on a server with a different default | Always `encoding="utf-8"` |
| `f = open(...)` with no `with` and no close | File handles leak; on Windows the file stays locked | `with open(...) as fh:` |
| `fh.read().splitlines()` on a huge log | The whole file in memory | `for line in fh:` |
| CSV opened without `newline=""` | Blank rows or broken quoted fields on Windows | `newline=""` for every CSV read and write |
| Comparing CSV values to `True` or numbers | `"no" == False` is `False`, `"5" > "10"` is `True` | Convert explicitly: `row["mfa"] == "yes"`, `int(row["count"])` |
| `eval()` or `pickle.load()` on a file | Runs whatever code the file contains | `json`, `csv`, `yaml.safe_load` |
| Writing to a path built from user input | Path traversal: `../../windows/...` | Resolve the path and check it stays inside your folder |
| Naming output files `*.log` in this repo | `.gitignore` drops them outside `lab/` folders | Use `.jsonl` or `.txt` |

---

## Mini-project: A log-to-findings pipeline

Turn the fake sign-in log into findings a SIEM could ingest. `parse_auth_log` is given (your ex05 answer).

| Function | Job |
|---|---|
| `detect(events, *, brute_threshold=5, spray_users=3)` | `BRUTE_FORCE_SUCCESS` per (user, IP) streak followed by a success; `PASSWORD_SPRAY` for an IP that failed against many users |
| `safe_output_path(base_dir, name)` | Refuse `../evil.jsonl`, absolute paths and non-`.jsonl` names: the output path must stay **inside** the folder |
| `run_pipeline(log_path, out_dir, name="findings.jsonl")` | Parse, detect, write JSON Lines, return a summary |

The streak is kept **per (user, IP)**: three failures for alice and three for bob from the same IP are not a five-failure brute force. The path check uses `Path.resolve()` and `is_relative_to()` (Python 3.9+), not a string prefix; chapter 08's mini-project shows why a prefix check fails.

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch05-files-json-and-csv -k project -v
python python-for-security-course/ch05-files-json-and-csv/exercises/ex05_project_log_pipeline.py
Remove-Item Env:PYSEC_ANSWERS
```

Expected output of the finished file (real output of `solutions/ex05_project_log_pipeline.py`):

```text
{'events': 14, 'bad_lines': 2, 'findings': 2}
{"failures": 6, "ip": "203.0.113.66", "rule": "BRUTE_FORCE_SUCCESS", "user": "alice@example.com"}
{"ip": "192.0.2.44", "rule": "PASSWORD_SPRAY", "users": 4}
```

> **Run the real library (optional).** For YAML configs use PyYAML's `yaml.safe_load`, never `yaml.load` on untrusted input: `python -m pip install pyyaml` (verify with the docs for your version). The repo's threat-model lab already depends on it.

---

## Use it in a repo lab

The point of this course is to read and change the repo's labs. After this chapter, open one of these, run its demo and tests, then make **one** small change, predict the effect, run the tests and undo it.

| Lab | What to look for |
|---|---|
| [SIEM: Sentinel and Splunk](../../cybersecurity-track/06-siem-sentinel-splunk/README.md) | Run the lab demo; its rules read JSON Lines events like your pipeline writes |
| [Detection signals](../../cheat-sheets/labs/detection-signals/README.md) | Open one of its `.jsonl` log sources and parse it with a three-line loop |
| [Insecure deserialization](../../appsec-course/12-input-validation-and-injection/labs/insecure-deserialization/README.md) | See why `pickle` and `eval` on input are code execution |

---

## 6. Interview questions

<details><summary><b>Q1. Why should a log parser count bad lines instead of crashing or skipping them silently?</b></summary>

Crashing lets one odd line (or an attacker's crafted line) stop all detection. Skipping silently hides a problem: a format change after an upgrade could make you skip every line and report "no attacks". Counting bad lines keeps detection running and gives a health metric you can alert on ("bad-line rate jumped from 0.1% to 40%").
</details>

<details><summary><b>Q2. What is log injection and how do you prevent it?</b></summary>

The attacker puts newlines or log-format characters into a value that gets logged, so they can forge entries or break parsers (CWE-117). Prevent it when writing: encode or remove CR/LF and control characters, or log structured JSON so values stay inside quoted strings. Defend when reading: validate each field (timestamp format, IP format, known result values) and do not trust line structure alone.
</details>

<details><summary><b>Q3. Why is `pickle` a security topic for AI engineers?</b></summary>

Loading a pickle file can run arbitrary code, by design. Several model formats have used pickle, so downloading a model from a public hub and loading it can execute an attacker's code. Prefer formats that store only data (such as safetensors), scan model files, and load untrusted artifacts in a sandbox. The repo's [model threats lesson](../../02-llm-security/model-threats/README.md) covers the supply-chain side.
</details>

<details><summary><b>Q4. Why JSON Lines rather than one big JSON array for logs?</b></summary>

You can append a line without rewriting the file, process it line by line with constant memory, and a single broken line does not make the whole file unreadable. Most SIEM and log shippers ingest it natively.
</details>

<details><summary><b>Q5. A CSV export of users says `mfa = no` for a service account. Is that a finding?</b></summary>

Usually yes, but check the context: service accounts often cannot do interactive MFA, so the right control may be a different one (no interactive sign-in, workload identity, IP restrictions, short-lived credentials, vaulted secrets). The finding is "privileged non-human account without strong authentication"; the fix may not be MFA. Report it with that nuance.
</details>

<details><summary><b>Q6. Your tool writes a report to a file name the user gives. What can go wrong?</b></summary>

Path traversal: `../../somewhere/important` or an absolute path makes the tool overwrite or create files outside its folder (CWE-22). Resolve the final path and check it is inside the allowed folder with a **path** comparison (`Path.is_relative_to`), not a string prefix, and restrict the extension. Better still, let the tool choose the file name and only take a label from the user.
</details>

---

## 7. Checklist

- [ ] `-k ex05` passes against my own file (14 events, 2 bad lines, CRLF test green).
- [ ] I ran `demo.py` with `PYSEC_ANSWERS=exercises` and lines `[02]`, `[03]` and `[05]` match the [course demo output](../README.md#demo-output-chapters-0108).
- [ ] I can explain why `eval` and `pickle.load` are banned for untrusted files.
- [ ] My mini-project passes, including every `safe_output_path` refusal.

## References

- Python tutorial, "Reading and writing files": https://docs.python.org/3/tutorial/inputoutput.html#reading-and-writing-files
- Python docs, `json` and `csv` modules: https://docs.python.org/3/library/json.html · https://docs.python.org/3/library/csv.html
- Python docs, `pickle` security warning: https://docs.python.org/3/library/pickle.html
- JSON Lines format: https://jsonlines.org/
- CWE-117 Improper Output Neutralization for Logs: https://cwe.mitre.org/data/definitions/117.html

---

[← Chapter 04: Functions and modules](../ch04-functions-and-modules/README.md) · [Course home](../README.md) · [Chapter 06: Exceptions, validation and safe SQL →](../ch06-exceptions-validation-and-safe-sql/README.md)
