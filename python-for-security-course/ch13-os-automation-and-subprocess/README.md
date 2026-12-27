# Chapter 13: OS Automation and subprocess

> **Chapter 13** · ~5 hours · Prerequisites: [ch05](../ch05-files-json-and-csv/README.md), [ch07](../ch07-regex-hashing-and-secrets/README.md), [ch09](../ch09-classes-and-dataclasses/README.md), [ch10](../ch10-cli-tools-logging-and-config/README.md)

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Tests** | [`test_pysec_ch13.py`](test_pysec_ch13.py), 24 test functions (49 cases with parameters; one runs only on Linux/macOS, one only on Windows) |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex01` |
| **Demo** | `python python-for-security-course/ch13-os-automation-and-subprocess/demo.py` |

---

## In one minute

- `pathlib.Path` is your new `cd`, `ls`, `cat` and `mkdir -p`. `os.walk(root, followlinks=False)` is `find root`. `shutil` copies and moves (`cp -r`, `mv`).
- `os.stat(p).st_mode` holds the permission bits. `stat.filemode(mode)` prints `-rw-r--r--`. On **Windows** these bits are mostly invented by Python; real permissions are ACLs (`icacls`).
- `subprocess.run(["prog", "arg1", "arg2"], capture_output=True, text=True, timeout=30)` runs a program. Pass a **list**. **Never** use `shell=True` with anything a user, a file, a ticket or an AI model typed.
- Always set a **timeout**, always check **`returncode`**, and give the child a **minimal environment** so your secrets do not leak into it.
- `tempfile.TemporaryDirectory()` and `tempfile.mkstemp()` make private temp paths with random names. Never build `/tmp/myjob.txt` by hand.
- **File integrity monitoring (FIM)** is three steps: hash every file (baseline), hash again later, diff (added / removed / changed). Protect the baseline itself with an HMAC.
- Destructive scripts (cleanup, rotation) get **guard rails**: an allowed base directory, `dry_run=True` by default, files only, no symlinks.

---

## Why a security engineer cares

A lot of security work is "glue": run a tool, read its output, check some files, alert if something is wrong, and do it every night. Shell scripts do this too, but Python gives you real data structures, tests and clear error handling.

The same glue is also where serious bugs live:

- **Command injection** (CWE-78) happens when a script builds a shell command from text it did not write. It is one of the most common findings in internal tools, CI pipelines and now **AI agents with a "run command" tool**. Read the [vulnerable runner](../../05-agent-security/sandboxing/lab/vulnerable_runner.py) and the [secure runner](../../05-agent-security/sandboxing/lab/secure_runner.py) in the sandboxing lab after this chapter: you will recognise the list argv, the scrubbed environment and the throw-away temp dir.
- **Weak permissions** (a world-writable script that root runs from cron) are a classic privilege-escalation path.
- **Integrity drift** (someone edits `backup.sh`) is how persistence hides. FIM is what EDR and compliance tools (PCI DSS requires change detection on critical files; verify the current requirement text) do at scale. The [EDR lab](../../cybersecurity-track/07-edr-xdr-mdr/lab/edr_analyzer.py) shows the detection side.

---

## 1. The idea, compared with what you know

| Shell / Oracle you know | Python | Note |
|---|---|---|
| `cd`, `pwd` | `Path.cwd()`, `os.chdir()` | Prefer absolute paths over changing directory |
| `ls -l`, `stat f` | `Path(f).stat()`, `stat.filemode(st.st_mode)` | `lstat` does not follow a symlink |
| `find /u01 -type f -mtime +30 -name '*.trc'` | `os.walk` + `st_mtime` + `fnmatch` | Exercise 4 |
| `find / -perm -o+w -type f` | `mode & stat.S_IWOTH` | Exercise 1 |
| `chmod 600 f` | `os.chmod(f, 0o600)` | On Windows this only toggles read-only |
| `cp -r`, `mv`, `rm -rf` | `shutil.copytree`, `shutil.move`, `shutil.rmtree` | `rmtree` has no undo: guard it |
| `mktemp`, `mktemp -d` | `tempfile.mkstemp()`, `tempfile.TemporaryDirectory()` | Random names, private permissions |
| `$ORACLE_SID`, `export X=1` | `os.environ["ORACLE_SID"]`, `env=` argument | `os.environ.get("X")` returns `None` if missing |
| `` out=`cmd` ``, `$?` | `cp = subprocess.run(...)`; `cp.stdout`, `cp.returncode` | |
| `timeout 30 cmd` | `subprocess.run(..., timeout=30)` | Raises `TimeoutExpired` |
| `sha256sum -c baseline.txt` | exercise 3 `build_baseline` + `diff_baseline` | |
| `crontab -e` / Task Scheduler / `DBMS_SCHEDULER` | the scheduler runs your Python script | The script must be safe to run unattended |

---

## 2. Code to type and run

### 2.1 Paths, walking and stat

```python
from pathlib import Path
import os, stat, shutil

root = Path("python-for-security-course")
for p in sorted(root.glob("ch1*/README.md")):
    print(p, p.stat().st_size)

for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__"}]   # prune IN PLACE
    for name in filenames:
        full = Path(dirpath) / name
        st = full.lstat()
        print(stat.filemode(st.st_mode), st.st_size, full)
        break
    break

shutil.disk_usage(".")          # total, used, free in bytes, like df
```

### 2.2 Permissions and ownership: Linux versus Windows

```python
st = os.stat("some_file")
st.st_mode & 0o777              # 0o644 on Linux; 0o666 or 0o444 on Windows
bool(st.st_mode & stat.S_IWOTH) # world-writable?
st.st_uid, st.st_gid            # owner ids on Linux; always 0 on Windows
```

| Question | Linux / macOS | Windows |
|---|---|---|
| Who may read/write? | mode bits `rwxr-x---` plus optional ACLs | ACLs (`icacls file`), mode bits are synthesised from the read-only flag |
| Who owns it? | `st_uid` → `pwd.getpwuid(uid).pw_name` | not in `os.stat`; use `icacls` or a library such as pywin32 (verify for your version) |
| "World-writable" means | `o+w` bit | an ACL entry for `Everyone` or `Users` with write |
| Setuid | `S_ISUID` bit | no such thing |

That is why exercise 1 and the mini-project accept a **simulated** `modes` dict: you learn the logic once and it tests the same on every OS. On a real Linux host you would drop the dict and use `lstat()`.

### 2.3 subprocess: the right way and the injection

```python
import subprocess, sys

# RIGHT: list argv, no shell, timeout, captured text, check the return code
cp = subprocess.run([sys.executable, "-c", "import sys; print(sys.argv[1])", "bob && echo INJECTED"],
                    capture_output=True, text=True, timeout=10)
cp.returncode, cp.stdout        # (0, 'bob && echo INJECTED\n')   <- just text

# WRONG: a string through the shell. The shell sees '&&' and runs a SECOND command.
name = "bob && echo INJECTED"
subprocess.run(f"echo Hello {name}", shell=True, capture_output=True, text=True).stdout
# 'Hello bob \nINJECTED\n'      <- on Windows the line ends are \r\n
```

Here the injected command is a harmless `echo`. In a real attack it is `curl ... | sh`, a reverse shell, or `del /s`. The fix is not "escape better", it is **no shell**: the list form passes each element to the program as one argument, and nothing interprets `&&`, `;`, `|`, `$( )` or backticks.

Two more traps the list form does **not** fix:

- **Argument injection.** If the user value starts with `-`, the program may read it as an option (`--output=/etc/passwd`, `-o ProxyCommand=...`). Refuse leading dashes, or put `--` before user values when the program supports it (`grep -- "$pattern" file`).
- **The program itself.** `["bash", "-c", user_text]` is still a shell. Allowlist the programs you run.

### 2.4 Timeouts, return codes, environment

```python
try:
    cp = subprocess.run([sys.executable, "-c", "import time; time.sleep(60)"], timeout=2,
                        capture_output=True, text=True)
except subprocess.TimeoutExpired:
    print("killed after 2 s")       # run() kills the child for you

cp = subprocess.run([sys.executable, "-c", "import sys; sys.exit(3)"])
cp.returncode                       # 3. check=True would raise CalledProcessError instead

env = {k: v for k, v in os.environ.items() if k.upper() in {"PATH", "SYSTEMROOT", "TEMP", "TMP"}}
subprocess.run([sys.executable, "-c", "import os; print(len(os.environ))"], env=env)
```

On Windows a child Python needs `SYSTEMROOT` in its environment, so a minimal env must keep it.

### 2.5 Temp files, safely

```python
import tempfile
with tempfile.TemporaryDirectory(prefix="job-") as tmp:      # deleted at the end, even after an error
    work = Path(tmp) / "export.csv"
    work.write_text("FAKE,data\n")

fd, path = tempfile.mkstemp(suffix=".sql")                    # created atomically, mode 0o600 on Linux
os.close(fd); os.remove(path)
```

A fixed name like `/tmp/report.txt` in a shared directory lets another user create it first (or as a symlink to a file you can write), so your job overwrites something else. Random names and `mkstemp` avoid that.

### 2.6 Scheduled jobs (cron, Task Scheduler)

```text
# crontab: run the hygiene check every night at 02:15 as a service account, log the output
15 2 * * *  /opt/sec/venv/bin/python /opt/sec/host_hygiene.py >> /var/log/sec/hygiene.log 2>&1

# Windows (run as admin, verify the syntax for your version)
schtasks /Create /TN "HostHygiene" /SC DAILY /ST 02:15 /TR "C:\sec\venv\Scripts\python.exe C:\sec\host_hygiene.py"
```

Unattended scripts must: use absolute paths, set their own timeouts, exit with a meaningful **exit code** (monitoring and CI read it), write logs, and run as a least-privilege account. The script file and its directory must not be writable by anyone else, or the scheduler becomes a privilege-escalation path (exercise 1 finds exactly that).

---

## 3. DBA angle: scripting around sqlplus and RMAN safely

> Hedged: Oracle client options vary by version. Verify with the docs for your version. Commands below are illustrations; nothing in the exercises calls Oracle.

| Do not | Do instead | Why |
|---|---|---|
| `sqlplus system/Secret123@ORCL @job.sql` | `sqlplus -s -L /@ORCL_WALLET @job.sql` (secure external password store, a wallet) | Command lines are visible to other users (`ps -ef`, Task Manager, `/proc/<pid>/cmdline`) and end up in shell history and audit logs |
| `subprocess.run(f"sqlplus ... @{user_file}", shell=True)` | `subprocess.run(["sqlplus", "-s", "-L", "/@ORCL_WALLET"], input=sql_text, text=True, capture_output=True, timeout=600)` | List argv; SQL goes in through stdin |
| Trust `returncode == 0` | Start the script with `WHENEVER SQLERROR EXIT SQL.SQLCODE` and **also** scan output for `ORA-` / `SP2-` / `RMAN-` errors | sqlplus can exit 0 after an error |
| Password in an environment variable for every child | Wallet, OS authentication (`rman target /` as the oracle OS user), or a vault that hands out short-lived credentials | Environment variables are inherited by every child process |
| A cleanup script with `rm -rf $DIAG/*` | Exercise 4: allowed base, age, pattern, dry run, and Oracle's own ADRCI purge where it applies | An empty `$DIAG` becomes `rm -rf /*` |

```python
# sketch only, verify flags for your client version
cp = subprocess.run(["sqlplus", "-s", "-L", "/@ORCL_WALLET"],
                    input="WHENEVER SQLERROR EXIT SQL.SQLCODE\nSELECT 1 FROM dual;\nEXIT\n",
                    capture_output=True, text=True, timeout=300, env=minimal_env())
failed = cp.returncode != 0 or any(tag in cp.stdout for tag in ("ORA-", "SP2-"))
```

More database hardening: [Oracle security controls](../../cybersecurity-track/11-database-security/02-oracle-security-controls.md), [backup security](../../cybersecurity-track/11-database-security/05-backup-security.md).

---

## 4. Scenario: the nightly script that root runs

A Linux database host has a cron job: every night root runs `/opt/scripts/backup.sh`. The script directory was made group-writable "temporarily" two years ago so a contractor could update it. Last week someone added one line to the script that downloads and runs a file from an unknown address. Nobody noticed, because the backup still works.

Which checks from this chapter catch it, and when?

| Check | Finding | Severity |
|---|---|---|
| Permission audit (exercise 1, mini-project) | `backup.sh` is group- or world-writable, or setuid | high, **before** the attack |
| FIM (exercise 3, mini-project) | `bin/backup.sh` content changed since baseline | high, the **morning after** |
| Env-file scan (mini-project) | the same host keeps `DB_PASSWORD=` in a plain `.env` the attacker can now read | high |
| Exit code 2 from the hygiene job | the monitoring system pages someone | |

The mini-project's `simulate_drift()` plays this scenario on a FAKE tree. Then ask: where is the baseline stored? If it sits on the same host, the attacker updates it too. Store it elsewhere, or seal it with an HMAC whose key the host does not hold (exercise 3 `seal` / `verify_seal`; HMAC itself is [chapter 7](../ch07-regex-hashing-and-secrets/README.md)).

---

## 5. Exercises

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_permission_audit.py`](exercises/ex01_permission_audit.py): `describe_mode`, `looks_secret`, `mode_findings`, `audit_tree` | `stat` bits, `os.walk`, Windows vs Linux | `mode & stat.S_IWOTH`; a dir with the sticky bit (`1777`) is fine |
| [`ex02_safe_subprocess.py`](exercises/ex02_safe_subprocess.py): `check_arg`, `minimal_env`, `run_safe`, `safe_greet` | list argv, timeouts, return codes, env allowlist | `set(arg) & SHELL_META`; `TimeoutExpired.stdout` can be bytes |
| [`ex03_file_integrity.py`](exercises/ex03_file_integrity.py): `hash_file`, `build_baseline`, `diff_baseline`, `save/load_baseline`, `seal`, `verify_seal` | chunked hashing, set maths, canonical JSON, HMAC | `dirnames[:] = ...` prunes `os.walk` |
| [`ex04_cleanup_old_files.py`](exercises/ex04_cleanup_old_files.py): `check_cleanup_root`, `find_old_files`, `cleanup` | safe destructive automation, dry run | `Path.resolve()` then `is_relative_to(base)` stops `../` escapes |
| **Mini-project** [`ex05_host_hygiene.py`](exercises/ex05_host_hygiene.py) | four checks, one report, an exit code | Never put the secret value in a finding: key name and length only |

### The mini-project: host hygiene

`build_fake_host()` (given) creates a FAKE tree: `etc/`, `secrets/`, `bin/backup.sh`, `tmp/`, and returns simulated modes. You write four checks (`check_permissions`, `scan_env_files`, `stale_temp_files`, `integrity_drift`), then `run_checks`, `exit_code` and `render`.

The env-file scan must skip **references** (`vault:kv/app/api`, `${VAR}`, `<placeholder>`) and empty values, and must never print the value. A test checks that `FAKE-db-pass-123` does not appear anywhere in your report. Another test fixes every problem and expects exit code 0, so false positives fail too.

---

## 6. Demo output (real)

`python python-for-security-course/ch13-os-automation-and-subprocess/demo.py` on Windows (the `os.name` line differs on Linux):

```text
== 1. Permission audit (simulated modes)
  -rw-r--r--  app.conf   ok
  -rw-rw-rw-  db.conf    ['world-writable', 'group-writable']
  -rw-r-----  .env       ['secret-readable-by-others']
  -rwsr-xr-x  backup.sh  ['setuid']
  drwxrwxrwt  tmp        ok
  drwxrwxrwx  upload     ['world-writable-dir-without-sticky-bit']
  this OS: os.name='nt'; demo.py reports -rw-rw-rw- (on Windows the bits are synthesised)
== 2. subprocess: shell=True vs list argv
  shell=True : ['Hello', 'bob', 'INJECTED']
  list argv  : ['Hello', 'bob', '&&', 'echo', 'INJECTED']
  exit code  : 3 ok = False
  timeout    : timed_out = True returncode = None
  refused    : shell metacharacters [';'] in 'report.txt; echo INJECTED'
  refused    : '--output=/etc/passwd' looks like an option (argument injection)
== 3. File integrity monitoring
  diff: {'added': ['helper.sh'], 'removed': ['run.sh'], 'changed': ['app.conf']}
  seal still valid after editing the baseline? False
== 4. Cleanup old files (dry run first)
  dry run: {'dry_run': True, 'files': ['alert_old.log'], 'bytes': 14, 'errors': []}
  real   : {'dry_run': False, 'files': ['alert_old.log'], 'bytes': 14, 'errors': []}
  left   : ['alert_new.log', 'listener.trc']
  refused: allowed base <root> is too broad
== 5. Mini-project: host hygiene
  host hygiene: 6 high, 1 medium, 1 low
    [HIGH  ] env-secret  secrets/.env                   line 2: AWS_SECRET_ACCESS_KEY has a literal value (16 chars)
    [HIGH  ] env-secret  secrets/app.env                line 2: DB_PASSWORD has a literal value (16 chars)
    [HIGH  ] integrity   bin/backup.sh                  content changed since baseline
    [HIGH  ] permissions bin/backup.sh                  setuid (-rwsr-xr-x)
    [HIGH  ] permissions etc/db.conf                    world-writable (-rw-rw-rw-)
    [HIGH  ] permissions secrets/app.env                secret file readable by others (-rw-r-----)
    [MEDIUM] integrity   bin/helper.sh                  new file since baseline
    [LOW   ] stale-temp  tmp/export_2026_10.dmp.part    30 days old
  exit code 2
```bash
pip install bandit                   # verify the current version and rule IDs
bandit -r python-for-security-course/ch13-os-automation-and-subprocess/solutions
# expect it to flag unsafe_greet (shell=True): it is vulnerable ON PURPOSE
```

---

## 8. Now go read and modify these labs

| Lab | What to look for | Try this change |
|---|---|---|
| [Sandboxing: vulnerable runner](../../05-agent-security/sandboxing/lab/vulnerable_runner.py) and [secure runner](../../05-agent-security/sandboxing/lab/secure_runner.py) | `subprocess` with a scrubbed env, a temp work dir and a timeout, for code an AI model wrote | Add your `check_arg` rules to any user-supplied argument it passes on |
| [Production troubleshooting](../../cheat-sheets/labs/production-troubleshooting/diagnose.py) | Classifies pasted tool output (`df -h`, `lsof`, alert-log lines) into known outage patterns | Capture real `df -h` output with a list-argv `subprocess.run` on your own machine and feed it to the diagnoser |
| [EDR process trees](../../cybersecurity-track/07-edr-xdr-mdr/lab/edr_analyzer.py) | What a defender sees when a script spawns `cmd.exe` or `sh -c` | Write a rule for "a shell spawned by a Python process" |
| [Model supply-chain pipeline](../../02-llm-security/model-threats/lab/secure_pipeline.py) | Hash pinning of model files: FIM for AI artefacts | Use your `build_baseline` on a folder of fake model files |

---

## 9. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `subprocess.run(f"... {user}", shell=True)` | Command injection | List argv, no shell |
| `subprocess.run("ls -l")` without `shell=True` on Linux | `FileNotFoundError: 'ls -l'` (the whole string is the program name) | `["ls", "-l"]` |
| `shlex.quote` as "the fix" on Windows | `cmd.exe` has different quoting rules | Avoid the shell entirely |
| No `timeout` | One hung child blocks the nightly job forever | `timeout=` and handle `TimeoutExpired` |
| Ignoring `returncode` | Failed backups reported as success | Check it, or `check=True` |
| Passing `os.environ` to children unchanged | Every child (and its crash dump) gets your cloud keys | `env=minimal_env()` |
| Password on the command line | Visible in `ps`, history, audit logs | Wallet, stdin, vault |
| `/tmp/myjob.txt` | Race or symlink attack in a shared temp dir | `tempfile` |
| `rmtree(base / user_value)` | `../../` deletes outside the base | `resolve()` + `is_relative_to(base)` + dry run |
| Trusting mode bits on Windows | Every file looks `rw-rw-rw-` | ACLs (`icacls`) or simulated modes for teaching |
| FIM baseline kept on the monitored host, unsigned | The attacker updates the baseline too | Store elsewhere, HMAC-seal it |

---

## 10. Interview questions

<details><summary><b>Q1. Why is `shell=True` dangerous, and what do you use instead?</b></summary>

With `shell=True` the string goes to `/bin/sh` or `cmd.exe`, which interprets metacharacters (`;`, `&&`, `|`, `$( )`, backticks, `%VAR%`). Any untrusted text in that string can add commands: CWE-78, OS command injection. Use a list argv with `shell=False` (the default), so each element arrives as one argument and nothing is interpreted. Add an allowlist of programs, validation of user values (including leading `-` for argument injection), a timeout and a minimal environment.
</details>

<details><summary><b>Q2. How do you pass a database password to a script that a scheduler runs?</b></summary>

Not on the command line and ideally not in a plain environment variable or file. Options in order of preference: no password at all (OS authentication, a managed identity, Oracle wallet / secure external password store), a secrets manager or vault that issues short-lived credentials at run time, and only as a last resort a file readable only by the service account. Never print it, and keep it out of logs and crash reports.
</details>

<details><summary><b>Q3. What is file integrity monitoring and what are its weak points?</b></summary>

FIM records a cryptographic hash of important files on a known-good day and alerts when a file is added, removed or changed. Weak points: noise from legitimate changes (tie alerts to change tickets), a baseline that the attacker can edit (store it elsewhere or sign it), files that change constantly (logs, which need other controls), and the time gap between checks (real-time agents use OS file events). It also cannot tell you whether a change was malicious; that needs context.
</details>

<details><summary><b>Q4. Why are permission bits on Windows different, and how do you audit Windows file permissions?</b></summary>

Windows uses access control lists on NTFS. Python's `os.stat` maps only the read-only attribute into `st_mode`, so almost every file looks like `0o666`. To audit, read the ACLs (`icacls`, PowerShell `Get-Acl`, or a library) and look for write rights for broad groups such as `Everyone`, `Users` or `Authenticated Users` on scripts, service binaries and their folders.
</details>

<details><summary><b>Q5. A cleanup script deleted half of a production server. What guard rails would you add?</b></summary>

An explicit allowed base directory, resolved and compared with `is_relative_to` (so `..` and symlinks cannot escape), refusal of filesystem roots and home directories, refusal when a required variable is empty, files only and no following of symlinks, an age and name pattern, `dry_run=True` by default with the list logged, a maximum number of deletions per run, and tests that cover each refusal.
</details>

<details><summary><b>Q6. How would you safely let an AI agent run shell commands?</b></summary>

Mostly: do not give it a shell. Give it narrow tools with fixed programs and validated parameters. If it really must run code, run it in a separate, throw-away, least-privilege sandbox (container or VM) with no network by default, a scrubbed environment, CPU, memory and time limits, a fresh temp directory, an allowlist of commands, human approval for risky actions, and full logging. Treat every argument as untrusted, because a prompt injection in a document the agent read can choose it.
</details>

<details><summary><b>Q7. What makes a script safe to run from cron or Task Scheduler?</b></summary>

Absolute paths, its own timeouts, clear exit codes, logging, idempotence (running twice does no harm), locking so two copies do not overlap, a least-privilege account, and file and directory permissions that stop anyone else from editing the script or what it imports.
</details>

---

## 11. Checklist

- [ ] All ch13 tests pass against my own `exercises/` files.
- [ ] I can show `shell=True` injection with a harmless `echo` and explain why the list form is immune.
- [ ] I know why `os.stat` permission bits are not trustworthy on Windows.
- [ ] My cleanup function refuses `/`, `C:\`, my home directory and `../` escapes, and is dry-run by default.
- [ ] I built a FIM baseline of a folder, changed a file and saw the diff.
- [ ] I can explain how I would run sqlplus or RMAN from Python without a password on the command line.

## References

- Python docs: `pathlib`, `os`, `stat`, `shutil`, `subprocess` (including "Security Considerations"), `tempfile`: https://docs.python.org/3/library/subprocess.html#security-considerations · https://docs.python.org/3/library/tempfile.html · https://docs.python.org/3/library/stat.html
- OWASP OS Command Injection Defense Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- CWE-78 OS Command Injection: https://cwe.mitre.org/data/definitions/78.html · CWE-88 Argument Injection: https://cwe.mitre.org/data/definitions/88.html · CWE-377 Insecure Temporary File: https://cwe.mitre.org/data/definitions/377.html
- Bandit docs (verify rule IDs for your version): https://bandit.readthedocs.io/
- Oracle Database Security Guide, secure external password store (verify for your version): https://docs.oracle.com/en/database/

---

← [Chapter 12: Networking and sockets](../ch12-networking-and-sockets/README.md) · [Course home](../README.md) · [Chapter 14: Log parsing and detection scripts](../ch14-log-parsing-and-detection-scripts/README.md) →
