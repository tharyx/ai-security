# Lesson 3: Linux for Security Analysts

> **Module:** 01 IT Fundamentals · **Week:** 2 · **Time:** ~5 hours
> **You will:** find your way around a Linux host as an investigator: users, permissions, processes, logs, cron and systemd, and package managers (apt, dnf, snap, flatpak) with their signing keys and install logs. You will read an `auth.log` and spot an attack.
> **Maps to:** CompTIA A+ Core 2 (220-1202) 1.9 Linux features and tools, including package management · Security+ SY0-701/801 hardening and logging · Splunk and Sentinel Linux data sources

---

## 1. Why it matters in a SOC / cloud-security job

Cloud servers, containers, Oracle database hosts and security tools run on Linux. Typical alerts:

- "SSH brute force then successful login" on an internet-facing host.
- "New user created" or "user added to sudo".
- "New cron job in /etc/cron.d" (persistence).
- "Binary run from /tmp".

You are a DBA with Unix skills, so you start ahead. The new part is the *attacker's view*.

## 2. Understand it

### 2.1 Users and permissions

- `/etc/passwd` lists users. `/etc/shadow` holds password hashes (root only). `/etc/group` lists groups.
- **UID 0 = root.** Any account with UID 0 is root, whatever its name. Check: `awk -F: '$3==0' /etc/passwd`.
- **sudo** lets a user run commands as root and logs it. Check `/etc/sudoers` and `/etc/sudoers.d/`.

Permission string `-rwxr-x---`: owner `rwx`, group `r-x`, others none. Numbers: r=4, w=2, x=1, so `750`.

| Risky setting | Why |
|---|---|
| `chmod 777` on a file or folder | Anyone can write |
| SUID bit (`-rwsr-xr-x`) on odd binaries | Runs as the owner (often root); privilege escalation |
| World-readable private keys or `.env` files | Credential theft |
| Empty password, or shared accounts | No accountability |

Find SUID files: `find / -perm -4000 -type f 2>/dev/null`.

### 2.2 Processes

```bash
ps aux --sort=-%cpu | head       # busiest processes
ps -ef --forest                  # parent/child tree
ss -tulpn                        # listening ports and the process behind each (like the Oracle listener view)
lsof -i -P -n | head             # open network files
```

Suspicious: processes running from `/tmp`, `/dev/shm` or a deleted binary, or a `bash -i` with an outbound connection.

### 2.3 Logs

![Where Linux security events are written](../../images/cyb-01-linux-auth-flow.svg)

| Location | What it holds |
|---|---|
| `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (RHEL family) | SSH, sudo, su, useradd, PAM |
| `/var/log/syslog` or `/var/log/messages` | General system messages |
| `/var/log/audit/audit.log` | auditd: file and syscall auditing, if enabled |
| `journalctl` | systemd journal (binary; query with the tool) |
| `/var/log/wtmp`, `btmp`, `lastlog` | Logins (`last`), failed logins (`lastb`) |

Typical `auth.log` lines (these are from the lab sample):

```text
Nov  2 09:00:05 web01 sshd[2101]: Failed password for root from 198.51.100.77 port 50003 ssh2
Nov  2 09:00:14 web01 sshd[2101]: Accepted password for root from 198.51.100.77 port 50007 ssh2
Nov  2 09:01:02 web01 useradd[2150]: new user: name=support9, UID=1005, GID=1005, home=/home/support9, shell=/bin/bash
Nov  2 09:01:20 web01 sudo:     root : TTY=pts/0 ; ... COMMAND=/usr/sbin/usermod -aG sudo support9
```

Read this as a story: guessing, success as root, new user, user given sudo. That is an intrusion.

Useful one-liners:

```bash
grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head   # top attacking IPs
journalctl -u ssh --since "1 hour ago"
journalctl -p err -b            # errors since boot
last -a | head ; lastb | head
```

### 2.4 Cron and systemd (persistence places)

- **cron** runs jobs on a schedule: `crontab -l`, `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.hourly/`. Attackers add a line that downloads and runs a script.
- **systemd** manages services. Units live in `/etc/systemd/system/` and `/lib/systemd/system/`. List: `systemctl list-units --type=service`. A new unit pointing at `/tmp/x` is a red flag.
- Other places: `~/.ssh/authorized_keys` (an attacker's key), `~/.bashrc`, `/etc/rc.local`, LD_PRELOAD files.

### 2.5 Hardening in short

Use SSH keys, turn off root login and password login, patch regularly, remove unused services, enable auditd, forward logs, and use a host firewall (`ufw`, `firewalld`, `nftables`).

### 2.6 Package managers: apt, dnf, snap and flatpak

Linux software normally comes from **repositories** through a package manager, not from downloaded installers. Each family has a low-level tool that installs one package file and a high-level tool that finds packages, resolves dependencies and talks to repositories.

| Family | Low-level tool and format | High-level tool | Repository config |
|---|---|---|---|
| Debian, Ubuntu | `dpkg`, `.deb` files | `apt` (`apt-get` in scripts) | `/etc/apt/sources.list` and `/etc/apt/sources.list.d/*.list` or `*.sources` |
| RHEL, Fedora, Rocky, Alma | `rpm`, `.rpm` files | `dnf` (`yum` is the older name; on current RHEL `yum` runs dnf) | `/etc/yum.repos.d/*.repo` |
| Any distribution (Ubuntu ships it by default) | `snap` packages from the Snap Store | `snap` | Store-managed; snaps refresh automatically |
| Any distribution (desktop apps) | Flatpak apps, often from Flathub | `flatpak` | `flatpak remotes` |

Everyday commands, side by side:

| Task | Debian / Ubuntu | RHEL / Fedora |
|---|---|---|
| Refresh the package lists | `sudo apt update` | `sudo dnf check-update` |
| Install all updates | `sudo apt upgrade` | `sudo dnf upgrade` |
| Install / remove | `sudo apt install nginx` / `sudo apt remove nginx` (`purge` also deletes config) | `sudo dnf install nginx` / `sudo dnf remove nginx` |
| List installed packages | `apt list --installed` or `dpkg -l` | `rpm -qa` or `dnf list --installed` (older dnf: `dnf list installed`) |
| Which package owns this file? | `dpkg -S /usr/bin/curl` | `rpm -qf /usr/bin/curl` |
| Which files did a package install? | `dpkg -L curl` | `rpm -ql curl` |
| Which repositories are enabled? | `apt-cache policy` | `dnf repolist` |
| What was done, and when? | `/var/log/apt/history.log` (section 2.8) | `dnf history` and `dnf history info <id>` |

Snap and Flatpak bundle an app with its libraries and run it in a sandbox:

- **snap**: `snap list`, `snap info <name>`, `snap changes` (recent installs and refreshes). Confinement is `strict` (sandboxed), `classic` (no sandbox, like a normal package) or `devmode` (for developers; the sandbox only logs). A `classic` or `devmode` snap on a server deserves a question.
- **flatpak**: `flatpak list`, `flatpak remotes`, `flatpak history`, and `flatpak info --show-permissions <app>` to see what the sandbox allows (home folder, network, devices).

### 2.7 Repositories, signing keys and why `curl | sudo bash` is a supply-chain risk

**How trust works.** apt checks a signed `Release`/`InRelease` file from the repository, which holds the hashes of the package lists, which hold the hashes of the packages. RPM packages are signed one by one, and dnf checks them when `gpgcheck=1` is set for the repository (`repo_gpgcheck=1` also checks the repository metadata). The trust anchor in both cases is a **public signing key** on your host. Whoever's key you trust can ship code that runs as root on your server: package install scripts (`preinst`/`postinst` in a `.deb`, `%post` in an `.rpm`) run as root.

**Adding a third-party repository the right way (Debian guidance):** download the key over HTTPS, store it (binary, not ASCII-armoured) in `/etc/apt/keyrings/`, and point only that repository at it with `Signed-By`. Do **not** put it in `/etc/apt/trusted.gpg.d/` or load it with `apt-key add` (apt-key is deprecated): keys there are trusted for **every** repository, so a vendor key could then sign a replacement `openssl` or `sudo` package. A fake example in the newer deb822 format:

```text
# /etc/apt/sources.list.d/vendor.sources   (FAKE vendor)
Types: deb
URIs: https://packages.vendor.example/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/vendor.gpg
```

**Red flags in a repository or install command:**

| You see | Why it is bad |
|---|---|
| `[trusted=yes]` in an apt source, `--allow-unauthenticated` | Turns off signature checks for that source or that run |
| `gpgcheck=0` in a `.repo` file, `dnf --nogpgcheck`, `rpm -i --nosignature` | Installs unsigned packages |
| A new key in `/etc/apt/trusted.gpg.d/` | Global trust for one vendor's key |
| A new file in `sources.list.d` or `yum.repos.d` that no change ticket explains | Someone changed where root code comes from |
| `snap install --dangerous` or `--devmode` | Unsigned snap, or no sandbox |
| `curl https://get.tool.example/install.sh \| sudo bash` | See below |

**Why `curl ... | sudo bash` is risky:** it runs whatever the server sends *at that moment*, as root, with no signature check. The server (or anyone who took it over, or a man-in-the-middle on a bad TLS setup) can send different content to `curl` than to a browser. A cut-off download can run half a script. Nothing lands in the package database, so `dpkg -V` and `rpm -V` cannot check it later. And many such scripts add a repository and a key, so one paste becomes a permanent trust change. Safer: download the script, read it, check a checksum or signature published on a separate channel, prefer the distribution's own package or the vendor's signed repository with `Signed-By`, and try it in a throwaway VM first.

ATT&CK names for this: **T1195.002 Compromise Software Supply Chain** (a poisoned package or repository) and **T1546.016 Installer Packages** (code in install scripts that runs with elevated rights).

### 2.8 Checking installed packages and reading install logs

**Integrity checks** compare files on disk with the package database:

```bash
sudo dpkg -V            # all packages (dpkg 1.17.2+); or: dpkg --verify openssh-server
sudo rpm -Va            # all packages; or: rpm -V openssh-server
```

Both print one line per file that **failed** a check (no output means no differences found). `dpkg -V` currently checks only the MD5 of file contents and prints it in rpm's format. `rpm -V` prints nine characters: `S` size, `M` mode, `5` digest, `D` device, `L` link, `U` user, `G` group, `T` mtime, `P` capabilities; `.` means the test passed and `?` means it could not be run. A `c` marks a configuration file. FAKE examples:

```text
S.5....T.  c /etc/ssh/sshd_config      # config file edited: normal, but check what changed
..5......    /usr/bin/ps               # a system binary's content changed: possible rootkit, investigate
??5??????    /usr/sbin/sshd            # dpkg -V style line: sshd content differs from the package
```

Limits: the reference hashes live in the **local** package database, so an attacker with root can change both the file and the database. For evidence, compare with a fresh copy of the package from the repository or check the disk offline, and rely on file integrity monitoring (AIDE, auditd rules, EDR). To check a downloaded package's signature before installing: `rpmkeys --checksig file.rpm` (or `rpm -K`); list trusted RPM keys with `rpmkeys --list` on newer releases or `rpm -q gpg-pubkey` on older ones.

**Where install activity is logged:**

| File or command | What it records |
|---|---|
| `/var/log/apt/history.log` (rotated to `history.log.N.gz`) | One block per apt run: `Start-Date`, `Commandline`, `Requested-By` (the user behind sudo, with UID), `Install`/`Upgrade`/`Remove` lines, `End-Date`. Unattended upgrades appear without `Requested-By` |
| `/var/log/apt/term.log` | The terminal output of each run, including install-script messages |
| `/var/log/dpkg.log` | Every dpkg status change, including a local `dpkg -i file.deb` that apt never saw |
| `/var/log/dnf.log` (plus `dnf.librepo.log`, `hawkey.log`; many systems also have `dnf.rpm.log`) | DNF 4 activity (RHEL 8 and 9, older Fedora) |
| `/var/log/dnf5.log` | DNF 5 activity (Fedora 41 and later, as reported; verify on your release) |
| `dnf history`, `dnf history info <id>` | DNF's own transaction database: the most reliable "who installed what" query on RHEL |
| `snap changes`, `journalctl -u snapd`; `flatpak history` | Snap and Flatpak activity |

A FAKE `history.log` block that continues the lab story (the attacker's `support9` user got sudo at 09:01):

```text
Start-Date: 2026-11-02  09:03:11
Commandline: apt-get install -y socat
Requested-By: support9 (1005)
Install: socat:amd64 (1.7.4.4-2)
End-Date: 2026-11-02  09:03:14
```

Two minutes after getting sudo, the new account installed `socat`, a relay tool often used for reverse shells. That line belongs in the incident timeline.

**How a SOC uses these logs:**

1. **Incident timeline:** what was installed or removed after the first bad login.
2. **Unauthorised tools on servers:** `nmap`, `masscan`, `socat`, `netcat`, `tor`, compilers on a production web server.
3. **Defence removal:** `Remove:` lines for `auditd` or the EDR agent.
4. **Trust changes:** new files in `/etc/apt/sources.list.d/`, `/etc/apt/keyrings/`, `/etc/apt/trusted.gpg.d/` or `/etc/yum.repos.d/` (watch them with auditd or FIM).
5. **Patch evidence:** `Upgrade:` lines with dates prove when a fix landed, for auditors and for "were we vulnerable on that day?".

**Getting them into the SIEM:** these files are not syslog, so they are not collected by default. Collect them as custom text logs (for Sentinel, an Azure Monitor Agent data collection rule into a custom `_CL` table; for Splunk, a forwarder `monitor` input), or use process events from auditd or an EDR. In EDR process data, `curl ... | bash` typed in a shell shows up as two sibling processes (`curl` and `bash`) under the same parent shell, while `bash -c "curl ... | bash"` shows the whole pipe in one command line, so hunt for both. Before trusting an AI-written query for this, check its table and column names ([06.08](../06-siem-sentinel-splunk/08-sentinel-tables-and-checking-ai-written-kql.md)).

## 3. From DBA to security

| You know | Security use |
|---|---|
| `oracle` OS user, `dba` group, file permissions on datafiles | Least privilege on the OS; who can read datafiles and backups |
| `cron` backup jobs, `systemctl` for listener | Persistence places; same tools, attacker view |
| `tail -f alert.log`, `listener.log` | `tail -f auth.log`, same instinct |
| `netstat -tulpn` to see the listener | `ss -tulpn` to see unexpected listeners |
| `top`, `iostat`, `vmstat` for tuning | Spot miners and abnormal load |

**Gap:** DBAs rarely look at SSH keys, SUID files or other people's cron jobs. Add those to your checklist.

## 4. Hands-on

The same lab as Lesson 2 parses a Linux `auth.log`. Run it (real output in [Lesson 2](02-windows-for-security-analysts.md#4-hands-on)):

```bash
.venv/Scripts/python cybersecurity-track/01-it-fundamentals/lab/demo.py
```

Rows with host `web01` come from the Linux log: a 6-failure burst from `198.51.100.77`, a success as `root` right after it, and a new user `support9`.

**Try in WSL (Ubuntu) or a VM, optional:**

```bash
sudo useradd -m trainee1        # then:
sudo grep useradd /var/log/auth.log | tail -3    # or: journalctl _COMM=useradd
ssh invaliduser@localhost       # fail on purpose, then find it in the log
```

On WSL, `systemd` and `auth.log` may be missing by default. If so, use a small Ubuntu VM or a free cloud trial.

**Package checks by hand (Ubuntu VM or WSL, optional):**

```bash
sudo apt install -y tree                       # make one entry, then read it back:
grep -B1 -A4 "install -y tree" /var/log/apt/history.log
grep " install " /var/log/dpkg.log | tail -3
dpkg -S "$(command -v ls)"                     # which package owns ls?
sudo dpkg -V coreutils && echo "no differences"
apt-cache policy | grep http | sort -u         # where packages come from
ls -l /etc/apt/sources.list.d/ /etc/apt/keyrings/ /etc/apt/trusted.gpg.d/ 2>/dev/null
```

On a Fedora or Rocky VM the same story is `sudo dnf install -y tree`, `dnf history info last`, `rpm -qf /usr/bin/ls`, `sudo rpm -V coreutils` and `dnf repolist`. Write down every repository and key you find and say who should have added it.

## 5. Practice platforms

- **TryHackMe:** *Cyber Security 101* includes Linux fundamentals. Search for "Linux Fundamentals" and "Linux Privilege Escalation" (the second one is later, in pentest basics).
- **OverTheWire Bandit** (free wargame) builds command-line skill.
- **HTB Academy:** search for the "Linux Fundamentals" module.

## 6. Three realistic scenarios

1. **SSH brute force that worked.** `auth.log` shows 6 failures then `Accepted password for root`. *Investigate:* commands run after login (`history`, auditd, `/var/log/auth.log`), new users, new keys, cron. *Do:* isolate, rotate credentials, rebuild from a known good image, disable root and password SSH.
2. **Crypto-miner.** Cloud VM CPU is at 100%. `ps` shows `./kworker` in `/tmp`. *Investigate:* parent process, network connections (`ss`), the cron entry that restarted it. *Do:* kill, remove persistence, find the entry point (weak password, exposed service), rebuild.
3. **Odd sudoers change.** A file appears in `/etc/sudoers.d/` with `ALL=(ALL) NOPASSWD:ALL` for a service account. *Investigate:* who created it and when (file time, auth.log). *Do:* remove it and review change control and who has root.

## 7. Common mistakes

- Reading only `auth.log` on a host that uses journald only. Know your distribution.
- Forgetting log rotation: older events are in `auth.log.1` and `.gz` files (`zgrep`).
- Using `chmod -R 777` to "fix" a permission issue.
- Not noticing time zones. Logs are often in UTC. Syslog lines have no year.
- Deleting evidence while cleaning up. Copy first, then act.
- Reading only `apt/history.log`: a local `dpkg -i` or `rpm -i` and a `curl | bash` install never appear there. Check `dpkg.log`, process events and the file system too.
- Trusting a clean `dpkg -V` / `rpm -V` on a host where the attacker had root. The reference hashes are on the same disk.
- "Fixing" a failed install with `[trusted=yes]`, `gpgcheck=0` or a key dropped into `trusted.gpg.d`.

## 8. Interview questions

<details><summary><b>Q1. Where do you look for SSH logins on Ubuntu and on RHEL?</b></summary>
`/var/log/auth.log` on Ubuntu/Debian and `/var/log/secure` on RHEL family. Also `journalctl -u ssh` (or `sshd`).
</details>

<details><summary><b>Q2. What does permission 750 mean?</b></summary>
Owner read/write/execute (7), group read/execute (5), others nothing (0).
</details>

<details><summary><b>Q3. How do you find accounts with root power?</b></summary>
Look for UID 0 in `/etc/passwd`, and for users in the `sudo` or `wheel` group and entries in `/etc/sudoers` and `/etc/sudoers.d/`.
</details>

<details><summary><b>Q4. What is the SUID bit and why does it matter?</b></summary>
It makes a program run with its owner's rights, often root. A wrong SUID binary can give privilege escalation. Audit with `find / -perm -4000`.
</details>

<details><summary><b>Q5. Name four Linux persistence methods.</b></summary>
Cron jobs, systemd units, SSH `authorized_keys`, shell startup files (`.bashrc`). Also new users and LD_PRELOAD.
</details>

<details><summary><b>Q6. How do you see which process listens on a port?</b></summary>
`ss -tulpn` (or `netstat -tulpn`, `lsof -i`). Compare to what should be running.
</details>

<details><summary><b>Q7. What is journalctl?</b></summary>
The tool to query the systemd journal. Example: `journalctl -u ssh --since yesterday` or `journalctl -p err -b`.
</details>

<details><summary><b>Q8. How would you list the top source IPs of failed SSH logins?</b></summary>
Grep "Failed password" in auth.log, extract the IP field, then `sort | uniq -c | sort -rn`.
</details>

<details><summary><b>Q9. Scenario: root logged in over SSH from an unknown IP at 03:00. Steps?</b></summary>
Check for earlier failures from the same IP, review commands and file changes, look for new users, keys and cron jobs, isolate the host, rotate secrets, and plan a rebuild.
</details>

<details><summary><b>Q10. Why disable SSH password login?</b></summary>
Passwords can be guessed or sprayed. Keys are far harder to brute force. Combine with MFA or a bastion host.
</details>

<details><summary><b>Q11. What is auditd?</b></summary>
The Linux audit framework. It records system calls, file access and changes by rules you set. It is the closest match to an Oracle audit policy at OS level.
</details>

<details><summary><b>Q12. apt vs dpkg, and dnf vs rpm?</b></summary>
`dpkg` and `rpm` install, remove and query single package files and keep the local package database. `apt` and `dnf` sit on top: they talk to repositories, resolve dependencies and call the low-level tool. A `.deb` installed with `dpkg -i` is not in apt's history log, only in `dpkg.log`.
</details>

<details><summary><b>Q13. How do you find which package a suspicious file belongs to, and whether it was changed?</b></summary>
`dpkg -S /path` or `rpm -qf /path` for the owner (no owner at all is itself suspicious for a file in `/usr/bin`). Then `dpkg -V <package>` or `rpm -V <package>`: a `5` in the output means the content differs from the package. Remember the reference is the local database, so confirm against a fresh package if the host may be rooted.
</details>

<details><summary><b>Q14. Why is `curl https://... | sudo bash` a risk, and what do you do instead?</b></summary>
It runs unsigned code as root, exactly as the server sends it at that moment, with no package database record, and it often adds a repository and key for good. Instead: download, read and verify the script against a separately published checksum or signature, or use the distribution package or the vendor's signed repository, and test in a throwaway VM.
</details>

<details><summary><b>Q15. What is wrong with putting a vendor key in `/etc/apt/trusted.gpg.d/`?</b></summary>
Keys there are trusted for every repository, so that vendor (or whoever steals its key) could sign packages that replace core system packages. Store it in `/etc/apt/keyrings/` and reference it with `Signed-By` only from that vendor's source entry.
</details>

<details><summary><b>Q16. Scenario: after an SSH intrusion, how do you find what the attacker installed?</b></summary>
Read `/var/log/apt/history.log` (and rotated `.gz` files) or `dnf history` from the first bad login onward: look at `Commandline` and `Requested-By`. Add `dpkg.log` for local installs, new repository and key files, `snap changes`, and EDR or auditd process events for `curl`/`wget` piped to a shell. Then verify core binaries with `dpkg -V`/`rpm -Va` and against known-good packages.
</details>

<details><summary><b>Q17. snap `strict` vs `classic` confinement?</b></summary>
`strict` runs the app in a sandbox with only the access its interfaces allow. `classic` gives it normal, unconfined access to the system, like a traditional package, so it needs the same trust as any root-installed software.
</details>

## 9. Checklist

- [ ] I can read an `auth.log` line and name the user, IP and result.
- [ ] I know the five persistence places on Linux.
- [ ] I can use `ss`, `ps`, `journalctl`, `last` and `lastb`.
- [ ] I ran the lab and found the `web01` findings.
- [ ] I can install, list, update and remove packages with apt and dnf, and find which package owns a file.
- [ ] I can add a third-party repository with `Signed-By` and explain why `trusted.gpg.d`, `[trusted=yes]` and `curl | sudo bash` are red flags.
- [ ] I can read `dpkg -V` / `rpm -V` output and say what it cannot prove.
- [ ] I know where apt, dpkg, dnf, snap and flatpak record installs, and how I would get those logs into a SIEM.
- [ ] I answered the questions without looking.

## 10. References

- Ubuntu and RHEL documentation on logging; `man sshd_config`, `man journalctl`
- CIS Benchmarks for Linux: https://www.cisecurity.org/cis-benchmarks
- MITRE ATT&CK Linux techniques: https://attack.mitre.org/matrices/enterprise/linux/
- `man dpkg` (`--verify`, `--search`, `--listfiles`, `/var/log/dpkg.log`): the Debian manual pages site, page dpkg(1)
- Debian wiki page *DebianRepository/UseThirdParty* (using third-party repositories safely: `/etc/apt/keyrings`, `Signed-By`)
- `man rpm` (verify output characters) and `man rpmkeys` (`--checksig`, `--list`): the RPM project's manual pages, rpm(8) and rpmkeys(8)
- DNF configuration reference (`gpgcheck`, `repo_gpgcheck`, log files): https://dnf.readthedocs.io/en/latest/conf_ref.html
- The Flatpak documentation's command reference and the snap documentation from Canonical (`snap` confinement)
- MITRE ATT&CK T1195.002 and T1546.016: https://attack.mitre.org/techniques/T1195/002/ and https://attack.mitre.org/techniques/T1546/016/
- Next: [Virtualization, containers and cloud](04-virtualization-containers-cloud-basics.md)
