# tools: repository helpers

| File | Purpose |
|---|---|
| [`leak_scan.py`](leak_scan.py) | Finds values that look like they came from a real environment (GUIDs, e-mail addresses, public IPs, hostnames, internal names, your private denylist) before you push |
| [`leak_scan_allowlist.txt`](leak_scan_allowlist.txt) | Public references the scan should accept (standards bodies, vendor documentation, well-known resolvers) |
| [`test_leak_scan.py`](test_leak_scan.py) | Tests with FAKE values built at runtime, in temporary folders and temporary git repositories |

```bash
.venv/Scripts/python -m pytest tools -p no:cacheprovider        # 53 tests
```

## Why a leak scan

This repository is public teaching material written by someone who also works in a real SOC. The rule is simple: **only reserved test values go in** (`example.com` / `.net` / `.org`, `.example`, `.test`, `.invalid`, `.localhost`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `00000000-0000-0000-0000-000000000000`-style GUIDs, documentation account ids). Notes copied from work can carry a tenant id, a hostname or an analyst's e-mail by accident. The scan catches the common shapes; the private denylist catches the names only you know.

## Usage

```bash
.venv/Scripts/python tools/leak_scan.py                    # every git-tracked file
.venv/Scripts/python tools/leak_scan.py --summary --show-values
.venv/Scripts/python tools/leak_scan.py cybersecurity-track/08-vulnerability-management
.venv/Scripts/python tools/leak_scan.py --staged           # what the next commit will contain
.venv/Scripts/python tools/leak_scan.py --since origin/main # files changed since origin/main, as committed
.venv/Scripts/python tools/leak_scan.py --flag private --flag cgnat   # also report RFC 1918 and 100.64/10
.venv/Scripts/python tools/leak_scan.py --strict           # switch off the placeholder heuristics
```

Output is `path:line: [category] masked preview`. The matched value is masked (first two and last two characters), so the scan output is safe to paste into a ticket. Exit code: `0` clean, `1` findings, `2` configuration error (for example a denylist inside the repo).

| Category | Reported when | Not reported |
|---|---|---|
| `guid` | A GUID that looks random | All zeros, one repeated digit, ten or more zeros, `123e4567-e89b-12d3-a456-426614174000`, entries in the allowlist |
| `email` | A domain outside the reserved / test names and the allowlist | `@example.com`, `@x.example`, `@x.test`, SSH algorithm names such as `aes256-gcm@openssh.com` |
| `ip` | IPv4 / IPv6 outside the allowed ranges | Documentation, private, loopback, link-local, CGNAT, benchmarking, multicast and reserved ranges (default), allowlisted resolvers, patterned values such as `1.2.3.4` or a version like `2.5.10.1` |
| `hostname` | An FQDN with a common TLD (or any URL host) not under a reserved name or the allowlist | `.example`, `.test`, `.invalid`, `.localhost`, `example.com` family, names with an `example` label, code such as `os.path` or `self.org` |
| `internal` | Names under `.local`, `.corp`, `.lan`, `.internal`, `.intranet`, `.home.arpa` | Allowlisted well-known names (`metadata.google.internal`, `host.docker.internal`, `*.svc.cluster.local`) |
| `denylist` | Any term from your private denylist | |

To accept one line on purpose (for example a lesson that teaches "172.32.0.1 is **not** private"), add `leak-scan: ignore` to that line with a short reason. Use it rarely; prefer changing the value to a reserved one.

## The allowlist (in the repo) and the denylist (outside it)

- **Allowlist** (`tools/leak_scan_allowlist.txt`) is public. Entries are `domain:` (a domain and all its subdomains), `host:` (one exact host, used for shared cloud suffixes such as `s3.amazonaws.com`, where a subdomain can name a tenant), `ip:`, `email:`, `guid:` and `path:` (skip a file). Add only public references. **Never** add your organisation here.
- **Denylist** is private. Put your real organisation names, tenant ids, domains and hostnames in a text file **outside** the repository, one per line (`re:` prefix for a regex, `#` for comments), and point the environment variable at it:

  ```bash
  export LEAK_SCAN_DENYLIST="$HOME/.config/leak-scan/denylist.txt"        # Git Bash / Linux / macOS
  $env:LEAK_SCAN_DENYLIST = "$HOME\.config\leak-scan\denylist.txt"        # PowerShell
  ```

  The tool refuses a denylist path inside the repository (exit code 2), so the file cannot be committed by mistake. Matches are masked in the output.

## Use it as a git hook (install it yourself)

Nothing in this repo installs a hook for you. Hooks live in your own `.git/hooks/` folder and are not versioned. If you want one, copy the script below to `.git/hooks/pre-push` (no extension) and make it executable (`chmod +x .git/hooks/pre-push` in Git Bash). It scans only the files changed in the commits you are pushing, as they are in those commits.

```sh
#!/bin/sh
# pre-push: block the push if leak_scan finds real-looking values in the pushed commits.
zero=0000000000000000000000000000000000000000
PY=".venv/Scripts/python"; [ -x "$PY" ] || PY=".venv/bin/python"; [ -x "$PY" ] || PY=python3
while read local_ref local_sha remote_ref remote_sha; do
  [ "$local_sha" = "$zero" ] && continue                     # deleting a remote branch
  if [ "$remote_sha" = "$zero" ]; then
    base=$(git merge-base "$local_sha" origin/main 2>/dev/null) || base=""
    if [ -n "$base" ]; then
      "$PY" tools/leak_scan.py --since "$base" --until "$local_sha" || exit 1
    else
      "$PY" tools/leak_scan.py || exit 1                     # first push: scan everything
    fi
  else
    "$PY" tools/leak_scan.py --since "$remote_sha" --until "$local_sha" || exit 1
  fi
done
exit 0
```

For a pre-commit hook instead, `.git/hooks/pre-commit` can be two lines: `#!/bin/sh` and `.venv/Scripts/python tools/leak_scan.py --staged`.

Limits to keep in mind:

- A local hook can be skipped (`git push --no-verify`), and it only exists on your machine. Run the same command in CI if more people contribute.
- The scan sees shapes, not meaning. A real hostname typed as `vpn01 dot yourcompany` passes. The denylist is the control for names you know.
- Git history keeps everything ever committed. If a real value was pushed, removing it in a new commit is not enough: rotate what can be rotated, and rewrite history only with care.
- Placeholder heuristics can hide a real value that happens to look patterned. `--strict` switches them off for a periodic full review.

## Baseline on this repository

The first full run (`--summary`) over the tracked files on 2026-12-28 reported **49 findings in 39 files** (`hostname` 15, `ip` 15, `internal` 12, `guid` 7). None was a leak, and all were fixed the same day, so the scan now reports **0 findings**:

- Look-alike and attacker domains on registrable names became reserved ones (`acme.example`, `notacme.example`, `evil-example.test`, `notportal.example`, `evilintel.example.com`).
- Fake internal names moved under reserved names (`db01.example.internal`, `registry.internal.example`, `orders-api.internal.example`, `internal-admin.corp.example`; defanged lure links now defang every dot).
- SBOM / AIBOM serial numbers are deterministic, obviously fake UUIDs (`00000000-0000-4000-8000-...`): fixtures use fixed values, and the three lab generators derive the last group from a SHA-256 of the content.
- Kept on purpose: `172.32.0.1` and `203.0.114.0` (addresses just outside a reserved range) and two generic cloud service names, as `ip:` / `host:` allowlist entries with a reason; the two fake *public* addresses in the MCP tool-security lab carry `leak-scan: ignore`, because its SSRF guard needs `is_global` addresses and documentation ranges are not global.

Keep it at zero, so a real leak stands out.
