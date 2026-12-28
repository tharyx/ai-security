"""Leak scan: find things in the repo that look like they came from a REAL environment.

Run it before every push (see tools/README.md for a pre-push hook you can install yourself):

    python tools/leak_scan.py                 # every git-tracked file
    python tools/leak_scan.py --staged        # only what is staged for the next commit
    python tools/leak_scan.py --since origin/main
    python tools/leak_scan.py path/to/dir_or_file ...
    python tools/leak_scan.py --summary       # counts only

What it looks for (each finding gets a category):

    guid        GUIDs that are not obvious placeholders (all zeros, one repeated digit, 1234...)
    email       e-mail addresses outside reserved / test domains
    ip          IPv4 / IPv6 addresses outside documentation, private, loopback and other
                reserved ranges (which ranges are allowed is configurable with --flag)
    hostname    FQDNs that are not under a reserved TLD (.example .test .invalid .localhost)
                or the example.com / example.net / example.org family, and not allowlisted
    internal    names under internal-looking suffixes (.local .corp .lan .internal .intranet
                .home.arpa): real internal hostnames usually look like this
    denylist    a term from YOUR private denylist (real org names, tenant ids, hostnames)

Allowlist: tools/leak_scan_allowlist.txt (public references such as github.com or nist.gov).
Private denylist: a file OUTSIDE the repo, path given in the LEAK_SCAN_DENYLIST environment
variable. The tool refuses a denylist path inside the repository, so it cannot be committed.

Placeholder heuristics (switch them off with --strict): GUIDs with few distinct digits or many
zeros, patterned IPv4 (every octet <= 20, all octets equal, x.y.0.0), names with an "example"
label (ci.example.internal), and code-like names (self.org, os.path).

Inline suppression: put "leak-scan: ignore" on a line to skip it (say why next to it).

Exit codes: 0 = no findings, 1 = findings, 2 = configuration or usage error.
Standard library only.
"""

from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import os
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
DEFAULT_ALLOWLIST = TOOLS_DIR / "leak_scan_allowlist.txt"
DENYLIST_ENV = "LEAK_SCAN_DENYLIST"
IGNORE_MARK = "leak-scan: ignore"

BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".whl", ".pyc",
              ".exe", ".dll", ".so", ".woff", ".woff2", ".ttf", ".mp3", ".mp4", ".wav", ".docx",
              ".xlsx", ".pptx"}
MAX_FILE_BYTES = 5_000_000

# ---------------------------------------------------------------- reserved names and ranges

RESERVED_TLDS = {"example", "test", "invalid", "localhost"}            # RFC 2606 / RFC 6761
RESERVED_DOMAINS = {"example.com", "example.net", "example.org"}       # RFC 2606
INTERNAL_SUFFIXES = ("local", "corp", "lan", "internal", "intranet", "home.arpa", "localdomain")

IP_CATEGORIES: dict[str, list[str]] = {
    "documentation": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
                      "3fff::/20"],
    "private": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"],
    "loopback": ["127.0.0.0/8", "::1/128"],
    "link-local": ["169.254.0.0/16", "fe80::/10"],
    "unspecified": ["0.0.0.0/8", "::/128"],
    "cgnat": ["100.64.0.0/10"],
    "benchmarking": ["198.18.0.0/15", "2001:2::/48"],
    "multicast": ["224.0.0.0/4", "ff00::/8"],
    "reserved": ["240.0.0.0/4"],                      # includes 255.255.255.255 and netmasks
}
_IP_NETS = {k: [ipaddress.ip_network(n) for n in v] for k, v in IP_CATEGORIES.items()}

# TLDs that are also common words or file extensions: a bare "x.app" or "x.py" is far more
# likely code than a hostname, so these are only trusted inside a URL or an e-mail address.
AMBIGUOUS_TLDS = {"app", "dev", "ai", "io", "cloud", "me", "ly", "sh", "it", "in", "is", "so",
                  "no", "to", "at", "be", "us", "id", "tv", "cc", "py", "md", "rs", "pl", "ps",
                  "js", "ts", "go", "do", "am", "pm", "ms", "la", "my", "py", "ml", "mk", "cs",
                  "sql", "zip", "mov", "run", "new", "page", "one", "fit", "art", "law", "bot",
                  "data", "info", "name", "pro", "tech", "site", "online", "live", "news",
                  "blog", "shop", "store", "top", "xyz", "eu", "ca", "de", "fr", "ch", "nl",
                  "es", "se", "fi", "dk", "cn", "jp", "kr", "ru", "br", "au", "nz", "za", "ie",
                  "ar", "mx", "tr", "gr", "pt", "ro", "hu", "cz", "sk", "at", "il", "ae", "sg",
                  "hk", "tw", "ua", "uk", "gg", "gl", "fm", "ws", "im", "re", "si", "lt", "lv",
                  "ee", "by", "kz", "ng", "ke", "eg", "pk", "bd", "lk", "np", "vn", "th", "ph",
                  "co"}
# TLDs we accept as "this is a hostname" even outside a URL.
STRONG_TLDS = {"com", "net", "org", "gov", "edu", "mil", "int", "biz", "arpa"}
# Known TLDs (a short, offline list). A match whose last label is not in here is ignored.
KNOWN_TLDS = STRONG_TLDS | AMBIGUOUS_TLDS | RESERVED_TLDS | set(INTERNAL_SUFFIXES) | {"arpa"}
# First labels that mean "this is an attribute access in code", not a hostname.
CODE_NAMES = {"self", "cls", "this", "os", "sys", "args", "obj", "ctx", "request", "response",
              "config", "cfg", "settings", "app", "np", "pd", "m", "e", "x", "f", "p", "r"}
# Last labels that are almost always file names or code, never hostnames.
CODE_SUFFIXES = {"py", "md", "rs", "sh", "ps", "js", "ts", "pl", "cs", "ml", "zip", "sql"}

# ---------------------------------------------------------------- regexes

RE_GUID = re.compile(r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                     r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])")
RE_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]*@"
                      r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})"
                      r"(?![\w-])")
RE_IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                     r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w]|\.\d)")
RE_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
RE_URL_HOST = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^/\s@]+@)?([A-Za-z0-9.-]+)")
RE_HOST = re.compile(r"(?<![\w@./-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                     r"[A-Za-z]{2,24})(?![\w-]|\.\w|\()")

# Placeholders that appear in RFCs, docs and tutorials (123e4567-... is the RFC 4122 example).
_SEQUENTIAL_GUIDS = {"123e4567-e89b-12d3-a456-426614174000",
                     "12345678-1234-1234-1234-123456789012", "12345678-1234-5678-1234-567812345678",
                     "01234567-89ab-cdef-0123-456789abcdef", "12345678-90ab-cdef-1234-567890abcdef",
                     "abcdef01-2345-6789-abcd-ef0123456789"}


# ---------------------------------------------------------------- data model

@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    category: str
    value: str
    preview: str

    def render(self) -> str:
        return f"{self.path}:{self.line}: [{self.category}] {self.preview}"


@dataclass
class Config:
    allow_domains: set[str] = field(default_factory=set)
    allow_ips: set[str] = field(default_factory=set)
    allow_emails: set[str] = field(default_factory=set)
    allow_guids: set[str] = field(default_factory=set)
    allow_hosts: set[str] = field(default_factory=set)          # exact host match only
    skip_paths: list[str] = field(default_factory=list)
    allowed_ip_categories: set[str] = field(default_factory=lambda: set(IP_CATEGORIES))
    deny_terms: list[str] = field(default_factory=list)
    deny_regexes: list[re.Pattern] = field(default_factory=list)
    strict: bool = False                     # True = switch off the placeholder heuristics


class ConfigError(Exception):
    pass


# ---------------------------------------------------------------- masking

def mask(value: str) -> str:
    """Keep the first two and last two characters; star the rest (short values fully)."""
    if len(value) <= 6:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def masked_preview(line: str, spans: list[tuple[int, int]], width: int = 100) -> str:
    out, last = [], 0
    for start, end in sorted(spans):
        out.append(line[last:start])
        out.append(mask(line[start:end]))
        last = end
    out.append(line[last:])
    text = "".join(out).strip()
    return text if len(text) <= width else text[: width - 3] + "..."


# ---------------------------------------------------------------- classifiers

def is_placeholder_guid(guid: str) -> bool:
    g = guid.lower()
    hexchars = g.replace("-", "")
    if g in _SEQUENTIAL_GUIDS:
        return True
    if len(set(hexchars)) <= 6:                 # 00000000-..., 11111111-..., 00000003-0000-...c000
        return True
    if hexchars.count("0") >= 10:                # a random GUID has about two zeros
        return True
    groups = g.split("-")
    if all(len(set(grp)) == 1 for grp in groups):  # aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
        return True
    if "deadbeef" in hexchars or "cafebabe" in hexchars:
        return True
    return False


def is_patterned_ip(addr: ipaddress._BaseAddress) -> bool:
    """IPv4 values people type as examples, network boundaries or version numbers:
    every octet <= 20 (1.2.3.4, 2.2.2.2, 3.3.1.2), all four octets equal, or x.y.0.0."""
    if addr.version != 4:
        return False
    o = [int(x) for x in str(addr).split(".")]
    return all(v <= 20 for v in o) or len(set(o)) == 1 or o[2:] == [0, 0]


def ip_category(addr: ipaddress._BaseAddress) -> str | None:
    for name, nets in _IP_NETS.items():
        if any(addr.version == n.version and addr in n for n in nets):
            return name
    return None


def domain_matches(host: str, domains: set[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def host_class(host: str, cfg: Config) -> str | None:
    """None = fine; 'hostname' or 'internal' = finding."""
    h = host.lower().rstrip(".")
    labels = h.split(".")
    if len(labels) < 2 or h in INTERNAL_SUFFIXES:     # a bare suffix such as home.arpa
        return None
    tld = labels[-1]
    if tld in RESERVED_TLDS or domain_matches(h, RESERVED_DOMAINS):
        return None
    if h in cfg.allow_hosts or domain_matches(h, cfg.allow_domains):
        return None
    if not cfg.strict:
        if "example" in labels[:-1]:            # ci.example.internal, shop.example.co.uk
            return None
        if len(labels) <= 3 and labels[0] in CODE_NAMES:   # self.org, self.router.local
            return None
    if any(h.endswith("." + s) for s in INTERNAL_SUFFIXES):
        return "internal"
    return "hostname"


# ---------------------------------------------------------------- config loading

def load_allowlist(path: Path, cfg: Config) -> None:
    if not path.exists():
        raise ConfigError(f"allowlist not found: {path}")
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        kind, _, value = line.partition(":")
        kind, value = kind.strip().lower(), value.strip()
        if not value:
            raise ConfigError(f"bad allowlist line (want kind:value): {raw!r}")
        if kind == "domain":
            cfg.allow_domains.add(value.lower())
        elif kind == "ip":
            cfg.allow_ips.add(str(ipaddress.ip_address(value)))
        elif kind == "email":
            cfg.allow_emails.add(value.lower())
        elif kind == "host":
            cfg.allow_hosts.add(value.lower().rstrip("."))
        elif kind == "guid":
            cfg.allow_guids.add(value.lower())
        elif kind == "path":
            cfg.skip_paths.append(value)
        else:
            raise ConfigError(f"unknown allowlist kind {kind!r} in line {raw!r}")


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def load_denylist(path: Path, repo_root: Path, cfg: Config) -> None:
    """Private terms (real org names, tenant ids, hostnames). Must live OUTSIDE the repo."""
    real = Path(os.path.realpath(path))
    if _is_inside(real, Path(os.path.realpath(repo_root))):
        raise ConfigError(f"refusing denylist inside the repository ({path}): keep it outside "
                          "the repo so it can never be committed")
    if not real.exists():
        raise ConfigError(f"denylist not found: {path}")
    for raw in real.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("re:"):
            cfg.deny_regexes.append(re.compile(line[3:], re.IGNORECASE))
        else:
            cfg.deny_terms.append(line.lower())


# ---------------------------------------------------------------- scanning

def scan_line(line: str, cfg: Config) -> list[tuple[str, str, int, int]]:
    """Return (category, value, start, end) for one line of text."""
    hits: list[tuple[str, str, int, int]] = []
    taken: list[tuple[int, int]] = []

    def add(cat: str, value: str, start: int, end: int) -> None:
        hits.append((cat, value, start, end))
        taken.append((start, end))

    def overlaps(start: int, end: int) -> bool:
        return any(s < end and start < e for s, e in taken)

    low = line.lower()
    for term in cfg.deny_terms:
        pos = low.find(term)
        while pos != -1:
            add("denylist", line[pos:pos + len(term)], pos, pos + len(term))
            pos = low.find(term, pos + len(term))
    for rx in cfg.deny_regexes:
        for m in rx.finditer(line):
            if m.end() > m.start():
                add("denylist", m.group(0), m.start(), m.end())

    for m in RE_GUID.finditer(line):
        g = m.group(0)
        if overlaps(m.start(), m.end()) or g.lower() in cfg.allow_guids:
            continue
        if not cfg.strict and is_placeholder_guid(g):
            continue
        add("guid", g, m.start(), m.end())

    for m in RE_EMAIL.finditer(line):
        addr, dom = m.group(0), m.group(1)
        if overlaps(m.start(), m.end()):
            continue
        if dom.lower().split(".")[-1] in CODE_SUFFIXES | {"default", "enum", "description"} \
                or dom.lower().split(".")[-1] not in KNOWN_TLDS:
            continue
        if addr.lower() in cfg.allow_emails or host_class(dom, cfg) is None:
            taken.append((m.start(), m.end()))
            continue
        add("email", addr, m.start(), m.end())

    for rx in (RE_IPV4, RE_IPV6):
        for m in rx.finditer(line):
            text = m.group(0)
            if overlaps(m.start(), m.end()):
                continue
            if rx is RE_IPV6 and (not re.search(r"\d", text) or text.count(":") < 2
                                  or ("::" not in text and text.count(":") != 7)
                                  or len([g for g in text.split(":") if g]) < 3):
                continue
            try:
                addr = ipaddress.ip_address(text)
            except ValueError:
                continue
            cat = ip_category(addr)
            if (cat in cfg.allowed_ip_categories) or str(addr) in cfg.allow_ips \
                    or (not cfg.strict and is_patterned_ip(addr)):
                taken.append((m.start(), m.end()))
                continue
            add("ip", text, m.start(), m.end())

    url_spans: list[tuple[int, int]] = []
    for m in RE_URL_HOST.finditer(line):
        host = m.group(1).rstrip(".")
        start, end = m.start(1), m.start(1) + len(host)
        url_spans.append((start, end))
        if overlaps(start, end) or "." not in host:
            continue
        try:
            ipaddress.ip_address(host)
            continue                                    # IPs are handled above
        except ValueError:
            pass
        if host.split(".")[-1].lower() not in KNOWN_TLDS:
            continue
        cls = host_class(host, cfg)
        if cls:
            add(cls, host, start, end)
        else:
            taken.append((start, end))

    for m in RE_HOST.finditer(line):
        host = m.group(1)
        if overlaps(m.start(1), m.end(1)):
            continue
        if any(s <= m.start(1) < e for s, e in url_spans):
            continue
        tld = host.split(".")[-1].lower()
        internal = any(host.lower().endswith("." + s) for s in INTERNAL_SUFFIXES)
        if tld not in STRONG_TLDS and not internal and tld not in RESERVED_TLDS:
            continue                                     # ambiguous / unknown: code, not a host
        cls = host_class(host, cfg)
        if cls:
            add(cls, host, m.start(1), m.end(1))
    return hits


def scan_text(path: str, text: str, cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    for n, line in enumerate(text.splitlines(), 1):
        if IGNORE_MARK in line:
            continue
        hits = scan_line(line, cfg)
        if not hits:
            continue
        spans = [(s, e) for _, _, s, e in hits]
        preview = masked_preview(line, spans)
        for cat, value, _, _ in hits:
            findings.append(Finding(path, n, cat, value, preview))
    return findings


def read_text(path: Path) -> str | None:
    if path.suffix.lower() in BINARY_EXT:
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > MAX_FILE_BYTES or b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def skipped(rel: str, cfg: Config) -> bool:
    rel = rel.replace("\\", "/")
    return any(fnmatch.fnmatch(rel, pat) for pat in cfg.skip_paths)


# ---------------------------------------------------------------- git helpers

def git(repo: Path, *args: str) -> str:
    res = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    if res.returncode != 0:
        raise ConfigError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout


def repo_root(start: Path) -> Path:
    try:
        return Path(git(start, "rev-parse", "--show-toplevel").strip())
    except (ConfigError, FileNotFoundError):
        return TOOLS_DIR.parent


def tracked_files(repo: Path) -> list[str]:
    return [p for p in git(repo, "ls-files", "-z").split("\0") if p]


def staged_files(repo: Path) -> list[str]:
    out = git(repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    return [p for p in out.split("\0") if p]


def changed_since(repo: Path, ref: str, until: str = "HEAD") -> list[str]:
    out = git(repo, "diff", "--name-only", "--diff-filter=ACMR", "-z", f"{ref}...{until}")
    return [p for p in out.split("\0") if p]


def staged_blob(repo: Path, rel: str, rev: str = "") -> str | None:
    """Content of rel in the index (rev="") or in a commit (rev="<sha>")."""
    if Path(rel).suffix.lower() in BINARY_EXT:
        return None
    res = subprocess.run(["git", "-C", str(repo), "show", f"{rev}:{rel}"], capture_output=True)
    if res.returncode != 0 or b"\x00" in res.stdout[:8192]:
        return None
    return res.stdout.decode("utf-8", errors="replace")


def walk(paths: list[Path], repo: Path) -> list[str]:
    out = []
    for p in paths:
        p = p.resolve()
        files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file()
                                         and ".git" not in f.parts and ".venv" not in f.parts
                                         and "__pycache__" not in f.parts]
        for f in files:
            try:
                out.append(f.relative_to(repo.resolve()).as_posix())
            except ValueError:
                out.append(f.as_posix())
    return out


# ---------------------------------------------------------------- reporting

def summarize(findings: list[Finding]) -> dict:
    return {
        "total": len(findings),
        "files": len({f.path for f in findings}),
        "by_category": Counter(f.category for f in findings).most_common(),
        "top_files": Counter(f.path for f in findings).most_common(10),
        "top_values": Counter((f.category, f.value.lower()) for f in findings).most_common(15),
    }


def build_config(args: argparse.Namespace, repo: Path) -> Config:
    cfg = Config(strict=args.strict)
    load_allowlist(Path(args.allowlist), cfg)
    if args.flag:
        unknown = set(args.flag) - set(IP_CATEGORIES)
        if unknown:
            raise ConfigError(f"unknown IP categories for --flag: {sorted(unknown)}")
        cfg.allowed_ip_categories -= set(args.flag)
    deny = os.environ.get(DENYLIST_ENV)
    if deny:
        load_denylist(Path(deny), repo, cfg)
    return cfg


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Find real-looking identifiers before you push.")
    ap.add_argument("paths", nargs="*", help="files or folders (default: all git-tracked files)")
    ap.add_argument("--staged", action="store_true", help="scan staged content only")
    ap.add_argument("--since", metavar="REF",
                    help="scan files changed in REF...UNTIL, as committed in UNTIL")
    ap.add_argument("--until", metavar="REF", default="HEAD", help="end of --since (default HEAD)")
    ap.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST))
    ap.add_argument("--flag", action="append", metavar="IP_CATEGORY",
                    help=f"also report these IP ranges ({', '.join(IP_CATEGORIES)}); repeatable")
    ap.add_argument("--strict", action="store_true",
                    help="switch off the placeholder heuristics (patterned GUIDs and IPs, "
                         "code-like names, names with an 'example' label)")
    ap.add_argument("--summary", action="store_true", help="print counts only")
    ap.add_argument("--show-values", action="store_true",
                    help="in --summary, list the most common (masked) values")
    ap.add_argument("--max", type=int, default=200, help="max findings to print (default 200)")
    ap.add_argument("--repo", default=".", help="repository root (default: current folder)")
    args = ap.parse_args(argv)

    repo = repo_root(Path(args.repo))
    try:
        cfg = build_config(args, repo)
        if args.staged:
            rels, reader = staged_files(repo), (lambda r: staged_blob(repo, r))
        elif args.since:
            rels = changed_since(repo, args.since, args.until)
            reader = (lambda r: staged_blob(repo, r, args.until))
        else:
            if args.paths:
                rels = walk([Path(p) for p in args.paths], repo)
            else:
                rels = tracked_files(repo)
            reader = (lambda r: read_text((repo / r) if not Path(r).is_absolute() else Path(r)))
    except ConfigError as err:
        print(f"leak_scan: {err}", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    scanned = 0
    for rel in rels:
        if skipped(rel, cfg):
            continue
        text = reader(rel)
        if text is None:
            continue
        scanned += 1
        findings.extend(scan_text(rel, text, cfg))

    if not args.summary:
        for f in findings[: args.max]:
            print(f.render())
        if len(findings) > args.max:
            print(f"... {len(findings) - args.max} more (use --max or --summary)")
    s = summarize(findings)
    print(f"leak_scan: {scanned} files scanned, {s['total']} findings in {s['files']} files")
    if findings:
        print("  by category: " + ", ".join(f"{c}={n}" for c, n in s["by_category"]))
        if args.summary:
            print("  top files:")
            for path, n in s["top_files"]:
                print(f"    {n:>4}  {path}")
            if args.show_values:
                print("  most common values (masked):")
                for (cat, value), n in s["top_values"]:
                    print(f"    {n:>4}  {cat:<9} {mask(value)}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
