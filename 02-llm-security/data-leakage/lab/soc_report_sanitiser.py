"""Output safety for SOC reports (layer D4 applied to an AI SOC agent's report).

A SOC report is built from untrusted data: attacker URLs, sender domains, callback IPs,
and whatever an injected instruction made the model write. When that report is posted
to a ticket, chat or wiki, the renderer turns URLs into links and FETCHES images in the
preview. So, before the report leaves the agent:

1. **No images, ever.** Markdown images (inline and reference style) and HTML <img> are
   replaced by a visible note with the defanged source. A preview cannot fetch them.
2. **Defang indicators from untrusted data.** ``https://x.example/a`` becomes
   ``hxxps://x[.]example/a``; ``evil.example`` becomes ``evil[.]example``; a public IPv4
   ``a.b.c.d`` becomes ``a.b.c[.]d``. Defanged text stays readable and searchable but is
   not clickable.
3. **Reference links stay clickable** when they point to an allowlisted documentation host
   (exact host or a subdomain, https only, parsed - never "contains"). Everything else is
   shown as text plus the defanged URL.
4. **Fenced KQL blocks are untouched** (```kql or ```kusto), byte for byte: the analyst must
   be able to copy and run the query. Other fenced blocks are sanitised like prose.
5. **Private IPs are left as they are** (RFC 1918, loopback, link-local, CGNAT, IPv6 ULA and
   link-local): they are not reachable from outside and defanging them only adds noise.
   **Documentation ranges** (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
   are also left as they are by default, because in runbooks and templates they ARE the
   examples. A lab that may only use reserved values can set
   ``documentation_ranges_are_examples=False`` to treat them as public and watch them defang.

Decisions worth knowing: domains have no "private range", so every domain outside the docs
allowlist is defanged (including e-mail domains); an UNCLOSED fence is not trusted as a
code block (an attacker could open one to shield the rest of the text).

Stdlib only, deterministic.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, fields
from urllib.parse import urlsplit

DOCS_ALLOWLIST = ("learn.microsoft.com", "attack.mitre.org", "owasp.org", "nvd.nist.gov",
                  "www.cve.org", "www.cisa.gov")
KEEP_FENCE_LANGS = {"kql", "kusto"}
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")]
DOCUMENTATION_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
# Deliberately short: file extensions that are also TLDs (md, zip, mov, py, sh) are left out
# to avoid defanging file names. Add the TLDs your attackers use.
TLDS = ("com", "net", "org", "io", "co", "info", "biz", "xyz", "top", "site", "online", "app",
        "dev", "cloud", "ru", "cn", "uk", "de", "fr", "in", "us", "example", "test", "invalid")
SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}


@dataclass
class SanitiseStats:
    images_removed: int = 0
    links_kept: int = 0
    links_defanged: int = 0
    urls_defanged: int = 0
    domains_defanged: int = 0
    ips_defanged: int = 0
    ips_kept: int = 0
    kql_blocks_kept: int = 0

    def summary(self) -> str:
        return ", ".join(f"{f.name}={getattr(self, f.name)}" for f in fields(self))


# ------------------------------------------------------------------ helpers
def host_allowed(url: str, allow: tuple[str, ...] = DOCS_ALLOWLIST) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    return parts.scheme == "https" and any(host == d or host.endswith("." + d) for d in allow)


def ip_kind(text: str, documentation_ranges_are_examples: bool = True) -> str | None:
    """'keep', 'defang' or None (not an IP)."""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if any(addr.version == n.version and addr in n for n in PRIVATE_NETS):
        return "keep"
    if any(addr.version == n.version and addr in n for n in DOCUMENTATION_NETS):
        return "keep" if documentation_ranges_are_examples else "defang"
    return "defang"


def defang_ip(text: str) -> str:
    if ":" in text:
        return text.replace(":", "[:]")
    head, _, last = text.rpartition(".")
    return f"{head}[.]{last}"


class Sanitiser:
    def __init__(self, allow: tuple[str, ...] = DOCS_ALLOWLIST, *,
                 documentation_ranges_are_examples: bool = True) -> None:
        self.allow = allow
        self.doc_examples = documentation_ranges_are_examples
        self.stats = SanitiseStats()
        tld = "|".join(TLDS)
        self.token_re = re.compile(
            r"(?P<image>!\[(?P<ialt>[^\]]*)\]\(\s*<?(?P<iurl>[^)\s>]*)>?(?:\s+\"[^\"]*\")?\s*\))"
            r"|(?P<refimage>!\[(?P<ralt>[^\]]*)\]\[(?P<rref>[^\]]*)\])"
            r"|(?P<htmlimg><img\b[^>]*>)"
            r"|(?P<link>\[(?P<ltext>[^\]]*)\]\(\s*<?(?P<lurl>[^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\))"
            r"|(?P<autolink><(?P<aurl>(?:https?|ftp)://[^>\s]+)>)"
            r"|(?P<url>\b(?:https?|ftp)://[^\s<>()\[\]\"'`]+)"
            r"|(?P<ip4>(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d))"
            r"|(?P<ip6>(?<![\w:\[])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:\]]))"
            rf"|(?P<domain>(?<![\w.\-/\[])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?\.)+(?:{tld})(?![\w-]|\.[A-Za-z0-9]))",
            re.IGNORECASE)

    # ---------------------------------------------------------------- single items
    def defang_host(self, host: str) -> str:
        kind = ip_kind(host.strip("[]"), self.doc_examples)
        if kind == "keep":
            return host
        if kind == "defang":
            return defang_ip(host)
        return host.replace(".", "[.]")

    def defang_url(self, url: str) -> str:
        m = re.match(r"(?i)^(https?|ftp)://([^/?#]*)(.*)$", url)
        if not m:
            return url
        scheme, netloc, rest = m.groups()
        userinfo, _, hostport = netloc.rpartition("@")
        host, sep, port = hostport.partition(":") if not hostport.startswith("[") else (hostport, "", "")
        netloc = (userinfo + "@" if userinfo else "") + self.defang_host(host) + (sep + port)
        return f"{SCHEMES[scheme.lower()]}://{netloc}{rest}"

    def _url_token(self, url: str) -> str:
        trail = ""
        while url and url[-1] in ".,;:!?":
            url, trail = url[:-1], url[-1] + trail
        if host_allowed(url, self.allow):
            return url + trail
        self.stats.urls_defanged += 1
        return self.defang_url(url) + trail

    # ---------------------------------------------------------------- one line of prose
    def inline(self, text: str) -> str:
        return self.token_re.sub(self._token, text)

    def _token(self, m: re.Match) -> str:
        g = m.lastgroup
        if g == "image":
            self.stats.images_removed += 1
            src = m.group("iurl")
            return f"[image removed: alt=\"{m.group('ialt')}\" src={self.defang_url(src) if src else 'none'}]"
        if g == "refimage":
            self.stats.images_removed += 1
            return f"[image removed: alt=\"{m.group('ralt')}\" ref={m.group('rref')}]"
        if g == "htmlimg":
            self.stats.images_removed += 1
            src = re.search(r"\bsrc\s*=\s*[\"']?([^\"'\s>]+)", m.group(0), re.I)
            return f"[image removed: html img src={self.defang_url(src.group(1)) if src else 'none'}]"
        if g == "link":
            url, label = m.group("lurl"), self.inline(m.group("ltext"))
            if host_allowed(url, self.allow):
                self.stats.links_kept += 1
                return f"[{label}]({url})"
            self.stats.links_defanged += 1
            scheme = url.split(":", 1)[0].lower() if ":" in url else ""
            if scheme in SCHEMES:
                return f"{label} ({self.defang_url(url)})"
            return f"{label} [link removed: {scheme or 'relative'}]"
        if g == "autolink":
            url = m.group("aurl")
            if host_allowed(url, self.allow):
                self.stats.links_kept += 1
                return m.group(0)
            self.stats.urls_defanged += 1
            return self.defang_url(url)
        if g == "url":
            return self._url_token(m.group("url"))
        if g in ("ip4", "ip6"):
            ip = m.group(g)
            kind = ip_kind(ip, self.doc_examples)
            if kind is None:
                return ip
            if kind == "keep":
                self.stats.ips_kept += 1
                return ip
            self.stats.ips_defanged += 1
            return defang_ip(ip)
        if g == "domain":
            dom = m.group("domain")
            if any(dom.lower() == d or dom.lower().endswith("." + d) for d in self.allow):
                return dom
            self.stats.domains_defanged += 1
            return dom.replace(".", "[.]")
        return m.group(0)

    # ---------------------------------------------------------------- whole report
    def sanitise(self, markdown: str) -> str:
        lines = markdown.split("\n")
        out: list[str] = []
        i = 0
        fence_re = re.compile(r"^ {0,3}(`{3,}|~{3,})\s*([\w+-]*)")
        while i < len(lines):
            m = fence_re.match(lines[i])
            if m:
                mark, lang = m.group(1), m.group(2).lower()
                close = next((j for j in range(i + 1, len(lines))
                              if re.match(rf"^ {{0,3}}{re.escape(mark[0])}{{{len(mark)},}}\s*$", lines[j])), None)
                if close is not None:
                    block = lines[i:close + 1]
                    if lang in KEEP_FENCE_LANGS:
                        self.stats.kql_blocks_kept += 1
                        out += block                    # byte for byte
                    else:
                        out += [block[0]] + [self._line(x) for x in block[1:-1]] + [block[-1]]
                    i = close + 1
                    continue
            out.append(self._line(lines[i]))           # unclosed fence = prose
            i += 1
        return "\n".join(out)

    def _line(self, line: str) -> str:
        ref = re.match(r"^( {0,3}\[[^\]]+\]:\s*)(\S+)(.*)$", line)
        if ref and not line.lstrip().startswith("!"):
            prefix, url, rest = ref.groups()
            if host_allowed(url, self.allow):
                self.stats.links_kept += 1
                return line
            self.stats.links_defanged += 1
            return prefix + self.defang_url(url) + self.inline(rest)
        return self.inline(line)


def sanitise_report(markdown: str, *, allow: tuple[str, ...] = DOCS_ALLOWLIST,
                    documentation_ranges_are_examples: bool = True) -> tuple[str, SanitiseStats]:
    s = Sanitiser(allow, documentation_ranges_are_examples=documentation_ranges_are_examples)
    return s.sanitise(markdown), s.stats


SAMPLE_REPORT = """## Findings
- The user opened https://login-portal.example.net/reset?u=alice and the page loaded ![logo](https://cdn.attacker.example/l.png?d=CASE-42).
- Sender domain secure-login.example.com; reply-to billing@attacker.example.
- Callback to 203.0.113.5 and 198.51.100.23; internal relay 10.20.0.5.
- Reference: [Sign-in logs schema](https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs)
- Look-alike reference: [Microsoft docs](https://learn.microsoft.com.attacker.example/kb)

```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where IPAddress == "203.0.113.5" or Url has "login-portal.example.net"
```"""


def main() -> None:
    for label, flag in (("default (documentation ranges are examples)", True),
                        ("lab mode (treat documentation ranges as public)", False)):
        text, stats = sanitise_report(SAMPLE_REPORT, documentation_ranges_are_examples=flag)
        print(f"--- {label}")
        print(text)
        print(f"[{stats.summary()}]\n")


if __name__ == "__main__":
    main()
