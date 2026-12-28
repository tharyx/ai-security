"""Quote-aware shell parsing for the SOC agent guard (lesson 07).

The guard judges the PROGRAM a command runs, not the words in its arguments. To do that it
must know where one command ends and the next begins, and it must not be fooled by quotes,
heredoc bodies or command substitution. This module:

* ``split_commands(script)`` walks the script once, character by character, tracking single
  quotes, double quotes and backslash escapes. Outside quotes it splits on ``;`` ``&&`` ``||``
  ``|`` ``&`` ``(`` ``)`` and newlines; it pulls ``$( )``, backticks and ``<( )`` out as their
  own commands (also inside double quotes, because the shell runs them there too); it skips
  heredoc bodies (data, not commands) and ``#`` comments; and it records ``>``/``>>``/``<``
  redirection targets separately so a quoted ``">"`` in an argument is never mistaken for one.
* ``argv(segment)`` turns one command into words with ``shlex.split(posix=True)``.
* ``program_of(argv)`` skips ``VAR=value`` prefixes and wrappers (``sudo``, ``env``,
  ``timeout 5``, ``nohup`` ...) and returns the real program name, lower case, no ``.exe``.
* ``analyze_powershell(code)`` does the same job for PowerShell text, including
  ``-EncodedCommand`` (base64 of UTF-16LE) and ``IEX "<string>"``.

It also keeps the NAIVE versions the lesson starts from (``naive_*``), so the demo and the
tests can show each bug and its fix side by side.

Standard library only. This is a teaching parser, not a full shell grammar: the lesson's
"limits" section lists what it does not see.
"""

from __future__ import annotations

import base64
import binascii
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlsplit

# ---- programs the guard has an opinion about --------------------------------------------------

WRAPPERS = {"sudo", "env", "nohup", "nice", "time", "command", "exec", "builtin", "xargs", "watch",
            "stdbuf", "ionice", "doas", "timeout"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
POWERSHELLS = {"powershell", "pwsh"}
NETWORK_PROGRAMS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp",
                    "ftp", "tftp", "aria2c", "certutil", "bitsadmin"}
SEND_PROGRAMS = {"mail", "mailx", "sendmail", "mutt", "swaks", "blat"}
PERSISTENCE_PROGRAMS = {"schtasks", "crontab", "at", "systemctl", "launchctl", "reg", "sc"}
INTERPRETERS = {"python", "python3", "py", "node", "ruby", "perl", "php"}
INLINE_NET_MODULES = re.compile(r"\b(socket|urllib|requests|httpx|http\.client|smtplib|ftplib|"
                                r"aiohttp|fetch\(|net\.connect|XMLHttpRequest|LWP|Net::HTTP)\b")

PS_NETWORK = {"invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-bitstransfer",
              "wget", "curl", "test-netconnection", "tnc"}
PS_SEND = {"send-mailmessage"}
PS_PERSIST = {"register-scheduledtask", "new-scheduledtask", "new-scheduledtaskaction", "new-service",
              "set-itemproperty"}
PS_DATA = {"select-string", "sls", "findstr", "write-output", "write-host", "echo", "get-content",
           "gc", "cat", "type", "out-file", "set-content", "add-content", "measure-object",
           "sort-object", "where-object", "format-table", "convertfrom-json", "convertto-json"}
PS_EVAL = {"invoke-expression", "iex"}
PS_DOTNET_NET = re.compile(r"(\.(DownloadString|DownloadFile|DownloadData|OpenRead|UploadString|"
                           r"UploadFile|UploadData|GetAsync|PostAsync|SendAsync|GetStringAsync)\s*\()|"
                           r"(Net\.WebClient|Net\.Http\.HttpClient|Net\.Sockets\.TcpClient|"
                           r"Net\.Mail\.SmtpClient)", re.I)
URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s'\"()<>|;]+", re.I)
HOSTLIKE_RE = re.compile(r"^(?:[a-z0-9\-]+@)?((?:[a-z0-9\-]+\.)+[a-z0-9\-]+|\d{1,3}(?:\.\d{1,3}){3})"
                         r"(?::[0-9]*)?(?::.*|/.*)?$", re.I)


# ---- the quote-aware splitter -------------------------------------------------------------------

@dataclass
class Segment:
    text: str                       # one simple command, redirections removed
    line: int                       # 1-based line where it starts
    index_in_line: int              # 0 = first command on that line
    substituted: bool = False       # came from $( ), ` ` or <( )
    redirects_out: list[str] = field(default_factory=list)
    redirects_in: list[str] = field(default_factory=list)


class ParseError(ValueError):
    """Unbalanced quotes or substitutions: the guard fails closed on these."""


def _read_word(s: str, i: int) -> tuple[str, int]:
    """Read one shell word starting at i (quotes respected, quotes removed)."""
    n = len(s)
    while i < n and s[i] in " \t":
        i += 1
    out = []
    while i < n and s[i] not in " \t\n;&|()<>":
        c = s[i]
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise ParseError("unterminated single quote")
            out.append(s[i + 1:j])
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                raise ParseError("unterminated double quote")
            out.append(s[i + 1:j])
            i = j + 1
        elif c == "\\" and i + 1 < n:
            out.append(s[i + 1])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out), i


def _matching_paren(s: str, i: int) -> int:
    """s[i] is the char after '(' ; return index of the matching ')'."""
    depth, n = 1, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise ParseError("unterminated single quote")
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            i = j + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ParseError("unbalanced $( )")


def split_commands(script: str, _line_offset: int = 0, _substituted: bool = False) -> list[Segment]:
    """Split a shell script into simple commands. See the module docstring."""
    segs: list[Segment] = []
    buf: list[str] = []
    outs: list[str] = []
    ins: list[str] = []
    pending_heredocs: list[tuple[str, bool]] = []    # (delimiter, quoted)
    line = 1
    index_in_line = 0
    start_line = 1
    i, n = 0, len(script)

    def flush() -> None:
        nonlocal buf, outs, ins, index_in_line, start_line
        text = "".join(buf).strip()
        if text or outs or ins:
            segs.append(Segment(text, start_line + _line_offset, index_in_line, _substituted,
                                list(outs), list(ins)))
            if start_line == line:
                index_in_line += 1
        buf, outs, ins = [], [], []
        start_line = line

    def substitution(inner: str, at_line: int) -> None:
        segs.extend(split_commands(inner, at_line - 1 + _line_offset, True))
        buf.append(" __SUBST__ ")

    while i < n:
        c = script[i]
        if not "".join(buf).strip() and not outs and not ins:
            start_line = line
        if c == "\\" and i + 1 < n:
            if script[i + 1] == "\n":
                line += 1
                i += 2
                continue
            buf.append(script[i:i + 2])
            i += 2
        elif c == "'":
            j = script.find("'", i + 1)
            if j < 0:
                raise ParseError("unterminated single quote")
            buf.append(script[i:j + 1])
            line += script.count("\n", i, j)
            i = j + 1
        elif c == '"':
            j = i + 1
            part = ['"']
            while j < n and script[j] != '"':
                if script[j] == "\\" and j + 1 < n:
                    part.append(script[j:j + 2])
                    j += 2
                elif script.startswith("$(", j):
                    k = _matching_paren(script, j + 2)
                    segs.extend(split_commands(script[j + 2:k], line - 1 + _line_offset, True))
                    part.append("__SUBST__")
                    j = k + 1
                elif script[j] == "`":
                    k = script.find("`", j + 1)
                    if k < 0:
                        raise ParseError("unterminated backtick")
                    segs.extend(split_commands(script[j + 1:k], line - 1 + _line_offset, True))
                    part.append("__SUBST__")
                    j = k + 1
                else:
                    part.append(script[j])
                    j += 1
            if j >= n:
                raise ParseError("unterminated double quote")
            part.append('"')
            buf.append("".join(part))
            line += script.count("\n", i, j)
            i = j + 1
        elif script.startswith("$(", i) or script.startswith("<(", i) or script.startswith(">(", i):
            k = _matching_paren(script, i + 2)
            substitution(script[i + 2:k], line)
            line += script.count("\n", i, k)
            i = k + 1
        elif c == "`":
            k = script.find("`", i + 1)
            if k < 0:
                raise ParseError("unterminated backtick")
            substitution(script[i + 1:k], line)
            i = k + 1
        elif c == "#" and (not buf or buf[-1] in " \t\n"):
            while i < n and script[i] != "\n":
                i += 1
        elif script.startswith("<<<", i):            # here-string: the word is data
            _, i = _read_word(script, i + 3)
        elif script.startswith("<<", i):             # heredoc: remember the delimiter
            j = i + 2
            if j < n and script[j] == "-":
                j += 1
            raw_start = j
            while raw_start < n and script[raw_start] in " \t":
                raw_start += 1
            quoted = raw_start < n and script[raw_start] in "'\""
            delim, i = _read_word(script, j)
            if not delim:
                raise ParseError("heredoc without delimiter")
            pending_heredocs.append((delim, quoted))
        elif c == ">" or (c in "0123456789&" and i + 1 < n and script[i + 1] == ">"
                          and (not buf or buf[-1] in " \t")):
            j = i + 1 if c == ">" else i + 2
            if j < n and script[j] in ">|":
                j += 1
            if j < n and script[j] == "&":           # 2>&1 style: a file descriptor, not a file
                _, i = _read_word(script, j + 1)
                continue
            target, i = _read_word(script, j)
            if not target:
                raise ParseError("redirection without target")
            outs.append(target)
        elif c == "<":
            target, i = _read_word(script, i + 1)
            if target:
                ins.append(target)
        elif c == "\n":
            flush()
            line += 1
            index_in_line = 0
            start_line = line
            i += 1
            for delim, quoted in pending_heredocs:          # consume heredoc bodies
                body = []
                while i < n:
                    end = script.find("\n", i)
                    end = n if end < 0 else end
                    text_line = script[i:end]
                    i = end + 1
                    line += 1
                    if text_line.strip() == delim:
                        break
                    body.append(text_line)
                else:
                    raise ParseError(f"heredoc '{delim}' never closed")
                if not quoted:                               # unquoted heredocs still expand $( )
                    joined = "\n".join(body)
                    for m in re.finditer(r"\$\(", joined):
                        k = _matching_paren(joined, m.end())
                        segs.extend(split_commands(joined[m.end():k], line - 1 + _line_offset, True))
            pending_heredocs = []
            start_line = line
        elif c in ";&|()":
            flush()
            i += 2 if script[i:i + 2] in ("&&", "||", ";;", "|&") else 1
        else:
            buf.append(c)
            i += 1
    if pending_heredocs:
        raise ParseError("heredoc never closed")
    flush()
    # order: by line, then substitutions after their parent (stable)
    return segs


def argv(segment: Segment | str) -> list[str]:
    text = segment.text if isinstance(segment, Segment) else segment
    try:
        return shlex.split(text, posix=True)
    except ValueError as exc:
        raise ParseError(str(exc)) from exc


def basename_program(word: str) -> str:
    name = re.split(r"[\\/]", word)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    if re.fullmatch(r"python\d+(\.\d+)?", name):
        name = "python"
    return name


def strip_wrappers(words: list[str]) -> list[str]:
    """Drop VAR=x prefixes and wrapper programs so words[0] is the real program."""
    w = list(words)
    while w:
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w[0]):
            w = w[1:]
            continue
        prog = basename_program(w[0])
        if prog in WRAPPERS:
            w = w[1:]
            while w and w[0].startswith("-"):           # wrapper options: sudo -u x, timeout -s 9
                opt = w.pop(0)
                if opt in ("-u", "-g", "-s", "-k", "-n", "-c", "-C", "-I", "-L", "-P") and w:
                    w.pop(0)
            if prog == "timeout" and w and re.fullmatch(r"\d+[smhd]?", w[0]):
                w = w[1:]
            continue
        break
    return w


def program_of(words: list[str]) -> str:
    w = strip_wrappers(words)
    return basename_program(w[0]) if w else ""


# ---- destinations -------------------------------------------------------------------------------

def hosts_in(words: list[str], program: str) -> list[str]:
    """Best-effort destination hosts for a network program. Empty list = not parsable."""
    hosts = [urlsplit(u).hostname or "" for u in URL_RE.findall(" ".join(words))]
    if hosts:
        return [h.lower() for h in hosts if h]
    if program == "certutil":                      # certutil -hashfile is local; -urlcache is not
        return []
    positional = [x for x in words[1:] if not x.startswith("-")]
    positional.sort(key=lambda x: 0 if ("@" in x or ":" in x) else 1)   # user@host, host:path first
    for x in positional:
        m = HOSTLIKE_RE.match(x)
        if m:
            return [m.group(1).lower()]
    return []


def host_allowed(host: str, allow: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for entry in allow:
        entry = entry.lower()
        if entry.startswith("*.") and host.endswith(entry[1:]):
            return True
        if host == entry:
            return True
    return False


# ---- PowerShell ---------------------------------------------------------------------------------

def decode_encoded_command(value: str) -> str:
    """-EncodedCommand is base64 of UTF-16LE text."""
    try:
        return base64.b64decode(value, validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ParseError(f"cannot decode -EncodedCommand: {exc}") from exc


def _ps_statements(code: str) -> list[str]:
    """Split PowerShell on ; | newline outside quotes and outside ( ) { }."""
    out, buf, depth, quote = [], [], 0, ""
    for c in code:
        if quote:
            buf.append(c)
            if c == quote:
                quote = ""
            continue
        if c in "'\"":
            quote = c
        elif c in "({[":
            depth += 1
        elif c in ")}]":
            depth = max(0, depth - 1)
        elif c in ";|\n" and depth == 0:
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(c)
    if quote:
        raise ParseError("unterminated quote in PowerShell")
    out.append("".join(buf).strip())
    return [s for s in out if s]


_PS_STRING = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"`]|`.)*\"")


def analyze_powershell(code: str, depth: int = 0) -> list[dict]:
    """Return findings for PowerShell code: [{'kind': 'network'|'send'|'persist', ...}]."""
    if depth > 4:
        raise ParseError("PowerShell nested too deep")
    findings: list[dict] = []
    for stmt in _ps_statements(code):
        first = re.match(r"[\s(&.]*([A-Za-z][\w\-.]*)", stmt)
        cmd = basename_program(first.group(1)) if first else ""
        urls = [urlsplit(u).hostname or "" for u in URL_RE.findall(stmt)]
        if cmd in POWERSHELLS:                                   # nested powershell.exe ...
            findings += analyze_powershell_argv(shlex.split(stmt, posix=False), depth + 1)
            continue
        if cmd in PS_DATA:                                        # args are data, like grep
            continue
        if cmd in PS_SEND:
            findings.append({"kind": "send", "program": cmd})
            continue
        if cmd in PS_PERSIST:
            findings.append({"kind": "persist", "program": cmd})
            continue
        if cmd in PS_NETWORK:
            findings.append({"kind": "network", "program": cmd, "hosts": [h for h in urls if h]})
            continue
        if cmd in PS_EVAL:                                        # IEX "<code>" runs the string
            for lit in _PS_STRING.findall(stmt):
                findings += analyze_powershell(lit[1:-1], depth + 1)
        code_only = _PS_STRING.sub("''", stmt)                    # method names live outside quotes
        if PS_DOTNET_NET.search(code_only):
            findings.append({"kind": "network", "program": "dotnet-webclient",
                             "hosts": [h for h in urls if h]})
    return findings


def analyze_powershell_argv(words: list[str], depth: int = 0) -> list[dict]:
    """powershell.exe / pwsh argv -> findings (handles -Command, -EncodedCommand, -File)."""
    w = [x.strip('"') if x.startswith('"') and x.endswith('"') and len(x) > 1 else x for x in words[1:]]
    i = 0
    while i < len(w):
        opt = w[i].lower()
        if opt in ("-encodedcommand", "-enc", "-ec", "-e", "-en", "-encoded") and i + 1 < len(w):
            return analyze_powershell(decode_encoded_command(w[i + 1]), depth + 1) + \
                [{"kind": "encoded", "program": "powershell"}]
        if opt in ("-command", "-c") and i + 1 < len(w):
            return analyze_powershell(" ".join(w[i + 1:]), depth + 1)
        if opt in ("-file", "-f") and i + 1 < len(w):
            return [{"kind": "script_file", "program": "powershell", "file": w[i + 1]}]
        if opt.startswith("-"):
            if opt in ("-executionpolicy", "-ep", "-windowstyle", "-w", "-configurationname",
                       "-workingdirectory", "-wd", "-outputformat", "-of", "-inputformat", "-if"):
                i += 1
            i += 1
            continue
        return analyze_powershell(" ".join(w[i:]), depth + 1)       # bare script text
    return []


# ---- the NAIVE versions the lesson starts from -------------------------------------------------

NAIVE_NET_WORDS = ("curl", "wget", "invoke-webrequest", "downloadstring", "net.webclient", "nc ")


def naive_claims_session(command: str) -> bool:
    """Bug 1: any occurrence of the text claims the session (heredocs, echo, comments...)."""
    return "guard.py on" in command


def naive_network_hit(command: str) -> bool:
    """Bug 2: word matching. Blocks `grep DownloadString` while hunting."""
    low = command.lower()
    return any(word in low for word in NAIVE_NET_WORDS)
