"""A tiny ``strings`` for file triage: ASCII and UTF-16LE strings, entropy, leads.

Offline and synthetic (lesson 04, section 2.8). It never runs the file; it only
reads bytes. The sample "binaries" are built at runtime from harmless text, so
nothing malicious is stored in the repository.

What it teaches:

  * Windows programs keep many strings as UTF-16LE ("wide"). GNU ``strings``
    reads only 7-bit single-byte text by default and needs ``-e l`` for wide
    strings; Sysinternals ``strings`` reads both by default. ``wide=False``
    here behaves like the GNU default, so you can see what it misses.
  * Strings are LEADS (a URL, an IP, a registry Run key, an injection API name),
    never a verdict. A packed or encrypted file shows high entropy and only
    short random strings: "no useful strings" does not mean "clean".
  * Indicators go into tickets DEFANGED (hxxp, [.]), as in lesson 04, 2.5.

Run the demo:  python strings_lite.py
"""

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass

PRINTABLE = set(range(0x20, 0x7F)) | {0x09}

LEAD_PATTERNS = (
    ("url", re.compile(r"\bhttps?://[^\s\"']+", re.IGNORECASE)),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("registry_run_key", re.compile(r"\\CurrentVersion\\Run(Once)?\b", re.IGNORECASE)),
    ("windows_path", re.compile(r"\b[A-Z]:\\[^\s\"']+", re.IGNORECASE)),
    ("injection_api", re.compile(r"\b(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection)\b")),
    ("shell_command", re.compile(r"\b(cmd\.exe /c|powershell(\.exe)? -)", re.IGNORECASE)),
)


@dataclass(frozen=True)
class StringHit:
    offset: int
    encoding: str
    text: str


def _ascii_runs(data, min_len):
    hits, start = [], None
    for i, b in enumerate(data + b"\x00"):
        if b in PRINTABLE:
            if start is None:
                start = i
        else:
            if start is not None and i - start >= min_len:
                hits.append(StringHit(start, "ascii", data[start:i].decode("ascii")))
            start = None
    return hits


def _utf16le_runs(data, min_len):
    hits = []
    for parity in (0, 1):
        start, chars = None, []
        i = parity
        while i + 1 < len(data) + 2:
            pair = data[i:i + 2]
            if len(pair) == 2 and pair[0] in PRINTABLE and pair[1] == 0:
                if start is None:
                    start = i
                chars.append(chr(pair[0]))
            else:
                if start is not None and len(chars) >= min_len:
                    hits.append(StringHit(start, "utf-16le", "".join(chars)))
                start, chars = None, []
            i += 2
    return hits


def extract_strings(data, min_len=4, wide=True):
    """Return StringHit records sorted by offset. ``wide=False`` = GNU default behaviour."""
    hits = _ascii_runs(data, min_len)
    if wide:
        hits += _utf16le_runs(data, min_len)
    return sorted(hits, key=lambda h: (h.offset, h.encoding))


def entropy(data):
    """Shannon entropy in bits per byte (0 = all the same byte, 8 = looks random)."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def classify(text):
    found = [name for name, pattern in LEAD_PATTERNS if pattern.search(text)]
    if "url" in found and "ipv4" in found:
        found.remove("ipv4")  # the URL lead already carries the address
    return found


def defang(text):
    """Make an indicator unclickable: http -> hxxp, dots in the host -> [.] (path left as is)."""
    if "://" in text:
        scheme, rest = text.split("://", 1)
        host, sep, path = rest.partition("/")
        return scheme.lower().replace("http", "hxxp") + "://" + host.replace(".", "[.]") + sep + path
    return text.replace(".", "[.]")


def triage(data, min_len=4, wide=True):
    hits = extract_strings(data, min_len=min_len, wide=wide)
    leads = [(h.offset, h.encoding, cat, defang(h.text) if cat in ("url", "ipv4") else h.text)
             for h in hits for cat in classify(h.text)]
    ent = entropy(data)
    note = "strings give leads to check, not a verdict"
    if ent > 7.2:
        note = ("entropy above 7.2 bits per byte: probably packed or encrypted; the few strings are "
                "random noise and 'no useful strings' is not 'clean' - detonate in a sandbox or unpack")
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "entropy": round(ent, 2),
        "strings": len(hits),
        "leads": leads,
        "note": note,
    }


def _wide(text):
    return text.encode("utf-16le")


def make_sample():
    """A FAKE, harmless byte blob shaped a little like a Windows program."""
    parts = [
        b"MZ", b"\x90\x00" * 30,
        b"This program cannot be run in DOS mode.", b"\x00" * 8,
        b"VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00", b"\x00" * 6,
        _wide("http://203.0.113.50/stage2.ps1"), b"\x00\x00" * 3,
        _wide(r"Software\Microsoft\Windows\CurrentVersion\Run"), b"\x00\x00" * 3,
        b"cmd.exe /c whoami\x00", b"\x01\x02\x03\xff" * 4,
        b"ok\x00",
    ]
    return b"".join(parts)


def make_packed_sample(size=4096):
    """FAKE 'packed' file: an MZ header then deterministic random-looking bytes."""
    out, block = bytearray(b"MZ"), b"seed"
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:size])


def main():
    sample = make_sample()
    print("=== strings, GNU-default style (single-byte only, min 4) ===")
    for h in extract_strings(sample, wide=False):
        print(f"  {h.offset:5}  {h.encoding:8}  {h.text}")
    print("\n=== strings, ASCII + UTF-16LE (like Sysinternals default, or GNU -e l) ===")
    for h in extract_strings(sample):
        print(f"  {h.offset:5}  {h.encoding:8}  {h.text}")
    print("\n=== triage of the sample ===")
    t = triage(sample)
    for key in ("sha256", "size", "entropy", "strings", "note"):
        print(f"  {key}: {t[key]}")
    for lead in t["leads"]:
        print("  lead:", lead)
    print("\n=== triage of the 'packed' sample ===")
    p = triage(make_packed_sample())
    for key in ("size", "entropy", "strings", "note"):
        print(f"  {key}: {p[key]}")
    print("  leads:", p["leads"] or "none")


if __name__ == "__main__":
    main()
