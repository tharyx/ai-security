"""Generate look-alike domains for a brand, in the spirit of tools such as dnstwist.

Fuzzers (each candidate records which one produced it):
    omission       examplebank -> exampleban, exmplebank
    repetition     examplebank -> exampplebank
    transposition  examplebank -> exampelbank
    homoglyph      examplebank -> examp1ebank, exarnplebank (ASCII look-alikes)
    idn-homoglyph  examplebank -> e<Cyrillic a>mplebank, shown as punycode xn--...
    hyphenation    examplebank -> example-bank
    added-word     examplebank -> examplebank-login, secure-examplebank
    tld-swap       examplebank.example -> examplebank.test

Real tools have more fuzzers (bit flips, keyboard neighbours, vowel swaps, subdomain tricks)
and much bigger word and TLD lists. Verify their current options at source.

Punycode uses the standard library codec (encodings.idna, IDNA 2003). Registries apply
IDNA 2008 rules and their own script policies, so some generated IDNs cannot be registered.
Standard library only. Does not import sibling files.
"""

from __future__ import annotations

import difflib
import encodings.idna
from dataclasses import dataclass

ASCII_HOMOGLYPHS = {"m": ("rn",), "l": ("1", "i"), "i": ("1", "l"), "o": ("0",), "w": ("vv",)}
# Latin letter -> Cyrillic letter that looks the same in most fonts.
IDN_HOMOGLYPHS = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с",
                  "x": "х", "i": "і"}
LURE_WORDS = ("login", "support", "secure", "verify", "account")
# Lab TLD list: reserved names only. Real lists: com, net, org, co, app, online, country codes.
LAB_TLD_SWAPS = ("test", "invalid")

# Map look-alikes back to the letters they imitate (for similarity scoring).
_SKELETON = {v: k for k, v in IDN_HOMOGLYPHS.items()}
_ASCII_BACK = (("rn", "m"), ("vv", "w"), ("1", "l"), ("0", "o"))


@dataclass(frozen=True)
class Candidate:
    domain: str            # ASCII form (punycode for IDNs): what DNS, RDAP and CT use
    display: str           # what a person sees in a browser or mail client
    fuzzer: str
    similarity: float      # 0..1 against the brand label, after undoing homoglyphs
    lure_word: str | None = None

    @property
    def is_idn(self) -> bool:
        return self.domain.startswith("xn--") or ".xn--" in self.domain


def split_domain(domain: str) -> tuple[str, str]:
    label, _, suffix = domain.lower().partition(".")
    if not label or not suffix:
        raise ValueError(f"expected label.suffix, got {domain!r}")
    return label, suffix


def to_ascii(domain: str) -> str:
    """Unicode domain -> ASCII (punycode) with the standard library IDNA codec."""
    return ".".join(encodings.idna.ToASCII(part).decode("ascii") for part in domain.split("."))


def to_unicode(domain: str) -> str:
    return ".".join(encodings.idna.ToUnicode(part) for part in domain.split("."))


def skeleton(label: str) -> str:
    s = "".join(_SKELETON.get(ch, ch) for ch in label)
    for fake, real in _ASCII_BACK:
        s = s.replace(fake, real)
    return s.replace("-", "")


def similarity(label: str, brand_label: str) -> float:
    return round(difflib.SequenceMatcher(None, skeleton(label), brand_label).ratio(), 3)


def is_mixed_script(label: str) -> bool:
    """True if a label mixes Latin letters with Cyrillic ones (a classic IDN spoof)."""
    latin = any("a" <= ch <= "z" for ch in label)
    cyrillic = any("Ѐ" <= ch <= "ӿ" for ch in label)
    return latin and cyrillic


def _variants(label: str) -> list[tuple[str, str, str | None]]:
    out: list[tuple[str, str, str | None]] = []
    n = len(label)
    for i in range(n):
        out.append((label[:i] + label[i + 1:], "omission", None))
        out.append((label[:i] + label[i] + label[i:], "repetition", None))
    for i in range(n - 1):
        if label[i] != label[i + 1]:
            out.append((label[:i] + label[i + 1] + label[i] + label[i + 2:], "transposition", None))
        out.append((label[:i + 1] + "-" + label[i + 1:], "hyphenation", None))
    for i, ch in enumerate(label):
        for rep in ASCII_HOMOGLYPHS.get(ch, ()):
            out.append((label[:i] + rep + label[i + 1:], "homoglyph", None))
        if ch in IDN_HOMOGLYPHS:
            out.append((label[:i] + IDN_HOMOGLYPHS[ch] + label[i + 1:], "idn-homoglyph", None))
    for w in LURE_WORDS:
        out.append((f"{label}-{w}", "added-word", w))
        out.append((f"{w}-{label}", "added-word", w))
    return out


def generate(brand_domain: str, tld_swaps: tuple[str, ...] = LAB_TLD_SWAPS) -> list[Candidate]:
    label, suffix = split_domain(brand_domain)
    seen: dict[str, Candidate] = {}
    for var, fuzzer, word in _variants(label):
        if not var or var == label or var.startswith("-") or var.endswith("-"):
            continue
        display = f"{var}.{suffix}"
        try:
            ascii_name = to_ascii(display)
        except UnicodeError:
            continue
        if ascii_name not in seen:
            seen[ascii_name] = Candidate(ascii_name, display, fuzzer, similarity(var, label), word)
    for tld in tld_swaps:
        if tld != suffix:
            name = f"{label}.{tld}"
            seen.setdefault(name, Candidate(name, name, "tld-swap", 1.0))
    return sorted(seen.values(), key=lambda c: (c.fuzzer, c.domain))
