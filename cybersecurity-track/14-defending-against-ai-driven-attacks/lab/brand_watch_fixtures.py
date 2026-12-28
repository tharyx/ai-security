"""FAKE responses for the brand-watch lab: certificate transparency, RDAP, reputation and
infostealer-exposure feeds. Nothing here came from a real service.

The brand is the made-up "examplebank.example". Every name is under a reserved TLD
(.example, .test). Dates are relative to TODAY. Plain data only (no sibling imports).
"""

from __future__ import annotations

from datetime import date

TODAY = date(2026, 12, 20)
BRAND_DOMAINS = ("examplebank.example",)
DEFENSIVE_REGISTRATIONS = ("examplebank.test",)          # bought by the brand on purpose

# e + "xamplebank" with a Cyrillic first letter, in ASCII (punycode) form.
IDN_LOOKALIKE = "еxamplebank.example".encode("idna").decode("ascii")

# crt.sh-style keyword search result for "%examplebank%": one row per certificate.
CT_ROWS = [
    {"names": ["www.examplebank.example", "examplebank.example"], "not_before": date(2026, 10, 2),
     "issuer": "Fake Public CA R1"},
    {"names": ["mail.examplebank.example"], "not_before": date(2026, 11, 3),
     "issuer": "Fake Public CA R1"},
    {"names": ["examp1ebank.example", "www.examp1ebank.example"], "not_before": date(2026, 12, 18),
     "issuer": "Fake Free CA E5"},
    {"names": [IDN_LOOKALIKE], "not_before": date(2026, 12, 11), "issuer": "Fake Free CA E5"},
    {"names": ["examplebank-login.example"], "not_before": date(2026, 12, 15),
     "issuer": "Fake Free CA E5"},
    # Not produced by the generator: only the CT keyword search finds it.
    {"names": ["secure-examplebank-portal.test"], "not_before": date(2026, 12, 19),
     "issuer": "Fake Free CA E5"},
]

# RDAP: registration date and registrar (only the fields the pipeline needs).
RDAP = {
    "examp1ebank.example": {"registered": date(2026, 12, 17), "registrar": "Fake Registrar A",
                            "abuse": "abuse@registrar-a.example"},
    IDN_LOOKALIKE: {"registered": date(2026, 12, 10), "registrar": "Fake Registrar B",
                    "abuse": "abuse@registrar-b.example"},
    "examplebank-login.example": {"registered": date(2026, 11, 1), "registrar": "Fake Registrar A",
                                  "abuse": "abuse@registrar-a.example"},
    "secure-examplebank-portal.test": {"registered": date(2026, 12, 18),
                                       "registrar": "Fake Registrar C",
                                       "abuse": "abuse@registrar-c.example"},
    "exampelbank.example": {"registered": date(2019, 5, 1), "registrar": "Fake Registrar D",
                            "abuse": "abuse@registrar-d.example"},
    "examplebank.test": {"registered": date(2015, 3, 9), "registrar": "Fake Brand Registrar",
                         "abuse": "abuse@brand-registrar.example"},
}

# URL-scan / reputation verdicts.
REPUTATION = {
    "examp1ebank.example": {"verdict": "malicious", "detail": "credential form imitating the brand"},
    IDN_LOOKALIKE: {"verdict": "suspicious", "detail": "parked page, MX record present"},
    "secure-examplebank-portal.test": {"verdict": "malicious", "detail": "phishing kit fingerprint"},
    "exampelbank.example": {"verdict": "clean", "detail": "registrar parking page"},
}

# Infostealer / credential-exposure feed, queried with the PUBLIC brand domain only.
# The fake feed also returns usernames: the pipeline must drop them (counts only).
EXPOSURE = {
    "examplebank.example": {"records_30d": 37, "unique_accounts": 21, "first_seen": date(2026, 11, 22),
                            "sample_usernames": ["user-a", "user-b", "user-c"]},
}
