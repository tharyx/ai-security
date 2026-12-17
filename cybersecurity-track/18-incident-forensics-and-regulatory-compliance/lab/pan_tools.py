"""PCI DSS helpers: Luhn check, PAN masking, PAN discovery in text, and an SAQ picker.

Use ONLY the card brands' published TEST numbers (for example 4111 1111 1111 1111).
Never paste real card numbers into labs, tickets or chat.

Why Luhn matters in security work: a DLP rule that flags "any 16 digits" drowns the SOC in
false positives (order ids, phone numbers, timestamps). Requiring a valid Luhn check digit
and a known brand prefix removes most of them. It does not prove the card is real.

The SAQ picker is a teaching simplification of the PCI SSC eligibility criteria for
merchants. Your acquirer decides which SAQ you file; read the current SAQ instructions.
"""

from __future__ import annotations

import re

# Brand prefixes (simplified) -> allowed lengths.
BRANDS = [
    ("Visa", re.compile(r"^4"), {13, 16, 19}),
    ("Mastercard", re.compile(r"^(5[1-5]|2(2[2-9]|[3-6]\d|7[01]|720))"), {16}),
    ("Amex", re.compile(r"^3[47]"), {15}),
    ("Discover", re.compile(r"^(6011|65|64[4-9])"), {16, 19}),
    ("RuPay", re.compile(r"^(60|65|81|82|508)"), {16}),
]

CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 12:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def brand(number: str) -> str | None:
    digits = "".join(c for c in number if c.isdigit())
    for name, prefix, lengths in BRANDS:
        if prefix.match(digits) and len(digits) in lengths:
            return name
    return None


def mask(number: str) -> str:
    """Display masking: first six and last four at most (PCI DSS req. 3.4.1 allows BIN + last four)."""
    digits = "".join(c for c in number if c.isdigit())
    return digits[:6] + "*" * (len(digits) - 10) + digits[-4:]


def find_pans(text: str) -> list[dict]:
    """Return masked PAN candidates that pass BOTH a brand prefix and the Luhn check."""
    hits = []
    for m in CANDIDATE.finditer(text):
        raw = m.group(0)
        b = brand(raw)
        if b and luhn_valid(raw):
            hits.append({"brand": b, "masked": mask(raw), "start": m.start()})
    return hits


def pick_saq(profile: dict) -> tuple[str, str]:
    """Simplified merchant SAQ selection. Returns (saq, reason).

    profile keys: channel ('ecommerce' | 'card_present' | 'moto'), stores_cardholder_data,
    fully_outsourced_payment_page (iframe/redirect to a PCI DSS compliant processor),
    site_can_affect_payment_page (for direct post / JavaScript forms),
    terminal ('none' | 'imprint_or_dialout' | 'standalone_ip' | 'p2pe' | 'virtual_terminal'
    | 'payment_application')
    """
    if profile.get("stores_cardholder_data"):
        return "D", "electronic storage of cardholder data: only SAQ D (or a full ROC) fits"
    ch = profile.get("channel")
    if ch == "ecommerce":
        if profile.get("fully_outsourced_payment_page") and not profile.get("site_can_affect_payment_page"):
            return "A", "card-not-present, all payment processing outsourced (iframe or redirect)"
        if profile.get("site_can_affect_payment_page"):
            return "A-EP", "e-commerce site does not take card data but can affect the payment page"
        return "D", "e-commerce that receives card data on its own servers"
    term = profile.get("terminal")
    if term == "p2pe":
        return "P2PE", "only validated PCI P2PE hardware terminals"
    if term == "imprint_or_dialout":
        return "B", "imprint machines or standalone dial-out terminals only"
    if term == "standalone_ip":
        return "B-IP", "standalone PTS-approved terminals with an IP connection to the processor"
    if term == "virtual_terminal":
        return "C-VT", "manual entry into a processor's web-based virtual terminal, one isolated device"
    if term == "payment_application":
        return "C", "payment application connected to the internet, no electronic storage"
    return "D", "does not meet any reduced SAQ's eligibility criteria"
