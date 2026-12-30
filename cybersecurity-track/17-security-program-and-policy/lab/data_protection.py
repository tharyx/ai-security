"""Protecting data fields: tokenisation, masking, pseudonymisation and geofencing, side by side.

Lesson: 03-assets-classification-and-dlp.md, sections 2.8 to 2.11 (Security+ SY0-801 3.3).
Everything here is FAKE: the customers, the e-mail addresses (contoso.example), the phone numbers
(555-01xx, a range kept for fiction), the card numbers (generated at run time from a test-style
prefix, never stored in this file) and the country of each IP range (the three documentation
ranges, mapped to countries we picked for the demo).

What it shows
    1. data structure types and how each one is found (structured, semi-structured, unstructured)
    2. tokenisation with a vault: format-preserving, deterministic, reversible only by allowed roles
    3. static masking and dynamic (role-based) views of the same record
    4. pseudonymisation: a keyed HMAC is linkable but not reversible; a plain hash of a small
       value space is reversible by anyone who can enumerate the space
    5. geofencing: data-residency rules per class and an access decision by source country

    python cybersecurity-track/17-security-program-and-policy/lab/data_protection.py
"""

import base64
import hashlib
import hmac
import ipaddress
import random
from dataclasses import dataclass, field

# ---- 1. structure types ------------------------------------------------------------------

STRUCTURE = {
    "table_row": "structured",
    "csv": "structured",
    "json": "semi-structured",
    "xml": "semi-structured",
    "log_line": "semi-structured",
    "email_body": "unstructured",
    "pdf": "unstructured",
    "chat_message": "unstructured",
    "image": "unstructured",
}

HOW_TO_FIND = {
    "structured": "column-level classification in the data catalogue; tag the column once",
    "semi-structured": "rules on field paths (JSON keys, log fields); schemas drift, so re-scan",
    "unstructured": "content inspection: patterns with checksums, exact data match, classifiers, OCR",
}


def structure_of(fmt: str) -> str:
    """Return the structure type of a data format; unknown formats are treated as unstructured."""
    return STRUCTURE.get(fmt, "unstructured")


# ---- 2. tokenisation ---------------------------------------------------------------------

def luhn_ok(digits: str) -> bool:
    """The Luhn check that card numbers pass (and DLP pattern rules use to cut false positives)."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def make_fake_pan(rng: random.Random, prefix: str = "400000") -> str:
    """A 16-digit test-style number that passes Luhn. Built at run time, never a real card."""
    body = prefix + "".join(str(rng.randrange(10)) for _ in range(15 - len(prefix)))
    for check in "0123456789":
        if luhn_ok(body + check):
            return body + check
    raise AssertionError("unreachable: one check digit always fits")


@dataclass
class TokenVault:
    """Vault tokenisation. The mapping lives only here; the token itself carries no data."""
    seed: int = 7
    allowed_roles: tuple = ("payments-service",)
    forward: dict = field(default_factory=dict)
    reverse: dict = field(default_factory=dict)
    audit: list = field(default_factory=list)

    def __post_init__(self):
        self.rng = random.Random(self.seed)

    def tokenize(self, pan: str) -> str:
        """Same length, same last four digits, and it FAILS Luhn so no system mistakes it for a card."""
        if pan in self.forward:
            return self.forward[pan]
        while True:
            head = [str(self.rng.randrange(10)) for _ in range(len(pan) - 4)]
            token = "".join(head) + pan[-4:]
            if luhn_ok(token):
                # Changing any one digit of a Luhn-valid number makes it invalid.
                head[0] = str((int(head[0]) + 1) % 10)
                token = "".join(head) + pan[-4:]
            if token != pan and token not in self.reverse:
                break
        self.forward[pan] = token
        self.reverse[token] = pan
        return token

    def detokenize(self, token: str, role: str) -> str:
        allowed = role in self.allowed_roles
        self.audit.append({"role": role, "token_last4": token[-4:], "allowed": allowed})
        if not allowed:
            raise PermissionError(f"role '{role}' may not detokenize")
        return self.reverse[token]


# ---- 3. masking --------------------------------------------------------------------------

def mask_pan(pan: str) -> str:
    return "*" * (len(pan) - 4) + pan[-4:]


def mask_email(email: str) -> str:
    local, domain = email.split("@", 1)
    return local[0] + "***@" + domain


def mask_phone(phone: str) -> str:
    return "*" * (len(phone) - 2) + phone[-2:]


MASKERS = {"pan": mask_pan, "email": mask_email, "phone": mask_phone, "name": lambda v: v[0] + "."}

# Dynamic masking: one stored record, a different view per role. Unknown role: nothing.
VIEW_POLICY = {
    "support-agent": {"name": "clear", "email": "mask", "phone": "mask", "pan": "mask"},
    "fraud-analyst": {"name": "clear", "email": "clear", "phone": "clear", "pan": "token"},
    "data-scientist": {"name": "drop", "email": "pseudonym", "phone": "drop", "pan": "drop"},
    "payments-service": {"name": "clear", "email": "drop", "phone": "drop", "pan": "clear"},
}


# ---- 4. pseudonymisation and the plain-hash trap -----------------------------------------

def demo_key() -> bytes:
    """Lab-only key, assembled at run time. A real key lives in a KMS or HSM, never in code."""
    return "-".join(["lab", "only", "pseudonym", "key"]).encode()


def pseudonymise(value: str, key: bytes) -> str:
    """Keyed HMAC: the same input gives the same pseudonym (joins still work), but without the
    key nobody can rebuild the mapping. Under GDPR and DPDP this is still personal data."""
    return "p_" + hmac.new(key, value.strip().lower().encode(), hashlib.sha256).hexdigest()[:12]


def plain_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def reverse_by_enumeration(digest: str, candidates) -> str | None:
    """What an attacker does to a plain hash of a small value space (IDs, PINs, phone numbers)."""
    for c in candidates:
        if plain_hash(c) == digest:
            return c
    return None


def employee_ids():
    return (f"E{n}" for n in range(1000, 10000))


def view(record: dict, role: str, vault: TokenVault, key: bytes) -> dict:
    policy = VIEW_POLICY.get(role, {})
    out = {"id": record["id"]}
    for fieldname, value in record.items():
        if fieldname == "id":
            continue
        how = policy.get(fieldname, "drop")
        if how == "clear":
            out[fieldname] = value
        elif how == "mask":
            out[fieldname] = MASKERS[fieldname](value)
        elif how == "token":
            out[fieldname] = vault.tokenize(value)
        elif how == "pseudonym":
            out[fieldname] = pseudonymise(value, key)
    return out


# ---- 5. geofencing -----------------------------------------------------------------------

# FAKE geo table over the documentation ranges (real geo-IP databases are approximate too).
GEO = {
    ipaddress.ip_network("192.0.2.0/24"): "IN",
    ipaddress.ip_network("198.51.100.0/24"): "SG",
    ipaddress.ip_network("203.0.113.0/24"): "US",
}

# Where each class may be stored and read from. None = no location rule.
RESIDENCY = {"Restricted": {"IN"}, "Confidential": {"IN", "SG"}, "Internal": None, "Public": None}


def country_of(ip: str) -> str | None:
    addr = ipaddress.ip_address(ip)
    for net, cc in GEO.items():
        if addr in net:
            return cc
    return None


def check_store(store: dict) -> list[str]:
    """Every copy counts: primary, replicas and backups."""
    allowed = RESIDENCY[store["classification"]]
    if allowed is None:
        return []
    findings = []
    for where in [store["primary"], *store.get("replicas", []), *store.get("backups", [])]:
        if where not in allowed:
            findings.append(f"{store['name']}: {store['classification']} copy in {where}, "
                            f"allowed only in {', '.join(sorted(allowed))}")
    return findings


def access_decision(classification: str, source_ip: str) -> str:
    allowed = RESIDENCY[classification]
    if allowed is None:
        return "allow"
    cc = country_of(source_ip)
    if cc is None:
        return "step-up"          # unknown location: ask for more proof, do not guess
    return "allow" if cc in allowed else "deny"


# ---- comparison table (what the lesson prints) -------------------------------------------

COMPARISON = [
    # technique, reversible?, who can reverse, keeps format, still personal data?
    ("encryption", "yes", "holder of the key", "no (unless FPE)", "yes"),
    ("tokenisation (vault)", "yes", "the vault, for allowed roles", "can", "yes, inside the vault"),
    ("static masking", "no", "nobody (copy is changed)", "yes", "often yes (partial)"),
    ("dynamic masking", "n/a", "stored data unchanged", "yes", "yes"),
    ("keyed pseudonym (HMAC)", "no", "nobody, but linkable", "no", "yes"),
    ("plain hash, small space", "in practice yes", "anyone who enumerates", "no", "yes"),
    ("encoding (base64)", "yes", "anyone", "no", "yes: not protection"),
]


def sample_record() -> dict:
    rng = random.Random(2026)
    return {"id": "C-0001", "name": "Alice Example", "email": "alice@contoso.example",
            "phone": "+1-555-0101", "pan": make_fake_pan(rng)}


def main() -> int:
    print("== 1. Structure types ==")
    for fmt in ("table_row", "json", "log_line", "email_body", "pdf"):
        s = structure_of(fmt)
        print(f"{fmt:<12} {s:<16} find it by: {HOW_TO_FIND[s]}")

    rec = sample_record()
    vault = TokenVault()
    key = demo_key()
    print("\n== 2. One record, many protections ==")
    print(f"original      pan={rec['pan']}  luhn={luhn_ok(rec['pan'])}")
    tok = vault.tokenize(rec["pan"])
    print(f"token         pan={tok}  luhn={luhn_ok(tok)}  same token again: {vault.tokenize(rec['pan']) == tok}")
    print(f"static mask   pan={mask_pan(rec['pan'])}  email={mask_email(rec['email'])}")
    b64 = base64.b64encode(rec["email"].encode()).decode()
    print(f"base64        email={b64}  (decodes to {base64.b64decode(b64).decode()}: not protection)")

    print("\n== 3. Dynamic masking: the same row per role ==")
    for role in ("support-agent", "fraud-analyst", "data-scientist", "payments-service", "intern"):
        print(f"{role:<17} {view(rec, role, vault, key)}")

    print("\n== 4. Detokenisation is a privileged, logged action ==")
    for role in ("payments-service", "support-agent"):
        try:
            vault.detokenize(tok, role)
            print(f"{role:<17} allowed")
        except PermissionError as e:
            print(f"{role:<17} DENIED ({e})")
    print(f"audit trail: {vault.audit}")

    print("\n== 5. Plain hash vs keyed pseudonym ==")
    h = plain_hash("E4821")
    print(f"plain sha256 of an employee id, reversed by trying E1000..E9999: {reverse_by_enumeration(h, employee_ids())}")
    print(f"keyed pseudonym of the same id: {pseudonymise('E4821', key)} (no key, no way back)")

    print("\n== 6. Geofencing ==")
    stores = [
        {"name": "kyc-docs", "classification": "Restricted", "primary": "IN", "replicas": ["IN"], "backups": ["SG"]},
        {"name": "crm", "classification": "Confidential", "primary": "IN", "replicas": ["SG"]},
        {"name": "wiki", "classification": "Internal", "primary": "US"},
    ]
    for s in stores:
        found = check_store(s)
        print(f"{s['name']:<9} {'OK' if not found else '; '.join(found)}")
    for ip in ("192.0.2.10", "198.51.100.7", "203.0.113.5", "100.64.0.9"):
        print(f"Restricted read from {ip:<13} ({country_of(ip) or '??'}): {access_decision('Restricted', ip)}")

    print("\n== 7. Techniques compared ==")
    print(f"{'technique':<24} {'reversible':<16} {'who can reverse':<30} {'format':<16} personal data?")
    for row in COMPARISON:
        print(f"{row[0]:<24} {row[1]:<16} {row[2]:<30} {row[3]:<16} {row[4]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
