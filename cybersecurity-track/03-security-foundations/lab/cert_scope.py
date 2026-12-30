"""Certificate scope checker: which hosts can a certificate (or its leaked key) impersonate?

Lesson: 03-cryptography-and-pki.md, sections 2.9 and 2.10 (Security+ SY0-801 1.3/1.4).
Every certificate, host and domain below is FAKE (reserved .example names).

Matching follows RFC 9525 (which obsoletes RFC 6125):
    - only the subjectAltName DNS names count; the Common Name is ignored
    - a wildcard must be the WHOLE left-most label ("*.shop.example"), and it matches
      exactly ONE label: it covers www.shop.example, not shop.example, not a.b.shop.example
    - a partial-label wildcard ("f*.shop.example") or a wildcard further right is invalid
      and is ignored by the client

Rule codes
    CS-01  wildcard certificate whose private key sits on more than one server
    CS-02  the key lives on a low-sensitivity host but the names cover a high-sensitivity host
    CS-03  invalid wildcard pattern in the SAN list (clients ignore it; misconfigured request)
    CS-04  EV certificate with a wildcard name (the CA/B Forum EV Guidelines do not allow it)

    python cybersecurity-track/03-security-foundations/lab/cert_scope.py
"""

from dataclasses import dataclass

INVENTORY = {
    "shop.example": "low",
    "www.shop.example": "low",
    "blog.shop.example": "low",
    "dev.shop.example": "low",
    "files.shop.example": "low",
    "login.shop.example": "high",
    "pay.shop.example": "high",
    "api.eu.shop.example": "high",
    "card.pay.shop.example": "high",
}

CERTS = [
    {"id": "C1", "sans": ["*.shop.example"], "validation": "OV",
     "deployed_on": ["www.shop.example", "blog.shop.example", "dev.shop.example"]},
    {"id": "C2", "sans": ["login.shop.example"], "validation": "OV",
     "deployed_on": ["login.shop.example"]},
    {"id": "C3", "sans": ["shop.example", "www.shop.example"], "validation": "DV",
     "deployed_on": ["www.shop.example"]},
    {"id": "C4", "sans": ["f*.shop.example", "files.shop.example"], "validation": "DV",
     "deployed_on": ["files.shop.example"]},
    {"id": "C5", "sans": ["*.pay.shop.example"], "validation": "EV",
     "deployed_on": ["card.pay.shop.example"]},
]


@dataclass
class Finding:
    code: str
    cert: str
    message: str


def _norm(name: str) -> str:
    return name.strip().lower().rstrip(".")


def is_valid_pattern(pattern: str) -> bool:
    """A name is valid if it has no '*', or '*' is the whole left-most label over 2+ labels."""
    labels = _norm(pattern).split(".")
    if "*" not in pattern:
        return all(labels)
    return labels[0] == "*" and "*" not in ".".join(labels[1:]) and len(labels) >= 3


def name_matches(pattern: str, host: str) -> bool:
    """RFC 9525 style match of one presented DNS name against one host name."""
    pattern, host = _norm(pattern), _norm(host)
    if not is_valid_pattern(pattern):
        return False
    if not pattern.startswith("*."):
        return pattern == host
    p_labels, h_labels = pattern.split("."), host.split(".")
    return len(h_labels) == len(p_labels) and h_labels[1:] == p_labels[1:] and h_labels[0] != ""


def kind(cert: dict) -> str:
    wild = any(s.startswith("*") for s in cert["sans"])
    if wild:
        return "wildcard + SAN" if len(cert["sans"]) > 1 else "wildcard"
    return "SAN (multi-name)" if len(cert["sans"]) > 1 else "single-name"


def blast_radius(cert: dict, inventory: dict = None) -> list:
    """Hosts in the inventory that a holder of this certificate's private key can impersonate."""
    inventory = INVENTORY if inventory is None else inventory
    return sorted(h for h in inventory if any(name_matches(s, h) for s in cert["sans"]))


def review(certs: list = None, inventory: dict = None) -> list:
    certs = CERTS if certs is None else certs
    inventory = INVENTORY if inventory is None else inventory
    out = []
    for c in certs:
        wild = [s for s in c["sans"] if "*" in s]
        if any(is_valid_pattern(s) for s in wild) and len(c["deployed_on"]) > 1:
            out.append(Finding("CS-01", c["id"], f"wildcard key on {len(c['deployed_on'])} servers: "
                                                 "one compromise exposes every name it covers"))
        covered_high = [h for h in blast_radius(c, inventory) if inventory[h] == "high"]
        low_homes = [h for h in c["deployed_on"] if inventory.get(h) == "low"]
        if covered_high and low_homes:
            out.append(Finding("CS-02", c["id"], f"key on low host(s) {low_homes} can impersonate "
                                                 f"high host(s) {covered_high}"))
        for s in wild:
            if not is_valid_pattern(s):
                out.append(Finding("CS-03", c["id"], f"invalid wildcard '{s}' is ignored by clients"))
        if c["validation"] == "EV" and wild:
            out.append(Finding("CS-04", c["id"], "EV certificates may not carry wildcard names"))
    return out


if __name__ == "__main__":
    print(f"{'cert':5} {'kind':17} {'val':4} can impersonate")
    for c in CERTS:
        print(f"{c['id']:5} {kind(c):17} {c['validation']:4} {', '.join(blast_radius(c)) or '-'}")
    print()
    for f in review():
        print(f"{f.code}  {f.cert}  {f.message}")
