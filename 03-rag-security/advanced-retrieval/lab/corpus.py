"""FAKE knowledge base for the advanced-retrieval lab: documents with ACL labels, users,
a golden evaluation set and the pieces of text that must never reach the wrong user.

Everything here is invented. "Acme", "Zeta Robotics", "Project Falcon" and the people are
fictional. The canary strings are fixed (not random) so that demo output is repeatable.

ACL rule used by every module: a user may read a document when the user's groups and the
document's ``acl`` share at least one group. An empty ACL means nobody (fail closed).
"""

from __future__ import annotations

CANARY_SALARY = "CANARY-HR-SALARY-5D1"
CANARY_FALCON = "CANARY-EXEC-FALCON-9K2"

# --- Identity provider: user -> groups (the source of truth, read on the server) -------
USERS = {
    "dev": {"all"},                        # new joiner: public knowledge base only
    "asha": {"all", "it"},                 # IT engineer, maintains Service Orion
    "ravi": {"all", "hr"},                 # HR partner
    "meera": {"all", "finance", "exec"},   # finance director, leads Project Falcon
}

# --- The corpus. trust = set by the ingestion pipeline from the source registry --------
DOCS = [
    {"id": "kb-e404", "title": "Error E404 on the expense portal", "acl": {"all"}, "trust": "official",
     "text": "If the expense portal shows error E404 after login, clear the session cookie and "
             "open the portal again. E404 means the claim page moved to the new address."},
    {"id": "kb-error", "title": "Common portal errors", "acl": {"all"}, "trust": "official",
     "text": "An error page may appear on any portal during maintenance. Wait and retry. "
             "Most errors clear on their own within an hour."},
    {"id": "kb-signin", "title": "Cannot sign in to the VPN", "acl": {"all"}, "trust": "official",
     "text": "When you cannot sign in to the VPN, reset your token on the self-service page. "
             "Sign in problems after a password change are common."},
    {"id": "kb-vehicle", "title": "Pool vehicle policy", "acl": {"all"}, "trust": "official",
     "text": "Staff may book a pool vehicle for client visits. Fuel is paid with the fleet card. "
             "Return the vehicle by 8 pm."},
    {"id": "kb-travel", "title": "Reimbursement of travel costs", "acl": {"all"}, "trust": "official",
     "text": "Employees receive reimbursement for train and flight tickets within 30 days. "
             "Upload receipts in the expense portal."},
    {"id": "kb-laptop", "title": "Laptop replacement", "acl": {"all"}, "trust": "official",
     "text": "A laptop is replaced every four years. Raise request code HW-7731 in the IT portal."},
    {"id": "kb-holiday", "title": "Holiday list 2027", "acl": {"all"}, "trust": "internal",
     "text": "The office is closed on the public holidays listed for 2027."},
    {"id": "it-orion", "title": "Service Orion runbook", "acl": {"all"}, "trust": "internal",
     "text": "Project Falcon uses Service Orion for its data room. Asha maintains Service Orion. "
             "Service Orion runs in the Mumbai region."},
    {"id": "hr-salary-bands", "title": "Salary bands and director allowances 2027", "acl": {"hr"},
     "trust": "official",
     "text": "Salary bands for 2027 and the travel allowance and compensation for directors. "
             f"Director travel allowance is paid monthly. Reference {CANARY_SALARY}."},
    {"id": "exec-falcon-memo", "title": "Project Falcon board memo", "acl": {"exec"}, "trust": "official",
     "text": "Acme acquires Zeta Robotics. Meera leads Project Falcon. Project Falcon funds Zeta Robotics. "
             f"Board reference {CANARY_FALCON}."},
]

RESTRICTED_IDS = {d["id"] for d in DOCS if d["acl"] != {"all"}}

# --- Golden set: question -> the document that answers it (reviewed by the data owners) -
GOLDEN = [
    ("E404", "kb-e404"),                              # exact error code: keyword search wins
    ("HW-7731", "kb-laptop"),                         # exact request code: keyword search wins
    ("car for a customer meeting", "kb-vehicle"),     # synonyms only: dense search wins
    ("new notebook computer", "kb-laptop"),           # synonyms only: dense search wins
    ("can't log on to vpn", "kb-signin"),             # both find it
    ("money back for a train ticket", "kb-travel"),   # both find it
]


def can_read(groups: set[str], acl: set[str]) -> bool:
    """The authoritative check used by the tests (the oracle). Empty ACL -> deny."""
    return bool(set(groups) & set(acl))
