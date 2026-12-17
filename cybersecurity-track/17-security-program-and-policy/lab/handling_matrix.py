"""Classification + handling standard, and a checker for a fake data-flow inventory.

The standard is data (HANDLING below), so the same table drives the lesson, the checker and
the tests. Every dataset, person and destination in fixtures/data_flows.json is FAKE.

Rule codes
    HM-01  data sent to a personal mailbox (only Public may go there)
    HM-02  sent outside without the encryption its class needs
    HM-03  pasted or uploaded into a public (unapproved) AI tool
    HM-04  sent to the approved enterprise AI service, but the class is above what it is approved for
    HM-05  stored without encryption at rest where the class needs it
    HM-06  printed on a device the class does not allow
    HM-07  disposal method weaker than the class needs (NIST SP 800-88 clear < purge < destroy)
    HM-08  no classification label: treated as Confidential until the owner labels it
    HM-09  disposal of Restricted media without a certificate of sanitisation

    python cybersecurity-track/17-security-program-and-policy/lab/handling_matrix.py
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "data_flows.json"

CLASSES = ["Public", "Internal", "Confidential", "Restricted"]
DEFAULT_FOR_UNLABELLED = "Confidential"

# Disposal strength, weakest first. Crypto-erase is a purge technique when the key really is
# destroyed and the media encrypted everything from day one (NIST SP 800-88).
DISPOSAL_STRENGTH = {"delete": 0, "clear": 1, "purge": 2, "crypto_erase": 2, "destroy": 3}

HANDLING = {
    "Public": dict(personal_email=True, external_needs_encryption=False, public_ai=True,
                   enterprise_ai=True, storage_encryption=False, print_on={"shared", "secure"},
                   disposal_min="delete", certificate=False),
    "Internal": dict(personal_email=False, external_needs_encryption=True, public_ai=False,
                     enterprise_ai=True, storage_encryption=False, print_on={"shared", "secure"},
                     disposal_min="clear", certificate=False),
    "Confidential": dict(personal_email=False, external_needs_encryption=True, public_ai=False,
                         enterprise_ai=True, storage_encryption=True, print_on={"secure"},
                         disposal_min="purge", certificate=False),
    "Restricted": dict(personal_email=False, external_needs_encryption=True, public_ai=False,
                       enterprise_ai=False, storage_encryption=True, print_on=set(),
                       disposal_min="purge", certificate=True),
}

SEVERITY = {"Public": "low", "Internal": "medium", "Confidential": "high", "Restricted": "critical"}


@dataclass
class Violation:
    rule: str
    flow_id: str
    severity: str
    message: str


def load_flows(path: Path = FIXTURE) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))["flows"]


def effective_class(flow: dict) -> str:
    label = flow.get("classification") or ""
    return label if label in CLASSES else DEFAULT_FOR_UNLABELLED


def check_flow(flow: dict) -> list[Violation]:
    fid = flow["id"]
    cls = effective_class(flow)
    rule = HANDLING[cls]
    sev = SEVERITY[cls]
    action, dest = flow["action"], flow.get("destination", "")
    out: list[Violation] = []

    def v(code: str, msg: str) -> None:
        out.append(Violation(code, fid, sev, msg))

    if not flow.get("classification"):
        v("HM-08", f"no label; handled as {DEFAULT_FOR_UNLABELLED} until the owner classifies it")

    if action == "transmit":
        if dest == "personal_email" and not rule["personal_email"]:
            v("HM-01", f"{cls} data sent to a personal mailbox")
        elif flow.get("external") and rule["external_needs_encryption"] and not flow.get("encrypted"):
            v("HM-02", f"{cls} data sent outside the company without encryption")
    elif action == "ai_prompt":
        if dest == "public_ai" and not rule["public_ai"]:
            v("HM-03", f"{cls} data pasted into a public AI tool")
        elif dest == "enterprise_ai" and not rule["enterprise_ai"]:
            v("HM-04", f"{cls} data is above what the enterprise AI service is approved for")
    elif action == "store":
        if rule["storage_encryption"] and not flow.get("encrypted"):
            v("HM-05", f"{cls} data stored without encryption at rest")
    elif action == "print":
        printer = flow.get("printer", "shared")
        if printer not in rule["print_on"]:
            allowed = ", ".join(sorted(rule["print_on"])) or "no printing"
            v("HM-06", f"{cls} printed on a {printer} printer (allowed: {allowed})")
    elif action == "dispose":
        method = flow.get("method", "delete")
        if DISPOSAL_STRENGTH.get(method, -1) < DISPOSAL_STRENGTH[rule["disposal_min"]]:
            v("HM-07", f"{cls} media disposed by '{method}'; minimum is '{rule['disposal_min']}'")
        if rule["certificate"] and not flow.get("certificate"):
            v("HM-09", f"{cls} media disposed without a certificate of sanitisation")
    return out


def check_all(flows: list[dict]) -> list[Violation]:
    return [x for f in flows for x in check_flow(f)]


def matrix_rows() -> list[list[str]]:
    """The handling standard as table rows (used in the lesson)."""
    rows = []
    for c in CLASSES:
        r = HANDLING[c]
        rows.append([
            c,
            "allowed" if r["personal_email"] else "never",
            "encrypt" if r["external_needs_encryption"] else "plain OK",
            "yes" if r["public_ai"] else "no",
            "yes" if r["enterprise_ai"] else "no",
            "encrypt" if r["storage_encryption"] else "optional",
            ", ".join(sorted(r["print_on"])) or "no",
            r["disposal_min"] + (" + certificate" if r["certificate"] else ""),
        ])
    return rows


def main() -> int:
    head = ["Class", "Personal mail", "Outside", "Public AI", "Ent. AI", "At rest", "Print", "Dispose"]
    print(" | ".join(head))
    for row in matrix_rows():
        print(" | ".join(row))
    flows = load_flows()
    vs = check_all(flows)
    print(f"\n{len(flows)} flows checked, {len(vs)} violations")
    for x in vs:
        print(f"  {x.flow_id}  {x.rule}  {x.severity:<8} {x.message}")
    return 1 if vs else 0


if __name__ == "__main__":
    sys.exit(main())
