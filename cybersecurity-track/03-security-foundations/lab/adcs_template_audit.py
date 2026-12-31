"""AD CS audit: risky certificate templates (ESC1 to ESC4, ESC6) and CRL expiry in a two-tier PKI.

Lesson: 03-cryptography-and-pki.md, sections 2.12 to 2.14 (Security+ PKI and identity objectives).
Every CA, template, group and host is FAKE (samples/adcs_estate.json, reserved .example names).

The template rules follow the ESC names from the 2021 research paper "Certified Pre-Owned:
Abusing Active Directory Certificate Services" (SpecterOps). This is a teaching model of the
conditions, not a scanner: real tools read the msPKI-* attributes and ACLs from AD.

Template and CA rules
    ESC1  low-privileged users can enrol, the requester supplies the subject/SAN, the EKU allows
          authentication, and no manager approval or authorised signature stands in the way
    ESC2  low-privileged users can enrol for an Any Purpose or no-EKU certificate, unchecked
    ESC3  low-privileged users can enrol for an enrollment agent (Certificate Request Agent)
          certificate, unchecked: they can then request certificates on behalf of others
    ESC4  a low-privileged group can edit the template (write rights or owner): it can turn the
          template into ESC1 at any time
    ESC6  the CA has EDITF_ATTRIBUTESUBJECTALTNAME2 on: any request may carry its own SAN

CRL rules for the hierarchy (checked against a given date, never the real clock)
    CRL-01  the CRL is past its next update: revocation checks fail for everything below this CA
    CRL-02  the CRL expires inside the warning window (offline root 30 days, online CA 2 days)
    CRL-03  no HTTP CDP: clients that cannot use LDAP (non-Windows, off-domain) cannot check
    CRL-04  a CDP points at the offline root itself: clients wait on a host that is never up
    CRL-05  the offline root's planned republish leaves less than 14 days of overlap

    python cybersecurity-track/03-security-foundations/lab/adcs_template_audit.py
"""

import copy
import json
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

SAMPLE = Path(__file__).resolve().parent / "samples" / "adcs_estate.json"

# Groups any domain user (or a machine account a user can create) is part of.
LOW_PRIV = {"Authenticated Users", "Domain Users", "Domain Computers", "Everyone", "Users"}
AUTH_EKUS = {"Client Authentication", "Smart Card Logon", "PKINIT Client Authentication", "Any Purpose"}
WARN_DAYS = {"root": 30, "issuing": 2}
MIN_ROOT_OVERLAP_DAYS = 14
SEVERITY = {"ESC1": "critical", "ESC4": "critical", "ESC6": "critical", "ESC2": "high",
            "ESC3": "high", "CRL-01": "critical", "CRL-02": "high", "CRL-03": "medium",
            "CRL-04": "medium", "CRL-05": "medium"}


@dataclass
class Finding:
    code: str
    target: str
    message: str

    @property
    def severity(self) -> str:
        return SEVERITY[self.code]


def load_estate(path=SAMPLE) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _low(principals) -> list:
    return sorted(p for p in principals if p in LOW_PRIV)


def _unchecked(t: dict) -> bool:
    """Nothing between the request and the certificate: no manager approval, no signature."""
    return not t["manager_approval"] and t["authorized_signatures"] == 0


def allows_auth(t: dict) -> bool:
    """No EKU at all counts too: such a certificate is valid for any purpose."""
    return not t["ekus"] or bool(AUTH_EKUS & set(t["ekus"]))


def audit_template(t: dict) -> list:
    out = []
    enrol = _low(t["enroll"])
    editors = _low(t["write"] + [t["owner"]])
    if editors:
        out.append(Finding("ESC4", t["name"], f"{', '.join(editors)} can edit the template "
                                              "(can make it ESC1 at any time)"))
    if not t["published"] or not enrol or not _unchecked(t):
        return out  # nobody low-privileged can get a certificate from it as it stands
    who = ", ".join(enrol)
    if t["enrollee_supplies_subject"] and allows_auth(t):
        out.append(Finding("ESC1", t["name"], f"{who} can request an authentication certificate "
                                              "for ANY user (requester supplies the SAN)"))
    if not t["ekus"] or "Any Purpose" in t["ekus"]:
        kind = "no EKU" if not t["ekus"] else "Any Purpose EKU"
        out.append(Finding("ESC2", t["name"], f"{who} can get a certificate with {kind}"))
    if "Certificate Request Agent" in t["ekus"]:
        out.append(Finding("ESC3", t["name"], f"{who} can become an enrollment agent and "
                                              "request certificates on behalf of others"))
    return out


def audit_ca(ca: dict) -> list:
    out = []
    if "EDITF_ATTRIBUTESUBJECTALTNAME2" in ca["edit_flags"]:
        out.append(Finding("ESC6", ca["name"], "EDITF_ATTRIBUTESUBJECTALTNAME2 is on: any request "
                                               "may add its own SAN, on every template"))
    return out


def audit_templates(estate: dict = None) -> list:
    estate = load_estate() if estate is None else estate
    out = []
    for t in estate["templates"]:
        out.extend(audit_template(t))
    for ca in estate["cas"]:
        out.extend(audit_ca(ca))
    return out


def harden(t: dict) -> dict:
    """The usual fix set: requester cannot supply the subject, approval on, editors cleaned."""
    t = copy.deepcopy(t)
    t["enrollee_supplies_subject"] = False
    t["manager_approval"] = True
    t["write"] = [p for p in t["write"] if p not in LOW_PRIV]
    if t["owner"] in LOW_PRIV:
        t["owner"] = "PKI Admins"
    return t


# ------------------------------------------------------------------ CRLs in a two-tier PKI

def _d(s: str) -> date:
    return date.fromisoformat(s)


def _host(url: str) -> str:
    rest = url.split("://", 1)[-1]
    return rest.split("/", 1)[0].lower()


def check_crls(hierarchy: list, today: date) -> list:
    out = []
    for ca in hierarchy:
        left = (_d(ca["crl_next_update"]) - today).days
        if left < 0:
            scope = "EVERY certificate in the PKI" if ca["role"] == "root" else "every certificate it issued"
            out.append(Finding("CRL-01", ca["name"], f"CRL expired {-left} day(s) ago: revocation "
                                                     f"checks now fail for {scope}"))
        elif left <= WARN_DAYS[ca["role"]]:
            out.append(Finding("CRL-02", ca["name"], f"CRL expires in {left} day(s) "
                                                     f"(next update {ca['crl_next_update']})"))
        if not any(u.lower().startswith("http://") for u in ca["cdp"]):
            out.append(Finding("CRL-03", ca["name"], "no HTTP CDP: only " + ", ".join(
                u.split(":", 1)[0] for u in ca["cdp"])))
        if not ca["online"] and any(_host(u) == ca["host"].lower() for u in ca["cdp"]):
            out.append(Finding("CRL-04", ca["name"], f"a CDP points at the offline CA host {ca['host']}"))
        if ca["role"] == "root" and not ca["online"]:
            plan = ca.get("planned_republish")
            gap = (_d(ca["crl_next_update"]) - _d(plan)).days if plan else -1
            if gap < MIN_ROOT_OVERLAP_DAYS:
                why = "no republish planned" if plan is None else f"only {gap} day(s) before expiry"
                out.append(Finding("CRL-05", ca["name"], f"root republish: {why} "
                                                         f"(want {MIN_ROOT_OVERLAP_DAYS}+)"))
    return out


def advance(hierarchy: list, to: date) -> list:
    """Move the calendar to `to`. Online CAs republish on schedule; the offline root does not."""
    out = copy.deepcopy(hierarchy)
    for ca in out:
        if ca["online"] and _d(ca["crl_next_update"]) <= to:
            ca["crl_this_update"] = to.isoformat()
            ca["crl_next_update"] = (to + timedelta(days=ca["crl_period_days"])).isoformat()
    return out


def chain_blockers(issuer: str, hierarchy: list, today: date) -> list:
    """CRLs a client needs to check a leaf from `issuer`; returns the expired ones.

    A leaf needs its issuer's CRL; the issuer's own certificate needs its parent's CRL, and so
    on up to the root's CRL. The root certificate itself is the trust anchor and is not checked.
    """
    by_name = {ca["name"]: ca for ca in hierarchy}
    blockers, ca = [], by_name[issuer]
    while ca is not None:
        if _d(ca["crl_next_update"]) < today:
            blockers.append(ca["name"])
        ca = by_name.get(ca["parent"]) if ca["parent"] else None
    return blockers


def _print(findings: list) -> None:
    for f in findings:
        print(f"{f.code:7} {f.severity:9} {f.target:24} {f.message}")


if __name__ == "__main__":
    estate = load_estate()
    today = _d(estate["as_of"])
    print("== Templates and CA settings ==")
    _print(audit_templates(estate))
    print("\nAfter harden() on every template (the ESC6 CA flag still needs certutil):")
    fixed = dict(estate, templates=[harden(t) for t in estate["templates"]])
    _print(audit_templates(fixed))

    print(f"\n== CRLs on {today} ==")
    _print(check_crls(estate["hierarchy"], today))
    later = date(2027, 1, 11)
    moved = advance(estate["hierarchy"], later)
    print(f"\n== CRLs on {later} if nobody republishes the root ==")
    _print(check_crls(moved, later))
    for ca in moved:
        if ca["role"] == "issuing":
            print(f"leaf from {ca['name']}: blocked by {chain_blockers(ca['name'], moved, later) or 'nothing'}")
