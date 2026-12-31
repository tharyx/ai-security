"""NIST RMF authorization-package checker: categorisation, SSP, SAR and POA&M consistency.

A FAKE package (samples/rmf_package.json) holds what an authorizing official (AO) reads:
the FIPS 199 categorisation, the system security plan (SSP) control list, the security
assessment report (SAR) findings and the plan of action and milestones (POA&M).
The checker finds the problems an assessor or an AO's staff would find by hand.

Finding codes
    RMF-01  baseline lower than the FIPS 199 high-water mark (max of C, I, A)
    RMF-02  control ID malformed or from an unknown SP 800-53 Rev. 5 family
    RMF-03  SSP control planned or partially implemented with no POA&M item
    RMF-04  SAR finding (other than satisfied) not tracked in the POA&M
    RMF-05  POA&M item with no owner or no milestones
    RMF-06  open POA&M item past its scheduled completion date
    RMF-07  risk accepted by someone other than the authorizing official
    RMF-08  inherited (common) control with no named provider
    RMF-09  authorization past its termination date with no ongoing authorization

Control IDs are normalised, so "SI-02(07)" (zero-padded, as NIST's OSCAL-style lists show it)
and "SI-2(7)" are the same control.

    python cybersecurity-track/04-risk-management-and-iso27001/lab/rmf_package_check.py
"""

import json
import re
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLE = HERE / "samples" / "rmf_package.json"
AS_OF = date(2026, 12, 31)

# SP 800-53 Rev. 5: 20 control families.
FAMILIES = {
    "AC": "Access Control", "AT": "Awareness and Training", "AU": "Audit and Accountability",
    "CA": "Assessment, Authorization, and Monitoring", "CM": "Configuration Management",
    "CP": "Contingency Planning", "IA": "Identification and Authentication",
    "IR": "Incident Response", "MA": "Maintenance", "MP": "Media Protection",
    "PE": "Physical and Environmental Protection", "PL": "Planning", "PM": "Program Management",
    "PS": "Personnel Security", "PT": "PII Processing and Transparency", "RA": "Risk Assessment",
    "SA": "System and Services Acquisition", "SC": "System and Communications Protection",
    "SI": "System and Information Integrity", "SR": "Supply Chain Risk Management",
}
LEVELS = {"low": 1, "moderate": 2, "high": 3}
CONTROL_ID = re.compile(r"^([A-Za-z]{2})-0*(\d{1,2})(?:\(0*(\d{1,2})\))?$")


@dataclass
class Finding:
    code: str
    ref: str
    message: str


def load(path: Path = SAMPLE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def normalise(control: str) -> str:
    """'si-02(07)' -> 'SI-2(7)'. Returns '' when the ID is malformed or the family unknown."""
    m = CONTROL_ID.match(control.strip())
    if not m or m.group(1).upper() not in FAMILIES:
        return ""
    base = f"{m.group(1).upper()}-{int(m.group(2))}"
    return f"{base}({int(m.group(3))})" if m.group(3) else base


def high_water_mark(fips199: dict) -> str:
    return max((fips199.get(k, "low").lower() for k in ("confidentiality", "integrity", "availability")),
               key=LEVELS.get)


def check(pkg: dict, as_of: date = AS_OF) -> list:
    out: list = []
    ao = pkg.get("authorizing_official", "").strip()

    hwm = high_water_mark(pkg.get("fips199", {}))
    baseline = pkg.get("baseline", "").lower()
    if LEVELS.get(baseline, 0) < LEVELS[hwm]:
        out.append(Finding("RMF-01", pkg.get("system", "?"),
                           f"baseline '{baseline or 'none'}' is below the FIPS 199 high-water mark '{hwm}'"))

    ssp = {}
    for row in pkg.get("ssp_controls", []):
        cid = normalise(row.get("id", ""))
        if not cid:
            out.append(Finding("RMF-02", row.get("id", "?"), "not a valid SP 800-53 Rev. 5 control ID"))
            continue
        ssp[cid] = row
        if row.get("status") == "inherited" and not row.get("provider", "").strip():
            out.append(Finding("RMF-08", cid, "inherited control with no named common control provider"))

    poam = pkg.get("poam", [])
    poam_controls = {normalise(p.get("control", "")) for p in poam}
    poam_sources = {p.get("source", "") for p in poam}

    for cid, row in ssp.items():
        if row.get("status") in ("planned", "partially_implemented") and cid not in poam_controls:
            out.append(Finding("RMF-03", cid, f"SSP says '{row['status']}' but no POA&M item tracks it"))

    for f in pkg.get("sar_findings", []):
        if f.get("result") != "satisfied" and f.get("id") not in poam_sources:
            out.append(Finding("RMF-04", f.get("id", "?"),
                               f"SAR finding on {f.get('control', '?')} is not in the POA&M"))

    for p in poam:
        pid = p.get("id", "?")
        if not normalise(p.get("control", "")):
            out.append(Finding("RMF-02", pid, f"POA&M control '{p.get('control')}' is not a valid ID"))
        if not p.get("owner", "").strip() or not p.get("milestones"):
            out.append(Finding("RMF-05", pid, "no owner or no milestones"))
        due = p.get("scheduled_completion", "")
        if p.get("status") == "open" and due and date.fromisoformat(due) < as_of:
            out.append(Finding("RMF-06", pid, f"open and past its scheduled completion {due}"))
        if p.get("status") == "risk_accepted" and p.get("accepted_by", "").strip() != ao:
            out.append(Finding("RMF-07", pid, f"risk accepted by '{p.get('accepted_by') or 'nobody'}', "
                                              f"not the authorizing official"))

    auth = pkg.get("authorization", {})
    end = auth.get("termination_date", "")
    if end and date.fromisoformat(end) < as_of and not auth.get("ongoing_authorization"):
        out.append(Finding("RMF-09", pkg.get("system", "?"),
                           f"authorization ended {end} and ongoing authorization is not in place"))
    return out


def report(pkg: dict, findings: list) -> str:
    fam = sorted({normalise(r["id"]).split("-")[0] for r in pkg.get("ssp_controls", []) if normalise(r["id"])})
    lines = [f"System: {pkg.get('system')}  (FIPS 199 high-water mark: "
             f"{high_water_mark(pkg.get('fips199', {}))}; baseline claimed: {pkg.get('baseline')})",
             f"SSP controls: {len(pkg.get('ssp_controls', []))} in families {', '.join(fam)}",
             f"SAR findings: {len(pkg.get('sar_findings', []))}  POA&M items: {len(pkg.get('poam', []))}",
             f"Findings ({len(findings)}):"]
    lines += [f"  {f.code}  {f.ref:<10} {f.message}" for f in findings]
    return "\n".join(lines)


def main() -> int:
    pkg = load()
    findings = check(pkg)
    print(report(pkg, findings))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
