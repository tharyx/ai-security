"""Exposure-first prioritiser: rank findings by what an attacker can reach, not by CVSS.

A small local version of the idea in module 08 (`vm_prioritizer.py`), kept
separate on purpose: labs do not import across modules.

Order of questions, the same way an attacker with AI tooling would ask them:
1. Can I reach it from the internet?  2. Is it already being exploited (KEV)?
3. What privilege does it lead to?    4. Only then: how severe is it (CVSS)?

An exposed credential is treated as *active access*, not as a "finding to schedule".
All CVE IDs use the year 2099 on purpose: they are fake.
"""

from __future__ import annotations

from dataclasses import dataclass

PRIVILEGE_WEIGHT = {"admin": 3, "data": 2, "user": 1, "none": 0}


@dataclass(frozen=True)
class Finding:
    fid: str
    asset: str
    title: str
    internet_facing: bool
    kev: bool
    cvss: float | None             # None for things that are not CVEs (a leaked key)
    reachable_privilege: str       # admin | data | user | none
    exposed_credential: bool = False


FINDINGS: tuple[Finding, ...] = (
    Finding("F1", "VPN-GW-01", "CVE-2099-3101 auth bypass", True, True, 6.5, "admin"),
    Finding("F2", "LAB-OLD-09", "CVE-2099-3102 RCE", False, False, 9.8, "none"),
    Finding("F3", "repo:reporting-sync", "integration key committed to a repo", True, False, None,
            "data", exposed_credential=True),
    Finding("F4", "WEB-01", "CVE-2099-3103 SSRF", True, False, 7.2, "data"),
    Finding("F5", "DB-ORA-02", "CVE-2099-3104 privilege escalation", False, True, 7.8, "admin"),
    Finding("F6", "HR-APP-02", "CVE-2099-3105 XSS", False, False, 5.4, "user"),
    Finding("F7", "JUMP-01", "CVE-2099-3106 RCE", False, False, 9.1, "admin"),
)


def tier(f: Finding) -> str:
    """P1: act now (hours). P2: days. P3: normal cycle."""
    if f.exposed_credential and f.reachable_privilege != "none":
        return "P1"            # someone may already be using it
    if f.internet_facing and f.kev:
        return "P1"
    if f.kev and PRIVILEGE_WEIGHT[f.reachable_privilege] >= 2:
        return "P2"
    if f.internet_facing and PRIVILEGE_WEIGHT[f.reachable_privilege] >= 1:
        return "P2"
    return "P3"


def sort_key(f: Finding) -> tuple:
    return (
        tier(f),
        -int(f.internet_facing),
        -int(f.kev),
        -PRIVILEGE_WEIGHT[f.reachable_privilege],
        -(f.cvss or 0.0),
        f.fid,
    )


def prioritise(findings=FINDINGS) -> list[tuple[str, Finding]]:
    return [(tier(f), f) for f in sorted(findings, key=sort_key)]


def cvss_only(findings=FINDINGS) -> list[Finding]:
    """The naive order most teams start with, for comparison."""
    return sorted(findings, key=lambda f: (-(f.cvss or 0.0), f.fid))
