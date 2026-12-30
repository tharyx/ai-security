"""Fail-open vs fail-closed, inline vs tap, active vs passive: audit a fake device list.

Lesson: 05-security-architecture-and-operations.md, section 2.10 (Security+ SY0-801 3.2).
Every device, zone and service below is FAKE.

Rule codes
    FM-01  device on a tap / SPAN port is set to block: it only sees a copy, so it cannot
    FM-02  inline device fails OPEN in front of Confidential or Restricted data with no compensating control
    FM-03  fail-open with no alert when the bypass happens (a silent hole)
    FM-04  door on an escape route is fail-secure (locks on power loss): a life-safety finding
    FM-05  inline fail-closed device with no HA partner in front of a service that must stay up

    python cybersecurity-track/03-security-foundations/lab/fail_modes.py
"""

from dataclasses import dataclass

HIGH_CLASSES = {"Confidential", "Restricted"}

DEVICES = [
    {"id": "D01", "kind": "IPS", "placement": "inline", "action": "block", "fail": "closed",
     "protects": "Restricted", "ha_pair": True, "bypass_alert": True, "compensating": ""},
    {"id": "D02", "kind": "IDS sensor", "placement": "tap", "action": "block", "fail": "open",
     "protects": "Confidential", "ha_pair": False, "bypass_alert": True, "compensating": ""},
    {"id": "D03", "kind": "WAF", "placement": "inline", "action": "block", "fail": "open",
     "protects": "Restricted", "ha_pair": False, "bypass_alert": False, "compensating": ""},
    {"id": "D04", "kind": "web proxy", "placement": "inline", "action": "block", "fail": "open",
     "protects": "Internal", "ha_pair": False, "bypass_alert": True, "compensating": ""},
    {"id": "D05", "kind": "fire-exit door lock", "placement": "inline", "action": "block", "fail": "closed",
     "protects": "life-safety", "ha_pair": False, "bypass_alert": True, "compensating": ""},
    {"id": "D06", "kind": "server-room door lock", "placement": "inline", "action": "block", "fail": "closed",
     "protects": "Restricted", "ha_pair": False, "bypass_alert": True, "compensating": ""},
    {"id": "D07", "kind": "email gateway", "placement": "inline", "action": "block", "fail": "closed",
     "protects": "availability", "ha_pair": False, "bypass_alert": True, "compensating": ""},
    {"id": "D08", "kind": "NAC (802.1X)", "placement": "inline", "action": "block", "fail": "open",
     "protects": "Confidential", "ha_pair": True, "bypass_alert": True,
     "compensating": "fallback VLAN reaches only the remediation server"},
    {"id": "D09", "kind": "NetFlow collector", "placement": "tap", "action": "alert", "fail": "open",
     "protects": "Internal", "ha_pair": False, "bypass_alert": True, "compensating": ""},
]


@dataclass
class Finding:
    code: str
    device: str
    message: str


def audit(devices: list[dict]) -> list[Finding]:
    out = []
    for d in devices:
        def f(code, msg):
            out.append(Finding(code, d["id"], f"{d['kind']}: {msg}"))

        if d["placement"] == "tap" and d["action"] == "block":
            f("FM-01", "on a tap it sees a copy of the traffic; it can alert, not block")
        if d["placement"] == "inline" and d["fail"] == "open":
            if d["protects"] in HIGH_CLASSES and not d["compensating"]:
                f("FM-02", f"fails open in front of {d['protects']} data with no compensating control")
            if not d["bypass_alert"]:
                f("FM-03", "fails open silently: no alert when traffic bypasses inspection")
        if d["protects"] == "life-safety" and d["fail"] == "closed":
            f("FM-04", "escape-route door locks on power loss; it must fail safe (unlock)")
        if (d["placement"] == "inline" and d["fail"] == "closed" and d["protects"] == "availability"
                and not d["ha_pair"]):
            f("FM-05", "single inline device that fails closed: its outage is a service outage")
    return out


def outcome(device: dict, healthy: bool, malicious: bool) -> str:
    """What happens to one connection through this device."""
    if device["placement"] == "tap":
        if not healthy:
            return "passes, unseen (visibility lost)"
        return "passes, alert raised" if malicious else "passes, logged"
    if healthy:
        if malicious and device["action"] == "block":
            return "blocked"
        return "passes, inspected"
    if device["fail"] == "open":
        return "passes, UNINSPECTED"
    return "dropped (outage)"


def recommend(device: dict) -> str:
    if device["placement"] == "tap":
        return "n/a: a passive device never stops traffic; monitor its health instead"
    if device["protects"] == "life-safety":
        return "fail-safe / open: people must be able to leave"
    if device["protects"] in HIGH_CLASSES:
        if device["compensating"]:
            return f"fail-open is acceptable here only because: {device['compensating']}"
        return "fail-closed: losing confidentiality is worse than losing the service for a while"
    if device["protects"] == "availability":
        return "fail-closed only with an HA pair; otherwise fail-open with a bypass alert"
    return "fail-open with a bypass alert is usually acceptable"


def main() -> int:
    print(f"{'ID':<4} {'device':<22} {'place':<7} {'fail':<7} healthy+attack       | failed+attack")
    for d in DEVICES:
        print(f"{d['id']:<4} {d['kind']:<22} {d['placement']:<7} {d['fail']:<7} "
              f"{outcome(d, True, True):<20} | {outcome(d, False, True)}")
    found = audit(DEVICES)
    print(f"\n{len(DEVICES)} devices audited, {len(found)} findings")
    for x in found:
        print(f"  {x.device}  {x.code}  {x.message}")
    print("\nRecommendations")
    for d in DEVICES:
        print(f"  {d['id']}  {recommend(d)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
