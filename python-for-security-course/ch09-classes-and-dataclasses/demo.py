"""Chapter 09 demo: run the solutions and print what they do.

    python python-for-security-course/ch09-classes-and-dataclasses/demo.py
"""

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"ch09_demo_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    m1 = load("ex01_severity_and_findings")
    S, F = m1.Severity, m1.Finding
    print("== ex01: severity sorts as a number ==")
    print("text sort :", sorted(["high", "low", "critical", "medium"]))
    print("enum sort :", [s.name for s in sorted([S.HIGH, S.LOW, S.CRITICAL, S.MEDIUM], reverse=True)])
    f = F("TLS_DISABLED", "WEB-01.example.com", "high", "TLS is off")
    print("finding   :", f)
    try:
        f.severity = S.LOW
    except Exception as exc:          # dataclasses.FrozenInstanceError
        print("edit it   :", type(exc).__name__, "-", exc)

    m2 = load("ex02_alert_dedup")
    A = m2.Alert
    raw = [A("BRUTE_FORCE", "vpn-01", 100), A("BRUTE_FORCE", "VPN-01", 160, count=4),
           A("NEW_ADMIN", "dc-01", 120), A("BRUTE_FORCE", "vpn-01", 130)]
    print("\n== ex02: 4 raw alerts ->", len(m2.dedupe(raw)), "groups ==")
    for g in m2.dedupe(raw):
        print(f"  {g.rule:<12} {g.host:<7} x{g.count}  first={g.first_ts} last={g.last_ts}")

    m3 = load("ex03_redacted_secret")
    secret = m3.RedactedSecret("FAKE-not-a-real-password")
    acct = m3.ServiceAccount("svc-backup", api_token="FAKE-token-value", db_password=secret)
    print("\n== ex03: secrets in repr / str / f-string / dataclass ==")
    print("  repr   :", repr(secret))
    print("  f-str  :", f"password={secret}")
    print("  account:", acct)
    print("  safe   :", acct.safe_dict())

    m4 = load("ex04_asset_inventory")
    inv = m4.Inventory()
    inv.add(m4.Asset("web-01.example.com", "192.0.2.10", "team-web", "prod", True, {"pci"}))
    inv.add(m4.Asset("db-01.example.com", "192.0.2.20", "team-dba", "prod", tags={"pci", "oracle"}))
    inv.add(m4.Asset("dev-01.example.com", "198.51.100.5", "team-web"))
    print("\n== ex04: inventory ==")
    print("  who owns 192.0.2.20? ", inv.by_ip("192.0.2.20").owner)
    print("  internet-facing prod:", [a.hostname for a in inv.internet_facing_prod()])
    try:
        inv.add(m4.Asset("rogue.example.com", "192.0.2.10", "nobody"))
    except ValueError as exc:
        print("  duplicate ip        :", exc)

    m5 = load("ex05_findings_register")
    S5, F5 = m5.Severity, m5.Finding
    reg = m5.FindingsRegister()
    reg.add(F5("TLS_DISABLED", "web-01.example.com", S5.MEDIUM))
    reg.add(F5("TLS_DISABLED", "WEB-01.example.com", S5.HIGH))
    reg.add(F5("DEFAULT_PASSWORD", "db-01.example.com", S5.CRITICAL))
    reg.add(F5("DEBUG_ON", "dev-01.example.com", S5.LOW))
    reg.set_status(("DEBUG_ON", "dev-01.example.com"), "accepted", reason="dev only, ticket SEC-1")
    print("\n== ex05: findings register ==")
    for item in reg.prioritised():
        print(f"  {item.severity.name:<8} {item.rule_id:<16} {item.asset:<20} x{item.occurrences}")
    print("  summary:", reg.summary())
    print("  audit log:")
    for e in reg.audit_log:
        print(f"    {e.seq} {e.action:<9} {e.key[0]:<16} {e.detail}")


if __name__ == "__main__":
    main()
