"""Lesson 10 demo: STP election, rogue switch, monitoring config audit, resilience numbers.

    .venv/Scripts/python cybersecurity-track/02-networking/lab/demo_ops.py
"""

import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import netmon_audit as na    # noqa: E402
import resilience as rs      # noqa: E402
import stp_sim as stp        # noqa: E402

LINKS = [
    stp.Link("core1", 1, "core2", 1, 10000),
    stp.Link("core1", 2, "acc1", 1, 1000),
    stp.Link("core1", 3, "acc2", 1, 1000),
    stp.Link("core2", 2, "acc1", 2, 1000),
    stp.Link("core2", 3, "acc2", 2, 1000),
]


def bridges(core1_prio=32768, core2_prio=32768):
    return [
        stp.Bridge("core1", core1_prio, "02:00:00:00:00:20"),
        stp.Bridge("core2", core2_prio, "02:00:00:00:00:30"),
        stp.Bridge("acc1", 32768, "02:00:00:00:00:05"),   # the oldest switch has the lowest MAC
        stp.Bridge("acc2", 32768, "02:00:00:00:00:40"),
    ]


def show(title, result):
    print(title)
    print(f"  root bridge: {result.root}")
    for name in sorted(result.root_cost):
        rp = result.root_port.get(name, "-")
        print(f"  {name:<6} root path cost {result.root_cost[name]:>2}  root port {rp}")
    print(f"  blocked ports: {result.blocked()}")


def main() -> None:
    print("=== 1. STP with every priority left at 32768 ===")
    print(f"physical loop present: {stp.has_loop(bridges(), LINKS)}")
    show("default priorities:", stp.elect(bridges(), LINKS))
    print()
    show("after 'spanning-tree priority' 4096 on core1 and 8192 on core2:",
         stp.elect(bridges(4096, 8192), LINKS))
    print(f"classic 802.1D convergence after an indirect failure: {stp.classic_convergence_seconds()} s")
    print()

    print("=== 2. Rogue switch (priority 0) plugged into acc2 port 10 ===")
    rogue = stp.Bridge("rogue", 0, "02:00:00:00:00:99")
    fixed = bridges(4096, 8192)
    for guard in ({}, {"root_guard": True}, {"bpdu_guard": True}):
        r = stp.rogue_switch_check(fixed, LINKS, rogue, "acc2", 10, **guard)
        print(f"  {str(guard or 'no guard'):<22} -> {r['outcome']:<17} {r['detail']}")
    print()

    print("=== 3. Monitoring config audit ===")
    for name in ("netmon_weak.json", "netmon_hardened.json"):
        findings = na.audit_file(HERE / "fixtures" / name)
        print(f"{name}: {na.summary(findings)}")
        for f in findings[:5]:
            print(f"  {f.severity:<8} {f.rule:<24} {f.fix}")
        if len(findings) > 5:
            print(f"  ... {len(findings) - 5} more")
    line = "<189>1 2026-11-02T09:00:01Z sw1.example - - - config changed by admin"
    p = na.parse_syslog_pri(line)
    print(f"syslog PRI {p['pri']} -> facility {p['facility']}, severity {p['severity']} ({p['severity_name']});"
          f" forwarded at level 4? {na.is_forwarded(p['severity'], 4)}")
    print()

    print("=== 4. Resilience numbers ===")
    a = rs.availability(mtbf_hours=8760, mttr_hours=4)
    print(f"MTBF 8760 h, MTTR 4 h -> availability {a:.5f}, {rs.downtime_minutes_per_year(a):.0f} min/year down")
    for n in (3, 4, 5):
        print(f"{n} nines -> {rs.downtime_minutes_per_year(rs.nines(n)):.1f} min/year")
    print(f"nightly backup (1440 min) vs RPO 60 min met? {rs.rpo_met(1440, 60)}")
    mtu = rs.effective_mtu(1500, "pppoe", "gre")
    print(f"1500 over PPPoE + GRE -> MTU {mtu}, TCP MSS {rs.tcp_mss(mtu)};"
          f" a 1500-byte packet needs fragmentation: {rs.needs_fragmentation(1500, mtu)}")


if __name__ == "__main__":
    main()
