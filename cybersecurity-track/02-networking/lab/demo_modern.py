"""Lesson 11 demo: route selection, duplex and counters, MTU, QoS audit, voice/TCP numbers, IPv6.

    .venv/Scripts/python cybersecurity-track/02-networking/lab/demo_modern.py
"""

import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import ipv6_check as v6        # noqa: E402
import netperf_check as npc    # noqa: E402
import route_select as rs      # noqa: E402

OSPF_ONLY = [
    rs.Route("0.0.0.0/0", "203.0.113.1", "static"),
    rs.Route("192.0.2.0/24", "198.51.100.2", "ospf", metric=20),
    rs.Route("192.0.2.0/24", "198.51.100.5", "ospf", metric=30),
]
WITH_EIGRP = OSPF_ONLY + [rs.Route("192.0.2.0/24", "198.51.100.3", "eigrp", metric=3072)]
WITH_RIP = WITH_EIGRP + [rs.Route("192.0.2.64/26", "198.51.100.4", "rip", metric=2)]


def main() -> None:
    print("=== 1. Route selection: metric, then AD, then longest prefix ===")
    print("step a: two OSPF routes to the same /24")
    print("\n".join(rs.explain(OSPF_ONLY, "192.0.2.77")))
    print("step b: EIGRP also offers the /24")
    print("\n".join(rs.explain(WITH_EIGRP, "192.0.2.77")[-3:]))
    print("step c: RIP offers a more specific /26")
    rib = rs.build_rib(WITH_RIP)
    for dst in ("192.0.2.77", "192.0.2.10", "203.0.113.200"):
        d = rs.lookup(rib, dst)
        print(f"  {dst:<14} -> {', '.join(d.next_hops)} ({d.reason})")
    print("floating static backup (AD 250) for the default route:")
    floating = [rs.Route("0.0.0.0/0", "198.51.100.9", "ospf", metric=1),
                rs.Route("0.0.0.0/0", "203.0.113.9", "static", ad=250)]
    up = rs.lookup(rs.build_rib(floating), "203.0.113.200")
    down = rs.lookup(rs.build_rib(floating[1:]), "203.0.113.200")
    print(f"  OSPF default present -> {up.chosen[0].label()}")
    print(f"  OSPF default lost    -> {down.chosen[0].label()}")
    print()

    print("=== 2. Speed and duplex ===")
    cases = [
        (npc.Port("sw1 Gi1/0/5", "auto", "auto"), npc.Port("srv-db01 nic0", "auto", "auto")),
        (npc.Port("sw1 Gi1/0/6", 100, "full"), npc.Port("printer-3f", "auto", "auto")),
        (npc.Port("sw1 Gi1/0/7", 100, "full"), npc.Port("cam-lobby", 100, "full")),
    ]
    for a, b in cases:
        r = npc.negotiate(a, b)
        print(f"  {a.name} {a.speed}/{a.duplex} <-> {b.name} {b.speed}/{b.duplex}: "
              f"{r.speed} Mbps, {r.duplex_a}/{r.duplex_b}, mismatch={r.mismatch}")
        for f in r.findings:
            print(f"    - {f}")
    for label, counters in (("switch side", {"crc": 1840, "runts": 312}),
                            ("printer side", {"late_collisions": 97}),
                            ("WAN uplink", {"output_drops": 5200, "utilization_pct": 97})):
        print(f"  counters {label}: {npc.diagnose_counters(counters)[0]}")
    print()

    print("=== 3. MTU through a VXLAN overlay ===")
    mtu = npc.path_mtu([1500, 1500, 1500], "vxlan")
    print(f"  underlay links 1500, VXLAN inside -> usable MTU {mtu}")
    for size, df, icmp in ((1400, True, False), (1500, True, False), (1500, True, True)):
        print(f"  {size} bytes DF={df} ICMP blocked={icmp}: {npc.send_packet(size, mtu, df, icmp)}")
    print(f"  underlay raised to 1550 -> usable MTU {npc.path_mtu([1550, 1550], 'vxlan')}")
    print()

    print("=== 4. QoS policy audit ===")
    for name in ("qos_weak.json", "qos_good.json"):
        findings = npc.audit_qos_file(HERE / "fixtures" / name)
        print(f"  {name}: {len(findings)} findings")
        for f in findings[:4]:
            print(f"    {f.severity:<6} {f.rule}")
        if len(findings) > 4:
            print(f"    ... {len(findings) - 4} more")
    print()

    print("=== 5. Voice quality and TCP throughput ===")
    calm = npc.voice_quality([38, 40, 39, 41, 40, 39], sent=500, received=499)
    busy = npc.voice_quality([45, 120, 60, 170, 80, 150], sent=500, received=480)
    print(f"  quiet link: {calm}")
    print(f"  busy link : {busy}")
    print(f"  1 Gbps, 100 ms RTT -> BDP {npc.bdp_bytes(1000, 100):,} bytes in flight to fill the pipe")
    print(f"  64 KB window, 100 ms RTT -> one flow tops out at {npc.tcp_window_limit_mbps(65535, 100):.1f} Mbps")
    print(f"  bottleneck on the path: {npc.bottleneck({'office LAN': 1000, 'SD-WAN broadband': 200, 'DC core': 10000})}")
    print()

    print("=== 6. IPv6 ===")
    for a in ("2001:db8:10::11:22ff:fe33:4455", "2001:db8:10::7a3c:91e2:5b04:d1f6", "fd12:3456:789a::10",
              "fe80::1"):
        extra = ""
        if v6.looks_like_eui64(a):
            extra = f" (EUI-64: MAC {v6.mac_from_eui64(a)} is readable)"
        print(f"  {a:<34} {v6.classify(a)}{extra}")
    nat64_prefix = "2001:db8:64::/96"         # a network-specific NAT64 prefix (documentation range)
    seen = v6.nat64_synthesize("192.0.2.33", nat64_prefix)
    print(f"  {seen:<34} inside NAT64 prefix {nat64_prefix}: real IPv4 destination "
          f"{v6.nat64_extract(seen, nat64_prefix)}")
    wkp_example = v6.nat64_synthesize("192.0.2.33")
    print(f"  the same server via the well-known prefix {v6.WELL_KNOWN_NAT64}: classify -> "
          f"{v6.classify(wkp_example)}")
    events = [
        {"switch": "acc1", "port": 48, "src_ip": "fe80::1", "src_mac": "02:00:00:00:01:01", "hop_limit": 255,
         "router_lifetime": 1800, "prefixes": ["2001:db8:10::/64"]},
        {"switch": "acc1", "port": 12, "src_ip": "fe80::bad", "src_mac": "02:00:00:00:0c:0c", "hop_limit": 255,
         "router_lifetime": 1800, "prefixes": ["2001:db8:666::/64"]},
        {"switch": "acc1", "port": 17, "src_ip": "fe80::17", "src_mac": "02:00:00:00:11:11", "hop_limit": 255,
         "router_lifetime": 0, "prefixes": [], "ext_headers": True},
    ]
    print("  RA guard review (trusted: acc1 port 48, expected prefix 2001:db8:10::/48):")
    for sev, msg in v6.ra_guard_findings(events, [("acc1", 48)], ["2001:db8:10::/48"]):
        print(f"    {sev:<6} {msg}")


if __name__ == "__main__":
    main()
