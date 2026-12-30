"""Tests for lesson 11 (modern networks: route selection, QoS, duplex, MTU, IPv6).

Run: .venv/Scripts/python -m pytest cybersecurity-track/02-networking
"""

import ipaddress
import json
import os
import tempfile
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

rs = load_lab_module(__file__, "route_select")
npc = load_lab_module(__file__, "netperf_check")
v6 = load_lab_module(__file__, "ipv6_check")

FIXTURES = Path(__file__).parent / "fixtures"

ROUTES = [
    rs.Route("0.0.0.0/0", "203.0.113.1", "static"),
    rs.Route("192.0.2.0/24", "198.51.100.2", "ospf", metric=20),
    rs.Route("192.0.2.0/24", "198.51.100.5", "ospf", metric=30),
    rs.Route("192.0.2.0/24", "198.51.100.3", "eigrp", metric=3072),
    rs.Route("192.0.2.64/26", "198.51.100.4", "rip", metric=2),
]


# ------------------------------------------------------------------ route selection

def test_longest_prefix_beats_better_administrative_distance():
    d = rs.lookup(rs.build_rib(ROUTES), "192.0.2.77")
    assert d.next_hops == ["198.51.100.4"]          # RIP /26 (AD 120) beats EIGRP /24 (AD 90)
    assert d.matched == ["192.0.2.64/26", "192.0.2.0/24", "0.0.0.0/0"]


def test_lower_ad_wins_for_the_same_prefix():
    rib = rs.build_rib(ROUTES)
    net = rs.Route("192.0.2.0/24", "x", "ospf").network
    assert [r.source for r in rib.installed[net]] == ["eigrp"]
    assert any("AD 110 loses to AD 90" in why for _, why in rib.rejected)


def test_lower_metric_wins_within_one_source():
    rib = rs.build_rib(ROUTES[:3])
    d = rs.lookup(rib, "192.0.2.10")
    assert d.next_hops == ["198.51.100.2"]
    assert any("metric 30 loses to metric 20" in why for _, why in rib.rejected)


def test_default_route_catches_everything_else():
    assert rs.lookup(rs.build_rib(ROUTES), "203.0.113.200").next_hops == ["203.0.113.1"]


def test_no_route_means_drop():
    d = rs.lookup(rs.build_rib(ROUTES[1:]), "203.0.113.200")
    assert d.chosen == [] and "dropped" in d.reason


def test_floating_static_only_takes_over_when_dynamic_route_is_gone():
    ospf = rs.Route("0.0.0.0/0", "198.51.100.9", "ospf", metric=1)
    floating = rs.Route("0.0.0.0/0", "203.0.113.9", "static", ad=250)
    assert rs.lookup(rs.build_rib([ospf, floating]), "203.0.113.50").next_hops == ["198.51.100.9"]
    assert rs.lookup(rs.build_rib([floating]), "203.0.113.50").next_hops == ["203.0.113.9"]


def test_equal_cost_paths_are_both_installed():
    rib = rs.build_rib([rs.Route("192.0.2.0/24", "198.51.100.2", "ospf", metric=20),
                        rs.Route("192.0.2.0/24", "198.51.100.6", "ospf", metric=20)])
    assert sorted(rs.lookup(rib, "192.0.2.1").next_hops) == ["198.51.100.2", "198.51.100.6"]
    assert any("ECMP" in n for n in rib.notes)


def test_ad_255_is_never_installed():
    rib = rs.build_rib([rs.Route("192.0.2.0/24", "198.51.100.2", "static", ad=255)])
    assert rib.installed == {} and "unusable" in rib.rejected[0][1]


def test_ipv6_routes_use_the_same_logic_and_do_not_mix_with_ipv4():
    routes = [rs.Route("::/0", "2001:db8:ffff::1", "static"),
              rs.Route("2001:db8:10::/48", "2001:db8:ffff::2", "ospf", metric=10),
              rs.Route("0.0.0.0/0", "203.0.113.1", "static")]
    rib = rs.build_rib(routes)
    assert rs.lookup(rib, "2001:db8:10::5").next_hops == ["2001:db8:ffff::2"]
    assert rs.lookup(rib, "2001:db8:99::5").next_hops == ["2001:db8:ffff::1"]


def test_unknown_source_needs_explicit_ad():
    with pytest.raises(ValueError):
        rs.build_rib([rs.Route("192.0.2.0/24", "198.51.100.2", "magic")])


def test_explain_ends_with_the_packet_decision():
    lines = rs.explain(ROUTES, "192.0.2.77")
    assert lines[0] == "routing table (RIB):"
    assert lines[-1].startswith("packet to 192.0.2.77: next hop 198.51.100.4")


# ------------------------------------------------------------------ duplex and counters

def test_auto_on_both_ends_gives_gigabit_full_duplex():
    r = npc.negotiate(npc.Port("a"), npc.Port("b"))
    assert (r.up, r.speed, r.duplex_a, r.duplex_b, r.mismatch) == (True, 1000, "full", "full", False)


def test_fixed_full_against_auto_is_a_duplex_mismatch():
    r = npc.negotiate(npc.Port("sw", 100, "full"), npc.Port("printer"))
    assert r.mismatch and r.duplex_b == "half"
    assert any("late collisions" in f for f in r.findings)


def test_both_fixed_and_matching_is_fine():
    r = npc.negotiate(npc.Port("sw", 100, "full"), npc.Port("cam", 100, "full"))
    assert r.up and not r.mismatch and r.findings == []


def test_speed_mismatch_keeps_link_down():
    r = npc.negotiate(npc.Port("sw", 100, "full"), npc.Port("old", 10, "full"))
    assert not r.up and "speed mismatch" in r.findings[0]


@pytest.mark.parametrize("counters, expected", [
    ({"late_collisions": 5}, "late collisions"),
    ({"crc": 100, "runts": 10}, "CRC errors"),
    ({"giants": 40}, "giants"),
    ({"output_drops": 900, "utilization_pct": 95}, "congestion"),
    ({"output_drops": 900, "utilization_pct": 20}, "microbursts"),
    ({}, "counters clean"),
])
def test_counter_diagnosis(counters, expected):
    assert expected in npc.diagnose_counters(counters)[0]


# ------------------------------------------------------------------ MTU

def test_vxlan_needs_a_1550_underlay_to_carry_1500():
    assert npc.path_mtu([1500, 1500], "vxlan") == 1450
    assert npc.path_mtu([1550, 9000], "vxlan") == 1500


def test_black_hole_when_icmp_is_blocked():
    assert npc.send_packet(1500, 1450, dont_fragment=True, icmp_blocked=True).startswith("black hole")
    assert npc.send_packet(1500, 1450, dont_fragment=True).startswith("dropped; sender told")
    assert npc.send_packet(1500, 1450, dont_fragment=False).startswith("fragmented")
    assert npc.send_packet(1500, 1450, dont_fragment=False, ipv6=True).startswith("dropped")  # routers never fragment v6


# ------------------------------------------------------------------ QoS

def test_weak_qos_policy_findings():
    rules = {f.rule for f in npc.audit_qos_file(FIXTURES / "qos_weak.json")}
    assert {"trust_endpoint_markings", "voice_not_priority", "voice_not_ef", "priority_queue_too_big",
            "oversubscribed", "no_shaper_to_contract", "realtime_shaped"} <= rules


def test_good_qos_policy_is_clean():
    assert npc.audit_qos_file(FIXTURES / "qos_good.json") == []


def test_qos_cli_exit_code_gates_a_pipeline():
    assert npc.main(["x", str(FIXTURES / "qos_weak.json")]) == 1
    assert npc.main(["x", str(FIXTURES / "qos_good.json")]) == 0


def test_qos_fix_one_rule_at_a_time():
    policy = json.loads((FIXTURES / "qos_good.json").read_text(encoding="utf-8"))
    policy["trust"] = "endpoint"
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(policy, fh)
        assert [f.rule for f in npc.audit_qos_file(path)] == ["trust_endpoint_markings"]
    finally:
        os.unlink(path)


# ------------------------------------------------------------------ voice and TCP numbers

def test_voice_quality_flags_jitter_and_loss():
    q = npc.voice_quality([45, 120, 60, 170, 80, 150], sent=500, received=480)
    assert not q["ok"] and q["loss_pct"] == 4.0 and q["jitter_ms"] == 81.0


def test_tcp_window_limits_throughput_not_link_speed():
    assert round(npc.tcp_window_limit_mbps(65535, 100), 1) == 5.2
    assert npc.bdp_bytes(1000, 100) == 12_500_000
    assert npc.bottleneck({"lan": 1000, "wan": 200}) == ("wan", 200)


# ------------------------------------------------------------------ IPv6

@pytest.mark.parametrize("addr, kind", [
    ("::1", "loopback"), ("::", "unspecified"), ("fe80::1", "link-local"),
    ("fd12:3456:789a::10", "unique-local"), ("ff02::1", "multicast"),
    ("2001:db8::1", "documentation"), ("::ffff:192.0.2.1", "ipv4-mapped"),
])
def test_classify(addr, kind):
    assert v6.classify(addr) == kind


def _embed(prefix: str, ipv4: str, shift: int) -> str:
    """Build a transition address at runtime (keeps non-documentation literals out of the repo)."""
    return str(ipaddress.IPv6Address(int(ipaddress.IPv6Network(prefix).network_address)
                                     | (int(ipaddress.IPv4Address(ipv4)) << shift)))


def test_classify_transition_prefixes():
    assert v6.classify(_embed("64:ff9b::/96", "192.0.2.33", 0)) == "nat64-well-known-prefix"
    assert v6.classify(_embed("2002::/16", "192.0.2.1", 80)) == "6to4"


def test_eui64_flips_the_universal_local_bit_and_round_trips():
    assert v6.eui64_interface_id("02:11:22:33:44:55") == "11:22ff:fe33:4455"
    assert v6.link_local_from_mac("02:11:22:33:44:55") == "fe80::11:22ff:fe33:4455"
    assert v6.mac_from_eui64("2001:db8:10::11:22ff:fe33:4455") == "02:11:22:33:44:55"
    assert not v6.looks_like_eui64("2001:db8:10::7a3c:91e2:5b04:d1f6")


def test_solicited_node_uses_the_last_24_bits():
    assert v6.solicited_node("2001:db8:10::7a3c:91e2:5b04:d1f6") == "ff02::1:ff04:d1f6"


def test_nat64_round_trip():
    a = v6.nat64_synthesize("192.0.2.33")
    assert a == _embed("64:ff9b::/96", "192.0.2.33", 0) and v6.nat64_extract(a) == "192.0.2.33"
    nsp = "2001:db8:64::/96"                     # a network-specific prefix
    b = v6.nat64_synthesize("192.0.2.33", nsp)
    assert b == "2001:db8:64::c000:221" and v6.nat64_extract(b, nsp) == "192.0.2.33"
    with pytest.raises(ValueError):
        v6.nat64_extract("2001:db8::1")


def test_describe_reports_mac_and_nat64_destination():
    assert "MAC 02:11:22:33:44:55" in v6.describe("2001:db8:10::11:22ff:fe33:4455")
    line = v6.describe("2001:db8:64::c000:221", ["2001:db8:64::/96"])
    assert "real IPv4 destination 192.0.2.33" in line


def test_ra_guard_flags_rogue_ra_unexpected_prefix_and_evasion():
    events = [
        {"switch": "acc1", "port": 48, "src_ip": "fe80::1", "src_mac": "02:00:00:00:01:01",
         "hop_limit": 255, "router_lifetime": 1800, "prefixes": ["2001:db8:10::/64"]},
        {"switch": "acc1", "port": 12, "src_ip": "fe80::bad", "src_mac": "02:00:00:00:0c:0c",
         "hop_limit": 255, "router_lifetime": 1800, "prefixes": ["2001:db8:666::/64"]},
        {"switch": "acc1", "port": 17, "src_ip": "2001:db8:10::17", "src_mac": "02:00:00:00:11:11",
         "hop_limit": 64, "router_lifetime": 0, "prefixes": [], "fragmented": True},
    ]
    found = v6.ra_guard_findings(events, [("acc1", 48)], ["2001:db8:10::/48"])
    text = " | ".join(m for _, m in found)
    assert "port 48" not in text                       # the real router is quiet
    assert "port 12" in text and "unexpected prefix 2001:db8:666::/64" in text
    assert "extension headers or fragments" in text and "hop limit 64" in text and "not link-local" in text
    assert [s for s, _ in found] == sorted((s for s, _ in found), key=lambda s: {"high": 0, "medium": 1}[s])
