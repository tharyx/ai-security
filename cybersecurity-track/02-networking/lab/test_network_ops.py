"""Tests for lesson 10 (physical layer, operations and resilience).

Run: .venv/Scripts/python -m pytest cybersecurity-track/02-networking
"""

import json
import os
import tempfile
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

stp = load_lab_module(__file__, "stp_sim")
na = load_lab_module(__file__, "netmon_audit")
rs = load_lab_module(__file__, "resilience")

FIXTURES = Path(__file__).parent / "fixtures"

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
        stp.Bridge("acc1", 32768, "02:00:00:00:00:05"),
        stp.Bridge("acc2", 32768, "02:00:00:00:00:40"),
    ]


# ------------------------------------------------------------------ STP

def test_equal_priorities_lowest_mac_wins_the_root():
    assert stp.elect(bridges(), LINKS).root == "acc1"


def test_default_priorities_block_the_10g_core_link():
    r = stp.elect(bridges(), LINKS)
    assert ("core2", 1) in r.blocked()           # the fast core link is not used
    assert r.root_cost == {"acc1": 0, "core1": 4, "core2": 4, "acc2": 8}


def test_setting_priorities_moves_the_root_and_uses_the_core_link():
    r = stp.elect(bridges(4096, 8192), LINKS)
    assert r.root == "core1"
    assert r.root_port["core2"] == 1 and r.root_cost["core2"] == 2
    assert r.blocked() == [("acc1", 2), ("acc2", 2)]


def test_every_link_has_exactly_one_designated_end():
    r = stp.elect(bridges(4096, 8192), LINKS)
    for ln in LINKS:
        roles = {r.port_role[(ln.a, ln.a_port)], r.port_role[(ln.b, ln.b_port)]}
        assert "designated" in roles
        assert roles != {"designated"}


def test_result_is_a_loop_free_tree():
    bs = bridges(4096, 8192)
    r = stp.elect(bs, LINKS)
    active = r.forwarding_links(LINKS)
    assert len(active) == len(bs) - 1
    assert not stp.has_loop(bs, active)


def test_root_port_tie_breaks_on_sender_bridge_id():
    r = stp.elect(bridges(), LINKS)
    assert r.root_cost["acc2"] == 8           # equal cost via core1 and core2
    assert r.root_port["acc2"] == 1           # core1 has the lower bridge ID


def test_parallel_links_tie_break_on_port_id():
    bs = [stp.Bridge("s1", 4096, "02:00:00:00:00:01"), stp.Bridge("s2", 32768, "02:00:00:00:00:02")]
    links = [stp.Link("s1", 2, "s2", 7), stp.Link("s1", 1, "s2", 8)]
    r = stp.elect(bs, links)
    assert r.root_port["s2"] == 8               # it faces the root's lower port ID (port 1)
    assert r.blocked() == [("s2", 7)]


def test_invalid_priority_is_rejected():
    with pytest.raises(ValueError):
        stp.elect([stp.Bridge("x", 1000, "02:00:00:00:00:01")], [])


def test_long_path_costs():
    assert stp.port_cost(1000, "long") == 20_000 and stp.port_cost(10000, "short") == 2
    with pytest.raises(ValueError):
        stp.port_cost(2500)


def test_rogue_switch_takes_root_without_guards():
    r = stp.rogue_switch_check(bridges(4096, 8192), LINKS, stp.Bridge("rogue", 0, "02:00:00:00:00:99"), "acc2", 10)
    assert r["outcome"] == "new-root" and r["root"] == "rogue"


def test_root_guard_and_bpdu_guard_stop_the_rogue():
    rogue = stp.Bridge("rogue", 0, "02:00:00:00:00:99")
    rg = stp.rogue_switch_check(bridges(4096, 8192), LINKS, rogue, "acc2", 10, root_guard=True)
    bg = stp.rogue_switch_check(bridges(4096, 8192), LINKS, rogue, "acc2", 10, bpdu_guard=True)
    assert (rg["outcome"], rg["root"]) == ("root-inconsistent", "core1")
    assert (bg["outcome"], bg["root"]) == ("err-disabled", "core1")


def test_classic_convergence_timers():
    assert stp.classic_convergence_seconds() == 50
    assert stp.classic_convergence_seconds(indirect_failure=False) == 30


# ------------------------------------------------------------------ monitoring audit

def rules(findings):
    return {f.rule for f in findings}


def test_weak_fixture_finds_the_snmp_problems():
    f = na.audit_file(FIXTURES / "netmon_weak.json")
    assert {"snmp_default_community", "snmp_rw_community", "snmp_v1_v2c",
            "snmp_no_acl", "snmpv3_level", "snmpv3_weak_auth", "snmp_no_traps"} <= rules(f)
    assert f[0].severity == "critical"          # sorted worst first


def test_weak_fixture_finds_syslog_ntp_and_flow_problems():
    f = rules(na.audit_file(FIXTURES / "netmon_weak.json"))
    assert {"syslog_level_too_low", "syslog_udp_only", "ntp_missing",
            "flow_v5", "flow_sparse_sampling", "flow_long_active_timeout"} <= f


def test_hardened_fixture_is_clean():
    assert na.audit_file(FIXTURES / "netmon_hardened.json") == []


def test_missing_sections_are_findings_not_crashes():
    f = rules(na.audit({"device": "empty.example"}))
    assert {"syslog_no_remote", "ntp_missing", "flow_missing"} <= f


def test_snmpv3_noauthnopriv_is_high():
    f = na.audit({"snmp": {"versions": ["v3"], "v3_users": [{"user": "u", "level": "noAuthNoPriv"}],
                           "trap_targets": ["192.0.2.50"]}})
    assert any(x.rule == "snmpv3_level" and x.severity == "high" for x in f)


def test_cli_exit_code_reflects_high_findings():
    d = tempfile.mkdtemp()
    try:
        weak = os.path.join(d, "weak.json")
        good = os.path.join(d, "good.json")
        Path(weak).write_text((FIXTURES / "netmon_weak.json").read_text(encoding="utf-8"), encoding="utf-8")
        Path(good).write_text(json.dumps(json.loads((FIXTURES / "netmon_hardened.json").read_text(encoding="utf-8"))),
                              encoding="utf-8")
        assert na.main([weak]) == 1
        assert na.main([good]) == 0
    finally:
        for p in os.listdir(d):
            os.remove(os.path.join(d, p))
        os.rmdir(d)


@pytest.mark.parametrize("pri,expected", [(0, (0, 0)), (13, (1, 5)), (34, (4, 2)), (189, (23, 5)), (191, (23, 7))])
def test_decode_pri(pri, expected):
    assert na.decode_pri(pri) == expected
    assert na.encode_pri(*expected) == pri


def test_parse_syslog_pri_and_forwarding_level():
    p = na.parse_syslog_pri("<189>1 2026-11-02T09:00:01Z sw1.example - - - config changed")
    assert p["severity_name"] == "notice"
    assert not na.is_forwarded(p["severity"], 4)
    assert na.is_forwarded(p["severity"], 6)
    with pytest.raises(ValueError):
        na.parse_syslog_pri("no pri here")


# ------------------------------------------------------------------ resilience math

def test_availability_and_downtime():
    a = rs.availability(8760, 4)
    assert round(rs.downtime_minutes_per_year(a)) == 240
    assert round(rs.downtime_minutes_per_year(rs.nines(4)), 1) == 52.6
    with pytest.raises(ValueError):
        rs.availability(0, 1)


def test_rpo_check_includes_replication_lag():
    assert not rs.rpo_met(1440, 60)
    assert rs.rpo_met(15, 30, replication_lag_minutes=10)
    assert not rs.rpo_met(15, 30, replication_lag_minutes=20)


def test_mtu_mss_and_fragmentation():
    assert rs.effective_mtu(1500, "pppoe") == 1492
    assert rs.effective_mtu(1500, "gre") == 1476
    assert rs.effective_mtu(1550, "vxlan") == 1500
    assert rs.tcp_mss(1500) == 1460 and rs.tcp_mss(1500, ipv6=True) == 1440
    assert rs.needs_fragmentation(1500, 1476) and not rs.needs_fragmentation(1400, 1476)
