"""Small calculators for lesson 10: availability from MTBF/MTTR, downtime budgets, RPO checks, MTU.

Use them to check a number in a design doc or in an AI-written answer ("four nines is about an
hour a year" is wrong: it is about 53 minutes, close enough; "five nines is an hour" is very wrong).
Standard library only.
"""

__all__ = ["availability", "downtime_minutes_per_year", "nines", "rpo_met", "TUNNEL_OVERHEAD",
           "effective_mtu", "tcp_mss", "needs_fragmentation"]

MINUTES_PER_YEAR = 365 * 24 * 60

# Commonly used header costs in bytes, taken from the IP MTU of the carrying link.
TUNNEL_OVERHEAD = {
    "pppoe": 8,          # 1500 -> 1492
    "gre": 24,           # outer IPv4 20 + GRE 4 -> 1476
    "vxlan": 50,         # outer Ethernet 14 + IPv4 20 + UDP 8 + VXLAN 8: underlay needs 1550 for 1500 inside
    "wireguard_v6": 80,  # outer IPv6 40 + UDP 8 + WireGuard 32 -> the usual 1420 default
}


def availability(mtbf_hours: float, mttr_hours: float) -> float:
    """Steady-state availability = MTBF / (MTBF + MTTR)."""
    if mtbf_hours <= 0 or mttr_hours < 0:
        raise ValueError("MTBF must be > 0 and MTTR >= 0")
    return mtbf_hours / (mtbf_hours + mttr_hours)


def downtime_minutes_per_year(avail: float) -> float:
    if not 0 <= avail <= 1:
        raise ValueError("availability is a fraction 0..1")
    return (1 - avail) * MINUTES_PER_YEAR


def nines(count: int) -> float:
    """nines(3) -> 0.999"""
    return 1 - 10 ** (-count)


def rpo_met(backup_interval_minutes: float, rpo_minutes: float, replication_lag_minutes: float = 0) -> bool:
    """Worst-case data loss is the time since the last good copy: interval + lag must fit inside the RPO."""
    return backup_interval_minutes + replication_lag_minutes <= rpo_minutes


def effective_mtu(link_mtu: int = 1500, *encapsulations: str) -> int:
    mtu = link_mtu
    for e in encapsulations:
        mtu -= TUNNEL_OVERHEAD[e]
    if mtu < 576:
        raise ValueError("MTU below 576 bytes: check the design")
    return mtu


def tcp_mss(mtu: int, ipv6: bool = False) -> int:
    """MSS = MTU minus IP and TCP headers without options (20 + 20 for IPv4, 40 + 20 for IPv6)."""
    return mtu - (60 if ipv6 else 40)


def needs_fragmentation(packet_bytes: int, path_mtu: int) -> bool:
    return packet_bytes > path_mtu
