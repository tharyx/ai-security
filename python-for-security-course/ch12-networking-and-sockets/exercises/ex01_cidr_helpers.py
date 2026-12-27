"""Chapter 12, exercise 1: CIDR helpers with the ipaddress module.

Fill in every TODO. Each function raises NotImplementedError until you do.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex01
"""

from __future__ import annotations

import ipaddress

# Given: explicit lists, so the answers do not change between Python versions.
RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
UNIQUE_LOCAL_V6 = ipaddress.ip_network("fc00::/7")
DOCUMENTATION = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def contains(cidr: str, ip: str) -> bool:
    """True if ip is inside the network cidr. Different IP versions never match."""
    # TODO: net = ipaddress.ip_network(cidr, strict=False); addr = ipaddress.ip_address(ip)
    #       return addr.version == net.version and addr in net
    raise NotImplementedError("TODO ch12 ex01: contains")


def overlaps(cidr_a: str, cidr_b: str) -> bool:
    """True if the two networks share at least one address."""
    # TODO: build both networks (strict=False), compare versions, then use .overlaps()
    raise NotImplementedError("TODO ch12 ex01: overlaps")


def count_hosts(cidr: str) -> int:
    """Usable host addresses.

    IPv4: /32 -> 1, /31 -> 2 (point-to-point, RFC 3021), otherwise total minus network and broadcast.
    IPv6: there is no broadcast, so every address counts.
    """
    # TODO: use net.version, net.prefixlen and net.num_addresses
    raise NotImplementedError("TODO ch12 ex01: count_hosts")


def network_of(ip: str, prefix: int) -> str:
    """The network that ip belongs to at this prefix length: network_of("10.0.1.15", 24) -> "10.0.1.0/24"."""
    # TODO: str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    #       (strict=True would raise ValueError because host bits are set)
    raise NotImplementedError("TODO ch12 ex01: network_of")


def classify(ip: str) -> str:
    """One label: loopback, link-local, multicast, unspecified, documentation, cgnat, private, reserved or public.

    Check in exactly that order. Use the attributes is_loopback, is_link_local, is_multicast,
    is_unspecified, is_reserved, and the lists above for documentation / cgnat / private.
    IPv6 unique-local (fc00::/7) also counts as "private".
    """
    # TODO
    raise NotImplementedError("TODO ch12 ex01: classify")


def is_public(ip: str) -> bool:
    """True only for addresses that are routable on the internet."""
    # TODO: one line, reuse classify()
    raise NotImplementedError("TODO ch12 ex01: is_public")


if __name__ == "__main__":
    print(contains("10.0.0.0/8", "10.20.30.40"), overlaps("10.0.0.0/16", "10.0.128.0/17"))
    print(count_hosts("192.0.2.0/26"), network_of("10.0.1.15", 24))
    for sample in ("127.0.0.1", "10.1.2.3", "172.32.0.1", "192.0.2.5", "100.64.1.1", "fd00::1"):
        print(sample, classify(sample))
