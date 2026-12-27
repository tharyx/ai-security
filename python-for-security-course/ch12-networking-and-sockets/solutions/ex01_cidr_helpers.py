"""Chapter 12, exercise 1 (SOLUTION): CIDR helpers with the ipaddress module.

Check:  python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex01
"""

from __future__ import annotations

import ipaddress

# Explicit lists, so the answers do not change between Python versions
# (the meaning of is_private / is_global was adjusted in newer releases).
RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
UNIQUE_LOCAL_V6 = ipaddress.ip_network("fc00::/7")
DOCUMENTATION = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def contains(cidr: str, ip: str) -> bool:
    """True if ip is inside the network cidr. Different IP versions never match."""
    net = ipaddress.ip_network(cidr, strict=False)
    addr = ipaddress.ip_address(ip)
    return addr.version == net.version and addr in net


def overlaps(cidr_a: str, cidr_b: str) -> bool:
    """True if the two networks share at least one address."""
    a = ipaddress.ip_network(cidr_a, strict=False)
    b = ipaddress.ip_network(cidr_b, strict=False)
    return a.version == b.version and a.overlaps(b)


def count_hosts(cidr: str) -> int:
    """Usable host addresses.

    IPv4: /32 -> 1, /31 -> 2 (point-to-point, RFC 3021), otherwise total minus network and broadcast.
    IPv6: there is no broadcast, so every address counts.
    """
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version == 6:
        return net.num_addresses
    if net.prefixlen == 32:
        return 1
    if net.prefixlen == 31:
        return 2
    return net.num_addresses - 2


def network_of(ip: str, prefix: int) -> str:
    """The network that ip belongs to at this prefix length: network_of("10.0.1.15", 24) -> "10.0.1.0/24"."""
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def classify(ip: str) -> str:
    """One label: loopback, link-local, multicast, unspecified, documentation, cgnat, private, reserved or public."""
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_unspecified:
        return "unspecified"
    if any(addr in n for n in DOCUMENTATION if n.version == addr.version):
        return "documentation"
    if addr.version == 4 and addr in CGNAT:
        return "cgnat"
    if addr.version == 4 and any(addr in n for n in RFC1918):
        return "private"
    if addr.version == 6 and addr in UNIQUE_LOCAL_V6:
        return "private"
    if addr.is_reserved:
        return "reserved"
    return "public"


def is_public(ip: str) -> bool:
    """True only for addresses that are routable on the internet."""
    return classify(ip) == "public"


if __name__ == "__main__":
    print(contains("10.0.0.0/8", "10.20.30.40"), overlaps("10.0.0.0/16", "10.0.128.0/17"))
    print(count_hosts("192.0.2.0/26"), network_of("10.0.1.15", 24))
    for sample in ("127.0.0.1", "10.1.2.3", "172.32.0.1", "192.0.2.5", "100.64.1.1", "fd00::1"):
        print(sample, classify(sample))
