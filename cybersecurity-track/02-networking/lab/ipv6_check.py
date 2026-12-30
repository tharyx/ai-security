"""IPv6 helpers for lesson 11: address types, EUI-64, solicited-node multicast, NAT64, RA guard.

The questions a SOC analyst gets about IPv6 are usually "what kind of address is this?",
"does this address leak the device's MAC?", "which IPv4 host is hiding behind this 64:ff9b:: address?"
and "who is sending router advertisements on this VLAN?". Each function answers one of them.

    .venv/Scripts/python cybersecurity-track/02-networking/lab/ipv6_check.py 2001:db8:10::11:22ff:fe33:4455
    .venv/Scripts/python cybersecurity-track/02-networking/lab/ipv6_check.py --nat64 2001:db8:64::/96 2001:db8:64::c000:221

NAT64 gateways use either the well-known prefix 64:ff9b::/96 or a network-specific prefix of the
operator's own (RFC 6052). The examples use a network-specific prefix inside 2001:db8::/32.

Standard library only. Documentation prefix 2001:db8::/32 and locally administered fake MACs only.
"""

import ipaddress
import sys

__all__ = ["classify", "eui64_interface_id", "link_local_from_mac", "looks_like_eui64",
           "describe", "mac_from_eui64", "solicited_node", "nat64_synthesize", "nat64_extract", "ra_guard_findings"]

# Checked in order: more specific first.
_TYPES = [
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    ("::ffff:0.0.0.0/96", "ipv4-mapped"),
    ("64:ff9b::/96", "nat64-well-known-prefix"),
    ("2001::/32", "teredo"),
    ("2001:db8::/32", "documentation"),
    ("2002::/16", "6to4"),
    ("fe80::/10", "link-local"),
    ("fc00::/7", "unique-local"),
    ("ff00::/8", "multicast"),
    ("2000::/3", "global-unicast"),
]


def classify(address: str) -> str:
    ip = ipaddress.IPv6Address(address)
    for prefix, name in _TYPES:
        if ip in ipaddress.IPv6Network(prefix):
            return name
    return "other"


def _mac_bytes(mac: str) -> bytes:
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError(f"not a MAC address: {mac!r}")
    return bytes(int(p, 16) for p in parts)


def eui64_interface_id(mac: str) -> str:
    """Modified EUI-64: insert ff:fe in the middle and flip the universal/local bit (0x02 of byte 0)."""
    b = bytearray(_mac_bytes(mac))
    b[0] ^= 0x02
    iid = bytes(b[:3]) + b"\xff\xfe" + bytes(b[3:])
    return ":".join(f"{iid[i] << 8 | iid[i + 1]:x}" for i in range(0, 8, 2))


def link_local_from_mac(mac: str) -> str:
    return str(ipaddress.IPv6Address(f"fe80::{eui64_interface_id(mac)}"))


def looks_like_eui64(address: str) -> bool:
    """True if the interface ID has ff:fe in the middle: the device's MAC can be read from the address."""
    iid = ipaddress.IPv6Address(address).packed[8:]
    return iid[3:5] == b"\xff\xfe"


def mac_from_eui64(address: str) -> str:
    iid = bytearray(ipaddress.IPv6Address(address).packed[8:])
    if iid[3:5] != b"\xff\xfe":
        raise ValueError("not an EUI-64 interface ID")
    iid[0] ^= 0x02
    mac = bytes(iid[:3]) + bytes(iid[5:])
    return ":".join(f"{x:02x}" for x in mac)


def solicited_node(address: str) -> str:
    """ff02::1:ffXX:XXXX built from the last 24 bits; neighbour discovery asks here instead of broadcasting."""
    low24 = int(ipaddress.IPv6Address(address)) & 0xFFFFFF
    return str(ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0")) | low24))


def nat64_synthesize(ipv4: str, prefix: str = "64:ff9b::/96") -> str:
    """What DNS64 hands an IPv6-only client for an IPv4-only server (/96 prefix only)."""
    net = ipaddress.IPv6Network(prefix)
    if net.prefixlen != 96:
        raise ValueError("this helper only handles /96 NAT64 prefixes")
    return str(ipaddress.IPv6Address(int(net.network_address) | int(ipaddress.IPv4Address(ipv4))))


def nat64_extract(address: str, prefix: str = "64:ff9b::/96") -> str:
    """The real IPv4 destination behind a NAT64 address: what you put in the IOC search."""
    ip = ipaddress.IPv6Address(address)
    if ip not in ipaddress.IPv6Network(prefix):
        raise ValueError(f"{address} is not inside {prefix}")
    return str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))


def ra_guard_findings(events, trusted_ports, expected_prefixes) -> list:
    """Router advertisements seen by a switch -> (severity, message) findings.

    events: dicts with switch, port, src_ip, src_mac, hop_limit, router_lifetime, prefixes,
    and optionally ext_headers / fragmented (the RA-guard evasion tricks described in RFC 7113).
    """
    trusted = {(s, p) for s, p in trusted_ports}
    expected = [ipaddress.IPv6Network(p) for p in expected_prefixes]
    out = []
    for e in events:
        where = f"{e['switch']} port {e['port']} ({e['src_mac']})"
        if e.get("ext_headers") or e.get("fragmented"):
            out.append(("high", f"{where}: RA hidden behind extension headers or fragments; "
                                "RA guard that only checks the first header misses it"))
        if (e["switch"], e["port"]) not in trusted:
            what = "advertises itself as default router" if e.get("router_lifetime", 0) > 0 \
                else "sends RAs (router lifetime 0, but prefixes and flags still change host config)"
            out.append(("high", f"{where}: rogue RA from an untrusted port, {what}"))
        if e.get("hop_limit") != 255:
            out.append(("medium", f"{where}: RA with hop limit {e.get('hop_limit')}: hosts must drop it, "
                                  "someone is sending crafted packets"))
        if classify(e["src_ip"]) != "link-local":
            out.append(("medium", f"{where}: RA source {e['src_ip']} is not link-local, invalid RA"))
        for p in e.get("prefixes", []):
            net = ipaddress.IPv6Network(p)
            if not any(net.subnet_of(x) for x in expected if x.version == net.version):
                out.append(("high", f"{where}: unexpected prefix {p}: hosts will build addresses in it"))
    order = {"high": 0, "medium": 1}
    return sorted(out, key=lambda x: order[x[0]])


WELL_KNOWN_NAT64 = "64:ff9b::/96"


def describe(address: str, nat64_prefixes=(WELL_KNOWN_NAT64,)) -> str:
    """One line per address: type, MAC if EUI-64, IPv4 if inside a NAT64 prefix, solicited-node group."""
    line = f"{address}: {classify(address)}"
    if looks_like_eui64(address):
        line += f", EUI-64 interface ID -> MAC {mac_from_eui64(address)}"
    ip = ipaddress.IPv6Address(address)
    for p in nat64_prefixes:
        if ip in ipaddress.IPv6Network(p):
            line += f", NAT64 ({p}): real IPv4 destination {nat64_extract(address, p)}"
            break
    return line + f", solicited-node {solicited_node(address)}"


def main(argv) -> int:
    args = list(argv[1:])
    prefixes = [WELL_KNOWN_NAT64]
    if "--nat64" in args:
        i = args.index("--nat64")
        prefixes.append(args[i + 1])
        del args[i:i + 2]
    for a in args or ["2001:db8:10::11:22ff:fe33:4455"]:
        print(describe(a, prefixes))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
