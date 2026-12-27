"""Chapter 09, exercise 04: an asset inventory with lookups.

You cannot protect what you do not know you have. An inventory is the first
control in every framework (CIS Control 1). This one keeps Asset objects and
answers the questions an incident responder asks first:
"who owns 192.0.2.10?", "which prod hosts face the internet?".
"""

import ipaddress
from dataclasses import dataclass, field
from typing import Iterator

ENVIRONMENTS = ("dev", "test", "prod")


@dataclass
class Asset:
    hostname: str
    ip: str
    owner: str
    environment: str = "dev"
    internet_facing: bool = False
    tags: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.hostname = self.hostname.strip().lower().rstrip(".")
        if not self.hostname:
            raise ValueError("hostname is required")
        self.ip = str(ipaddress.ip_address(self.ip.strip()))   # ValueError if not an IP
        if self.environment not in ENVIRONMENTS:
            raise ValueError(f"environment must be one of {ENVIRONMENTS}")
        if not self.owner.strip():
            raise ValueError("every asset needs an owner")
        self.tags = {t.strip().lower() for t in self.tags}


class Inventory:
    """A small in-memory CMDB. Composition: it HAS assets, it is not an asset."""

    def __init__(self) -> None:
        self._by_host: dict[str, Asset] = {}
        self._by_ip: dict[str, Asset] = {}

    def add(self, asset: Asset) -> None:
        if asset.hostname in self._by_host:
            raise ValueError(f"duplicate hostname: {asset.hostname}")
        if asset.ip in self._by_ip:
            raise ValueError(f"duplicate ip: {asset.ip}")
        self._by_host[asset.hostname] = asset
        self._by_ip[asset.ip] = asset

    def get(self, hostname: str) -> Asset | None:
        return self._by_host.get(hostname.strip().lower().rstrip("."))

    def by_ip(self, ip: str) -> Asset | None:
        try:
            key = str(ipaddress.ip_address(ip.strip()))
        except ValueError:
            return None
        return self._by_ip.get(key)

    def with_tag(self, tag: str) -> list[Asset]:
        tag = tag.strip().lower()
        return sorted((a for a in self if tag in a.tags), key=lambda a: a.hostname)

    def internet_facing_prod(self) -> list[Asset]:
        return sorted(
            (a for a in self if a.internet_facing and a.environment == "prod"),
            key=lambda a: a.hostname,
        )

    def owners(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for a in self:
            out.setdefault(a.owner, []).append(a.hostname)
        return {owner: sorted(hosts) for owner, hosts in sorted(out.items())}

    def __len__(self) -> int:
        return len(self._by_host)

    def __contains__(self, hostname: object) -> bool:
        return isinstance(hostname, str) and self.get(hostname) is not None

    def __iter__(self) -> Iterator[Asset]:
        return iter(list(self._by_host.values()))


if __name__ == "__main__":
    inv = Inventory()
    inv.add(Asset("web-01.example.com", "192.0.2.10", "team-web", "prod", True, {"pci"}))
    inv.add(Asset("db-01.example.com", "192.0.2.20", "team-dba", "prod", tags={"pci", "oracle"}))
    inv.add(Asset("dev-01.example.com", "198.51.100.5", "team-web"))
    print(len(inv), "assets")
    print("owner of 192.0.2.20:", inv.by_ip("192.0.2.20").owner)
    print("internet-facing prod:", [a.hostname for a in inv.internet_facing_prod()])
    print("pci:", [a.hostname for a in inv.with_tag("PCI")])
