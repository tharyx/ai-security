"""Chapter 09, exercise 04: an asset inventory with lookups.

You cannot protect what you do not know you have. An inventory is the first
control in every framework (CIS Control 1). This one keeps Asset objects and
answers the questions an incident responder asks first:
"who owns 192.0.2.10?", "which prod hosts face the internet?".

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch09-classes-and-dataclasses -k ex04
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
        """TODO, in this order:
        - hostname: strip, lower-case, drop a trailing "."; ValueError if empty;
        - ip: normalise with str(ipaddress.ip_address(...)) (it raises ValueError for junk);
        - environment must be in ENVIRONMENTS, else ValueError;
        - owner must not be blank, else ValueError ("every asset needs an owner");
        - tags: a new set of stripped, lower-cased tags.
        """
        raise NotImplementedError


class Inventory:
    """A small in-memory CMDB. Composition: it HAS assets, it is not an asset."""

    def __init__(self) -> None:
        self._by_host: dict[str, Asset] = {}
        self._by_ip: dict[str, Asset] = {}

    def add(self, asset: Asset) -> None:
        """TODO: ValueError on a duplicate hostname or a duplicate ip; else store in both dicts."""
        raise NotImplementedError

    def get(self, hostname: str) -> Asset | None:
        """TODO: look up by hostname, normalised the same way as Asset does."""
        raise NotImplementedError

    def by_ip(self, ip: str) -> Asset | None:
        """TODO: normalise with ipaddress; return None (not an exception) for junk input."""
        raise NotImplementedError

    def with_tag(self, tag: str) -> list[Asset]:
        """TODO: assets having the tag (case-insensitive), sorted by hostname."""
        raise NotImplementedError

    def internet_facing_prod(self) -> list[Asset]:
        """TODO: internet_facing AND environment == "prod", sorted by hostname."""
        raise NotImplementedError

    def owners(self) -> dict[str, list[str]]:
        """TODO: {owner: sorted hostnames}, owners in sorted order."""
        raise NotImplementedError

    def __len__(self) -> int:
        """TODO: number of assets."""
        raise NotImplementedError

    def __contains__(self, hostname: object) -> bool:
        """TODO: `"WEB-01.example.com" in inv` works (normalised); non-str -> False."""
        raise NotImplementedError

    def __iter__(self) -> Iterator[Asset]:
        """Given: iterate over a COPY, so callers can add while looping."""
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
