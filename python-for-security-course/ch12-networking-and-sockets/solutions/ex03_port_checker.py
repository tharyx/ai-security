"""Chapter 12, exercise 3 (SOLUTION): a polite, scoped port checker.

It only ever checks 127.0.0.1 (or the name "localhost"), and only a short list
of ports. Everything else is refused BEFORE a single socket is opened.

Only test systems you own or have written permission to test.

Check:  python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex03
"""

from __future__ import annotations

import ipaddress
import socket
import time

# The scope is an allowlist of exact strings. We do not "clean up" what the user typed
# into something that might be allowed ("127.1" is 127.0.0.1 to the C library!).
ALLOWED_TARGETS = {"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1"}
DEFAULT_PORTS = (22, 80, 443, 1521, 3306, 5432, 8080)
MAX_PORTS = 10


class ScopeError(ValueError):
    """Raised when a target or port list is outside the allowed scope."""


def validate_target(target: str) -> str:
    """Return the IP to connect to, or raise ScopeError.

    Allowed: exactly "127.0.0.1" or "localhost" (any case, surrounding spaces ignored).
    """
    if not isinstance(target, str):
        raise ScopeError(f"target must be a string, got {type(target).__name__}")
    key = target.strip().lower()
    if key not in ALLOWED_TARGETS:
        raise ScopeError(f"refused: {target!r} is not an allowed lab target (only 127.0.0.1 / localhost)")
    return ALLOWED_TARGETS[key]


def validate_ports(ports) -> list[int]:
    """Return the ports as a list without duplicates (order kept), or raise ScopeError.

    Each port must be a real int (not bool, not str) from 1 to 65535, and there may be
    at most MAX_PORTS of them: this is a checker, not a scanner.
    """
    clean: list[int] = []
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int):
            raise ScopeError(f"port must be an int, got {p!r}")
        if not 1 <= p <= 65535:
            raise ScopeError(f"port out of range: {p}")
        if p not in clean:
            clean.append(p)
    if not clean:
        raise ScopeError("no ports given")
    if len(clean) > MAX_PORTS:
        raise ScopeError(f"refused: {len(clean)} ports asked, the limit is {MAX_PORTS}")
    return clean


def check_port(ip: str, port: int, timeout: float = 0.5) -> str:
    """'open' if a TCP connection succeeds within timeout, otherwise 'closed'."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "open"
    except OSError:                       # refused, timed out, unreachable...
        return "closed"


def check_ports(target: str, ports=DEFAULT_PORTS, timeout: float = 0.5, delay: float = 0.1) -> dict[int, str]:
    """Validate scope first, then check each port, pausing `delay` seconds between ports (polite)."""
    ip = validate_target(target)
    port_list = validate_ports(ports)
    results: dict[int, str] = {}
    for i, port in enumerate(port_list):
        if i and delay:
            time.sleep(delay)
        results[port] = check_port(ip, port, timeout)
    return results


def resolve_lab_name(name: str) -> list[str]:
    """Resolve an allowed name with socket.getaddrinfo and return the sorted unique addresses.

    Only names in ALLOWED_TARGETS are looked up (so no DNS query ever leaves the machine).
    If the answer contains ANY address that is not loopback, raise ScopeError: never trust
    that a name still points where it did yesterday (DNS can change, hosts files can be edited).
    """
    if not isinstance(name, str) or name.strip().lower() not in ALLOWED_TARGETS:
        raise ScopeError(f"refused: will not resolve {name!r}")
    infos = socket.getaddrinfo(name.strip().lower(), None, type=socket.SOCK_STREAM)
    addrs = sorted({info[4][0] for info in infos})
    for a in addrs:
        if not ipaddress.ip_address(a.split("%")[0]).is_loopback:
            raise ScopeError(f"refused: {name!r} resolved to non-loopback {a}")
    return addrs


if __name__ == "__main__":
    print(resolve_lab_name("localhost"))
    print(check_ports("localhost", (22, 80, 1521), timeout=0.3))
    try:
        check_ports("192.0.2.10", (22,))
    except ScopeError as err:
        print("ScopeError:", err)
