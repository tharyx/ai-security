"""Chapter 12, exercise 3: a polite, scoped port checker.

It may only ever check 127.0.0.1 (or the name "localhost"), and only a short list
of ports. Everything else must be refused BEFORE a single socket is opened.

Only test systems you own or have written permission to test.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex03
"""

from __future__ import annotations

import ipaddress
import socket
import time

# The scope is an allowlist of exact strings. Do not "clean up" what the user typed
# into something that might be allowed ("127.1" is 127.0.0.1 to the C library!).
ALLOWED_TARGETS = {"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1"}
DEFAULT_PORTS = (22, 80, 443, 1521, 3306, 5432, 8080)
MAX_PORTS = 10


class ScopeError(ValueError):
    """Raised when a target or port list is outside the allowed scope."""


def validate_target(target: str) -> str:
    """Return the IP to connect to, or raise ScopeError.

    Allowed: exactly "127.0.0.1" or "localhost" (any case, surrounding spaces ignored).
    Non-strings are refused too.
    """
    # TODO: isinstance check, then key = target.strip().lower(), then look it up in ALLOWED_TARGETS
    raise NotImplementedError("TODO ch12 ex03: validate_target")


def validate_ports(ports) -> list[int]:
    """Return the ports as a list without duplicates (order kept), or raise ScopeError.

    Each port must be a real int (not bool, not str) from 1 to 65535. The list must not be
    empty and may hold at most MAX_PORTS ports: this is a checker, not a scanner.
    Careful: isinstance(True, int) is True in Python.
    """
    # TODO
    raise NotImplementedError("TODO ch12 ex03: validate_ports")


def check_port(ip: str, port: int, timeout: float = 0.5) -> str:
    """'open' if a TCP connection succeeds within timeout, otherwise 'closed'."""
    # TODO: with socket.create_connection((ip, port), timeout=timeout): return "open"
    #       except OSError (refused, timed out, ...): return "closed"
    raise NotImplementedError("TODO ch12 ex03: check_port")


def check_ports(target: str, ports=DEFAULT_PORTS, timeout: float = 0.5, delay: float = 0.1) -> dict[int, str]:
    """Validate scope first, then check each port, pausing `delay` seconds between ports (polite)."""
    # TODO: ip = validate_target(target); port_list = validate_ports(ports)   <- BEFORE any socket
    #       then {port: check_port(ip, port, timeout)}, with time.sleep(delay) between ports
    raise NotImplementedError("TODO ch12 ex03: check_ports")


def resolve_lab_name(name: str) -> list[str]:
    """Resolve an allowed name with socket.getaddrinfo and return the sorted unique addresses.

    Only names in ALLOWED_TARGETS are looked up (so no DNS query ever leaves the machine).
    If the answer contains ANY address that is not loopback, raise ScopeError: never trust
    that a name still points where it did yesterday (DNS can change, hosts files can be edited).
    """
    # TODO: refuse (ScopeError) names that are not keys of ALLOWED_TARGETS (after strip().lower())
    #       infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM); the address is info[4][0]
    #       addrs = sorted set of addresses; every one must be ipaddress.ip_address(a).is_loopback
    raise NotImplementedError("TODO ch12 ex03: resolve_lab_name")


if __name__ == "__main__":
    print(resolve_lab_name("localhost"))
    print(check_ports("localhost", (22, 80, 1521), timeout=0.3))
    try:
        check_ports("192.0.2.10", (22,))
    except ScopeError as err:
        print("ScopeError:", err)
