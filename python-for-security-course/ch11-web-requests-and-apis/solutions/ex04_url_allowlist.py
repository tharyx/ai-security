"""Chapter 11, exercise 04: a URL allowlist that resists SSRF tricks.

SSRF (server-side request forgery): your script fetches a URL that a USER chose
("enrich this link", "import from URL", an LLM tool that browses). The attacker
picks a URL that points inside your network, for example the cloud metadata service
at 169.254.169.254, which can hand out the server's cloud credentials.

check_url() returns the normalised hostname if the URL is safe to fetch, or raises
UnsafeUrlError with a reason. It checks, in order:

    1. no spaces, control characters or backslashes      (parser confusion)
    2. scheme is https                                   (no file://, gopher://, http://)
    3. no user:password@ part                            (https://good.com@169.254.169.254/)
    4. port is allowed                                   (default: 443 only)
    5. an IP literal must be public                      (decimal / hex / octal / IPv6 forms too)
    6. no internal names (localhost, *.internal, ...)
    7. hostname is on the allowlist, exact match or "*.example.com"
    8. EVERY address the name resolves to is public      (an allowed name can point inside)

Step 8 has a gap called DNS rebinding: the name can resolve to a public IP now and an
internal one a second later, when your HTTP library resolves it again. Real defences
connect to the IP you checked (or use an egress proxy that enforces the rules).
"""

import ipaddress
import re
import socket
from urllib.parse import urlsplit

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
INTERNAL_SUFFIXES = (".localhost", ".internal", ".local", ".localdomain", ".home.arpa")
_IPV4_PART = re.compile(r"^(0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)$")


class UnsafeUrlError(ValueError):
    pass


def parse_ip_literal(host: str):
    """Return an ip_address if `host` is any form of IP literal, else None.

    Accepts what C's inet_aton accepts, because many HTTP stacks do:
    "2852039166", "0xA9FEA9FE", "0251.0376.0251.0376", "127.1" -> IPv4 addresses.
    """
    host = host.strip().lower().strip("[]")
    try:
        return ipaddress.ip_address(host.split("%", 1)[0])     # drop an IPv6 zone id
    except ValueError:
        pass
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(_IPV4_PART.match(p) for p in parts):
        return None
    nums = [int(p, 16) if p.startswith("0x") else int(p, 8) if p.startswith("0") and len(p) > 1 else int(p)
            for p in parts]
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(nums)):
        return None
    value = 0
    for n in head:
        value = value * 256 + n
    value = value * 256 ** (5 - len(nums)) + last
    return ipaddress.IPv4Address(value)


def is_public_ip(ip, *, allow_doc_ranges: bool = False) -> bool:
    """True only for globally routable unicast addresses."""
    if isinstance(ip, str):
        ip = ipaddress.ip_address(ip.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped                      # ::ffff:169.254.169.254 is 169.254.169.254
    if allow_doc_ranges and any(ip in net for net in DOC_NETS):
        return True                              # LAB ONLY: stand-ins for public addresses
    return ip.is_global and not ip.is_multicast


def _system_resolver(host: str, port: int) -> list[str]:
    return sorted({info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})


def _host_allowed(host: str, allowed_hosts) -> bool:
    for entry in allowed_hosts:
        entry = entry.strip().lower().rstrip(".")
        if entry.startswith("*."):
            if host.endswith(entry[1:]) and host != entry[2:]:
                return True
        elif host == entry:
            return True
    return False


def check_url(url: str, *, allowed_hosts, resolver=None, allow_doc_ranges: bool = False,
              allowed_ports=(443,)) -> str:
    if any(ch.isspace() or ord(ch) < 32 or ch == "\\" for ch in url):
        raise UnsafeUrlError("URL contains spaces, control characters or backslashes")
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise UnsafeUrlError(f"scheme not allowed: {parts.scheme or '(none)'}")
    if "@" in parts.netloc:
        raise UnsafeUrlError("credentials (user@) in URL are not allowed")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise UnsafeUrlError("no hostname")
    try:
        port = parts.port or 443
    except ValueError:
        raise UnsafeUrlError("invalid port") from None
    if port not in allowed_ports:
        raise UnsafeUrlError(f"port not allowed: {port}")

    literal = parse_ip_literal(host)
    if literal is not None and not is_public_ip(literal, allow_doc_ranges=allow_doc_ranges):
        raise UnsafeUrlError(f"internal address: {host} is {literal}")
    if host == "localhost" or host.endswith(INTERNAL_SUFFIXES):
        raise UnsafeUrlError(f"internal hostname: {host}")
    if not _host_allowed(host, allowed_hosts):
        raise UnsafeUrlError(f"host not in allowlist: {host}")

    if literal is None:
        resolver = resolver or _system_resolver
        try:
            addresses = list(resolver(host, port))
        except OSError as exc:
            raise UnsafeUrlError(f"cannot resolve {host}: {exc}") from None
        if not addresses:
            raise UnsafeUrlError(f"{host} has no addresses")
        for addr in addresses:
            if not is_public_ip(addr, allow_doc_ranges=allow_doc_ranges):
                raise UnsafeUrlError(f"{host} resolves to internal address {addr}")
    return host


def is_safe_url(url: str, **kwargs) -> bool:
    try:
        check_url(url, **kwargs)
        return True
    except UnsafeUrlError:
        return False


if __name__ == "__main__":
    fake_dns = {"intel.example.com": ["203.0.113.10"], "evil.example.com": ["127.0.0.1"]}
    resolve = lambda host, port: fake_dns.get(host, [])     # noqa: E731  (a fake DNS for the demo)
    allowed = {"intel.example.com", "evil.example.com"}
    for url in ["https://intel.example.com/v1/ip/203.0.113.66",
                "https://169.254.169.254/latest/meta-data/",
                "https://2852039166/latest/meta-data/",
                "https://intel.example.com@169.254.169.254/",
                "https://evil.example.com/",
                "file:///etc/passwd"]:
        try:
            print("OK     ", url, "->", check_url(url, allowed_hosts=allowed, resolver=resolve,
                                                  allow_doc_ranges=True))
        except UnsafeUrlError as exc:
            print("BLOCKED", url, "-", exc)
