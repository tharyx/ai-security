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

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch11-web-requests-and-apis -k ex04

Given: UnsafeUrlError, _system_resolver, _host_allowed, is_safe_url. Yours: parse_ip_literal,
is_public_ip, check_url.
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
    """TODO: return an ipaddress object if `host` is ANY form of IP literal, else None.

    1. strip, lower-case, strip "[]"; try ipaddress.ip_address(host without any "%zone").
    2. Else split on ".": 1 to 4 parts, each matching _IPV4_PART (hex 0x.., octal 0.., decimal).
       Convert each part (base 16 / 8 / 10). All parts but the last must be <= 255; the last
       fills the remaining bytes, so it must be < 256 ** (5 - number_of_parts).
       Combine into one 32-bit number and return ipaddress.IPv4Address(number).
    Examples: "2852039166", "0xA9FEA9FE", "0251.0376.0251.0376" -> 169.254.169.254; "127.1" -> 127.0.0.1.
    """
    raise NotImplementedError


def is_public_ip(ip, *, allow_doc_ranges: bool = False) -> bool:
    """TODO: True only for globally routable unicast addresses.
    - a str -> ipaddress.ip_address (drop any "%zone");
    - IPv6 with .ipv4_mapped -> check the mapped IPv4 address instead;
    - allow_doc_ranges and the address is in DOC_NETS -> True (lab stand-ins only);
    - else ip.is_global and not ip.is_multicast.
    """
    raise NotImplementedError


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
    """TODO: return the normalised hostname if url is safe, else raise UnsafeUrlError(reason).
    In this order:
    1. any whitespace, control character (ord < 32) or backslash -> reject
    2. urlsplit; scheme (lower) must be "https"
    3. "@" in netloc -> reject (user:pass@ trick)
    4. host = parts.hostname without a trailing "."; empty -> reject
    5. port = parts.port or 443 (parts.port raises ValueError if invalid); not in allowed_ports -> reject
    6. literal = parse_ip_literal(host); a literal that is not is_public_ip(...) -> reject
    7. host == "localhost" or ends with INTERNAL_SUFFIXES -> reject
    8. not _host_allowed(host, allowed_hosts) -> reject
    9. if not a literal: addresses = resolver(host, port) (default _system_resolver);
       OSError or no addresses -> reject; ANY non-public address -> reject
    10. return host
    """
    raise NotImplementedError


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
