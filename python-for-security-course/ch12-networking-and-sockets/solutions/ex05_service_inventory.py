"""Chapter 12 mini-project (SOLUTION): a localhost-only service inventory.

1. start_lab_services() starts three FAKE services on 127.0.0.1 (SSH-like, SMTP-like, HTTP-like).
2. discover() checks a list of (host, port) targets, but only inside an allowlist
   of loopback networks. Anything else raises ScopeError before a socket is opened.
3. grab_banner() reads what the service says first; if it says nothing, it sends a
   harmless HTTP HEAD probe.
4. render_report() prints an inventory table.

Only test systems you own or have written permission to test.

Run:    python python-for-security-course/ch12-networking-and-sockets/solutions/ex05_service_inventory.py
Check:  python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex05
"""

# No "from __future__ import annotations" here: the course tests load files without
# registering them in sys.modules, and @dataclass then cannot resolve string annotations.

import ipaddress
import socket
import threading
from dataclasses import dataclass

LAB_ONLY = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
DEFAULT_ALLOWLIST = ("127.0.0.0/8",)
MAX_TARGETS = 20
HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"


class ScopeError(ValueError):
    """A target or allowlist is outside what this lab tool may touch."""


@dataclass(frozen=True)
class ServiceRecord:
    host: str
    port: int
    state: str          # "open" or "closed"
    banner: str         # "" when closed or silent
    service: str        # ssh, smtp, ftp, http, oracle-listener, unknown, or "-" when closed


# ---------------------------------------------------------------- given: fake lab services
class BannerServer:
    """A FAKE service on 127.0.0.1:<free port>.

    banner=b"SSH-2.0-..." -> sends the banner as soon as a client connects.
    http=True             -> waits for an HTTP request, then answers with a Server header.
    """

    def __init__(self, banner: bytes = b"", http: bool = False) -> None:
        self.banner, self.http = banner, http
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen()
        self._sock.settimeout(0.2)
        self.host, self.port = self._sock.getsockname()[:2]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(1.0)
            try:
                if self.http:
                    data = b""
                    while b"\r\n\r\n" not in data and len(data) < 8192:   # read the WHOLE request first
                        chunk = conn.recv(1024)
                        if not chunk:
                            return
                        data += chunk
                    conn.sendall(b"HTTP/1.0 200 OK\r\nServer: FakeHTTP/0.1\r\nContent-Length: 0\r\n\r\n")
                else:
                    conn.sendall(self.banner)
                    while conn.recv(1024):          # wait until the client hangs up
                        pass
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()


def start_lab_services() -> list[BannerServer]:
    """Start three FAKE services. Call .close() on each when done."""
    return [
        BannerServer(b"SSH-2.0-FakeSSH_1.0 lab\r\n"),
        BannerServer(b"220 mail.example.com ESMTP FakeMail ready\r\n"),
        BannerServer(http=True),
    ]


def free_closed_port() -> int:
    """A port number that nothing is listening on right now (bind, read the number, close)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------- the tool
def validate_allowlist(cidrs) -> list:
    """Parse the allowlist. Every entry must sit inside loopback (127.0.0.0/8 or ::1)."""
    nets = []
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=True)
        except ValueError as err:          # "127.0.0.5/8" has host bits set: refuse, do not guess
            raise ScopeError(f"refused allowlist entry {c!r}: {err}") from None
        if not any(net.version == lab.version and net.subnet_of(lab) for lab in LAB_ONLY):
            raise ScopeError(f"refused allowlist entry {c!r}: this lab tool only works on loopback")
        nets.append(net)
    if not nets:
        raise ScopeError("empty allowlist")
    return nets


def check_scope(host: str, allowlist) -> str:
    """Return the host as a normalised IP string if it is inside the allowlist, else raise ScopeError.

    Names are refused on purpose: a name can resolve to anything, and DNS can change.
    """
    nets = validate_allowlist(allowlist)
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise ScopeError(f"refused {host!r}: give an IP address, not a name") from None
    if not any(addr.version == n.version and addr in n for n in nets):
        raise ScopeError(f"refused {host}: outside the allowlist {[str(n) for n in nets]}")
    return str(addr)


def guess_service(banner: str) -> str:
    """Guess the service from its banner text."""
    b = banner.strip()
    up = b.upper()
    if b.startswith("SSH-"):
        return "ssh"
    if b.startswith("220") and ("SMTP" in up or "MAIL" in up):
        return "smtp"
    if b.startswith("220") and "FTP" in up:
        return "ftp"
    if b.startswith("HTTP/") or up.startswith("SERVER:"):
        return "http"
    if "TNS" in up or "ORACLE" in up:
        return "oracle-listener"
    return "unknown"


def grab_banner(host: str, port: int, timeout: float = 1.0, passive_wait: float = 0.3) -> str:
    """Connect, read the first line the service sends. If it is silent, send an HTTP HEAD probe.

    For HTTP the Server header is returned (for example 'Server: FakeHTTP/0.1'), else the status line.
    Raises OSError if the port is closed.
    """
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(passive_wait)
        try:
            data = sock.recv(1024)
        except TimeoutError:
            sock.settimeout(timeout)
            sock.sendall(HTTP_PROBE)
            data = b""
            while len(data) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                data += chunk
                if b"\r\n\r\n" in data:
                    break
    text = data.decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return ""
    if lines[0].startswith("HTTP/"):
        server = next((ln for ln in lines if ln.lower().startswith("server:")), None)
        return (server or lines[0])[:200]
    return lines[0][:200]


def discover(targets, allowlist=DEFAULT_ALLOWLIST, timeout: float = 1.0) -> list[ServiceRecord]:
    """Check every (host, port) target. Scope is checked for ALL targets before ANY connection."""
    targets = list(targets)
    if len(targets) > MAX_TARGETS:
        raise ScopeError(f"refused: {len(targets)} targets, the limit is {MAX_TARGETS}")
    checked = []
    for host, port in targets:
        ip = check_scope(host, allowlist)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ScopeError(f"bad port {port!r}")
        checked.append((ip, port))
    records = []
    for ip, port in checked:
        try:
            banner = grab_banner(ip, port, timeout=timeout)
        except OSError:
            records.append(ServiceRecord(ip, port, "closed", "", "-"))
            continue
        records.append(ServiceRecord(ip, port, "open", banner, guess_service(banner)))
    return records


def render_report(records: list[ServiceRecord]) -> str:
    """A plain-text inventory table plus a one-line summary."""
    rows = [f"{'HOST':<10} {'PORT':>5}  {'STATE':<6} {'SERVICE':<8} BANNER"]
    for r in sorted(records, key=lambda r: (r.host, r.port)):
        rows.append(f"{r.host:<10} {r.port:>5}  {r.state:<6} {r.service:<8} {r.banner}")
    n_open = sum(r.state == "open" for r in records)
    rows.append(f"{n_open} open, {len(records) - n_open} closed, {len(records)} checked")
    return "\n".join(rows)


def main() -> None:
    servers = start_lab_services()
    try:
        targets = [("127.0.0.1", s.port) for s in servers] + [("127.0.0.1", free_closed_port())]
        print(render_report(discover(targets)))
        try:
            discover([("192.0.2.10", 22)])
        except ScopeError as err:
            print("ScopeError:", err)
    finally:
        for s in servers:
            s.close()


if __name__ == "__main__":
    main()
