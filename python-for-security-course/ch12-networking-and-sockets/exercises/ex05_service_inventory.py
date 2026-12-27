"""Chapter 12 mini-project: a localhost-only service inventory.

1. start_lab_services() starts three FAKE services on 127.0.0.1 (SSH-like, SMTP-like, HTTP-like).
2. discover() checks a list of (host, port) targets, but only inside an allowlist
   of loopback networks. Anything else raises ScopeError before a socket is opened.
3. grab_banner() reads what the service says first; if it says nothing, it sends a
   harmless HTTP HEAD probe.
4. render_report() prints an inventory table.

Only test systems you own or have written permission to test.

The BannerServer class and start_lab_services() are GIVEN. You write the tool.

Run:    python python-for-security-course/ch12-networking-and-sockets/exercises/ex05_service_inventory.py
Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex05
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
    # TODO: for each entry: net = ipaddress.ip_network(c, strict=True); turn its ValueError into ScopeError
    #       refuse (ScopeError) unless net.subnet_of(lab) for one of LAB_ONLY with the same version
    #       refuse an empty allowlist; return the list of networks
    raise NotImplementedError("TODO ch12 ex05: validate_allowlist")


def check_scope(host: str, allowlist) -> str:
    """Return the host as a normalised IP string if it is inside the allowlist, else raise ScopeError.

    Names are refused on purpose: a name can resolve to anything, and DNS can change.
    """
    # TODO: nets = validate_allowlist(allowlist)
    #       ipaddress.ip_address(host); a ValueError means it is a name -> raise ScopeError (names can resolve anywhere)
    #       raise ScopeError unless the address is inside one of nets; return str(addr)
    raise NotImplementedError("TODO ch12 ex05: check_scope")


def guess_service(banner: str) -> str:
    """Guess the service from its banner text."""
    # TODO: 'SSH-...' -> ssh; '220' + SMTP/MAIL -> smtp; '220' + FTP -> ftp
    #       'HTTP/...' or 'Server:' -> http; TNS / ORACLE -> oracle-listener; else unknown
    raise NotImplementedError("TODO ch12 ex05: guess_service")


def grab_banner(host: str, port: int, timeout: float = 1.0, passive_wait: float = 0.3) -> str:
    """Connect, read the first line the service sends. If it is silent, send an HTTP HEAD probe.

    For HTTP the Server header is returned (for example 'Server: FakeHTTP/0.1'), else the status line.
    Raises OSError if the port is closed.
    """
    # TODO: socket.create_connection((host, port), timeout=timeout) in a with block
    #       sock.settimeout(passive_wait); try data = sock.recv(1024)
    #       except TimeoutError: the service is silent -> sendall(HTTP_PROBE) and read until b'\r\n\r\n' or close
    #       decode with errors='replace'; first non-empty line; for 'HTTP/' replies return the 'Server:' line if there is one
    #       cut to 200 characters; return '' when nothing came back
    raise NotImplementedError("TODO ch12 ex05: grab_banner")


def discover(targets, allowlist=DEFAULT_ALLOWLIST, timeout: float = 1.0) -> list[ServiceRecord]:
    """Check every (host, port) target. Scope is checked for ALL targets before ANY connection."""
    # TODO: refuse more than MAX_TARGETS targets
    #       FIRST loop: check_scope() and the port (int, not bool, 1..65535) for EVERY target
    #       SECOND loop: grab_banner(); OSError -> ServiceRecord(ip, port, 'closed', '', '-')
    #       otherwise ServiceRecord(ip, port, 'open', banner, guess_service(banner))
    raise NotImplementedError("TODO ch12 ex05: discover")


def render_report(records: list[ServiceRecord]) -> str:
    """A plain-text inventory table plus a one-line summary."""
    # TODO: header row HOST PORT STATE SERVICE BANNER, one row per record sorted by (host, port)
    #       last line: f'{n_open} open, {n_closed} closed, {total} checked'
    raise NotImplementedError("TODO ch12 ex05: render_report")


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
