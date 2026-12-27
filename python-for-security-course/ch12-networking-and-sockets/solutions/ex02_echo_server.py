"""Chapter 12, exercise 2 (SOLUTION): a local TCP echo server and client.

The server binds to 127.0.0.1 on port 0 (the operating system picks a free port)
and runs in a background thread, so a test can start it, talk to it and stop it.

Check:  python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex02
"""

from __future__ import annotations

import socket
import threading

MAX_LINE = 4096          # never read "as much as the other side sends"
LOOPBACK = ("127.0.0.1", "::1")


def recv_line(sock: socket.socket, max_bytes: int = MAX_LINE) -> bytes:
    """Read bytes until a newline, the peer closes, or max_bytes is passed.

    Returns the line including the newline (or what arrived before the peer closed).
    Raises ValueError if the line is longer than max_bytes: a bounded read is
    what stops one client from filling your memory.
    """
    buf = bytearray()
    while b"\n" not in buf:
        chunk = sock.recv(1024)
        if not chunk:                      # peer closed the connection
            break
        buf += chunk
        if len(buf) > max_bytes:
            raise ValueError(f"line longer than {max_bytes} bytes")
    end = buf.find(b"\n")
    return bytes(buf if end == -1 else buf[: end + 1])


def drain(conn: socket.socket, limit: int = 1 << 20) -> None:
    """Read and throw away up to `limit` bytes until the peer closes or a timeout.

    Why: on Windows, closing a socket that still has unread input sends a reset (RST),
    and the peer can lose the reply we just sent. Bounded, so it cannot be abused.
    """
    seen = 0
    try:
        while seen < limit:
            chunk = conn.recv(65536)
            if not chunk:
                break
            seen += len(chunk)
    except OSError:
        pass


def handle_client(conn: socket.socket) -> None:
    """Read one line and answer b"ECHO <line>\\n". Answer b"ERR\\n" on a too-long line or a timeout."""
    with conn:
        conn.settimeout(2.0)
        try:
            line = recv_line(conn)
        except (ValueError, OSError):
            try:
                conn.sendall(b"ERR\n")
                conn.shutdown(socket.SHUT_WR)     # "I am done sending"
                drain(conn)                       # read what is left, so close() does not send a reset
            except OSError:
                pass
            return
        conn.sendall(b"ECHO " + line.rstrip(b"\r\n") + b"\n")


def echo_client(host: str, port: int, message: str, timeout: float = 2.0) -> str:
    """Connect, send message + newline, return the reply line as text without the newline."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(message.encode("utf-8") + b"\n")
        return recv_line(sock).decode("utf-8", errors="replace").rstrip("\r\n")


class EchoServer:
    """A tiny threaded TCP server for tests. Use it as a context manager:

        with EchoServer() as srv:
            echo_client(srv.host, srv.port, "hello")   # 'ECHO hello'
    """

    def __init__(self, host: str = "127.0.0.1", handler=handle_client) -> None:
        if host not in LOOPBACK:
            raise ValueError("lab servers bind to loopback only (127.0.0.1 or ::1)")
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.bind((host, 0))                 # port 0: let the OS choose a free port
        self._sock.listen()
        self._sock.settimeout(0.2)                 # so the loop can notice stop()
        self.host, self.port = self._sock.getsockname()[:2]
        self._handler = handler
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handler, args=(conn,), daemon=True).start()

    def start(self) -> "EchoServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()

    def __enter__(self) -> "EchoServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


if __name__ == "__main__":
    with EchoServer() as srv:
        print(f"listening on {srv.host}:{srv.port}")
        print(echo_client(srv.host, srv.port, "hello from the client"))
