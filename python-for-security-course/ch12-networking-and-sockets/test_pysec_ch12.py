"""Tests for chapter 12: networking and sockets.

Every socket in these tests goes to 127.0.0.1, to a server the test itself starts.

Run against the solutions (default) or your own work:
    python -m pytest python-for-security-course/ch12-networking-and-sockets
    $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch12-networking-and-sockets
"""

import os, importlib.util
import socket
import threading
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw
def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


EXERCISES = ["ex01_cidr_helpers", "ex02_echo_server", "ex03_port_checker", "ex04_flow_log_by_subnet",
             "ex05_service_inventory"]
FLOW_LOG = HERE / "data" / "flow_log.txt"


def closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Listener:
    """A bare listening socket on 127.0.0.1 that accepts and closes connections."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    def close(self):
        self.stop.set()
        self.thread.join(2)
        self.sock.close()


def no_sockets(*args, **kwargs):
    raise AssertionError("a socket was opened before the scope check")


# ------------------------------------------------------------------ starters
@pytest.mark.parametrize("name", EXERCISES)
def test_ch12_every_exercise_starter_imports(name):
    path = HERE / "exercises" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"pysec_ch12_starter_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # must not raise
    assert mod.__doc__


# ------------------------------------------------------------------ ex01 CIDR helpers
def test_ex01_contains_and_version_mismatch():
    m = load("ex01_cidr_helpers")
    assert m.contains("10.0.0.0/8", "10.20.30.40")
    assert not m.contains("10.0.0.0/8", "11.0.0.1")
    assert m.contains("192.0.2.0/26", "192.0.2.63") and not m.contains("192.0.2.0/26", "192.0.2.64")
    assert not m.contains("10.0.0.0/8", "::1")


def test_ex01_overlaps():
    m = load("ex01_cidr_helpers")
    assert m.overlaps("10.0.0.0/16", "10.0.128.0/17")
    assert not m.overlaps("10.0.0.0/24", "10.0.1.0/24")
    assert not m.overlaps("10.0.0.0/8", "2001:db8::/32")


@pytest.mark.parametrize("cidr,hosts", [("192.0.2.0/24", 254), ("192.0.2.0/26", 62), ("192.0.2.0/30", 2),
                                        ("192.0.2.0/31", 2), ("192.0.2.7/32", 1), ("2001:db8::/126", 4)])
def test_ex01_count_hosts(cidr, hosts):
    assert load("ex01_cidr_helpers").count_hosts(cidr) == hosts


def test_ex01_network_of_accepts_host_bits():
    m = load("ex01_cidr_helpers")
    assert m.network_of("10.0.1.15", 24) == "10.0.1.0/24"
    assert m.network_of("198.51.100.77", 26) == "198.51.100.64/26"


@pytest.mark.parametrize("ip,label", [
    ("127.0.0.1", "loopback"), ("::1", "loopback"), ("10.1.2.3", "private"), ("172.31.255.254", "private"),
    ("172.32.0.1", "public"), ("192.168.1.20", "private"), ("192.0.2.5", "documentation"),
    ("203.0.113.9", "documentation"), ("100.64.1.1", "cgnat"), ("169.254.10.2", "link-local"),
    ("224.0.0.1", "multicast"), ("0.0.0.0", "unspecified"), ("fd00::1", "private"),
    ("2001:db8::1", "documentation"),
])
def test_ex01_classify(ip, label):
    assert load("ex01_cidr_helpers").classify(ip) == label


def test_ex01_is_public_only_for_routable():
    m = load("ex01_cidr_helpers")
    assert m.is_public("172.32.0.1")
    assert not any(m.is_public(ip) for ip in ("10.0.0.1", "127.0.0.1", "192.0.2.1", "100.64.0.1"))


# ------------------------------------------------------------------ ex02 echo
def test_ex02_echo_round_trip():
    m = load("ex02_echo_server")
    with m.EchoServer() as srv:
        assert srv.host == "127.0.0.1" and srv.port > 0
        assert m.echo_client(srv.host, srv.port, "hello") == "ECHO hello"


def test_ex02_many_clients_in_parallel():
    m = load("ex02_echo_server")
    results = {}
    with m.EchoServer() as srv:
        def worker(i):
            results[i] = m.echo_client(srv.host, srv.port, f"msg-{i}")
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
    assert results == {i: f"ECHO msg-{i}" for i in range(5)}


def test_ex02_recv_line_stops_at_newline_and_limits_size():
    m = load("ex02_echo_server")
    a, b = socket.socketpair()
    with a, b:
        a.sendall(b"first\nsecond\n")
        assert m.recv_line(b) == b"first\n"
    a, b = socket.socketpair()
    with a, b:
        a.sendall(b"x" * 100)
        with pytest.raises(ValueError):
            m.recv_line(b, max_bytes=50)


def test_ex02_too_long_line_gets_err():
    m = load("ex02_echo_server")
    with m.EchoServer() as srv:
        with socket.create_connection((srv.host, srv.port), timeout=3) as s:
            s.sendall(b"A" * (m.MAX_LINE + 2000) + b"\n")
            assert m.recv_line(s).strip() == b"ERR"


def test_ex02_server_refuses_non_loopback_bind():
    m = load("ex02_echo_server")
    with pytest.raises(ValueError):
        m.EchoServer(host="0.0.0.0")


# ------------------------------------------------------------------ ex03 scoped port checker
@pytest.mark.parametrize("target", ["192.0.2.10", "example.com", "127.0.0.2", "0.0.0.0", "127.1",
                                    "2130706433", "localhost.example.com", "10.0.0.1", 2130706433])
def test_ex03_out_of_scope_targets_refused(target):
    m = load("ex03_port_checker")
    with pytest.raises(m.ScopeError):
        m.validate_target(target)


def test_ex03_allowed_targets_normalise():
    m = load("ex03_port_checker")
    assert m.validate_target("localhost") == "127.0.0.1"
    assert m.validate_target(" LOCALHOST ") == "127.0.0.1"
    assert m.validate_target("127.0.0.1") == "127.0.0.1"


@pytest.mark.parametrize("ports", [[0], [65536], [True], ["80"], [], list(range(1, 12))])
def test_ex03_bad_port_lists_refused(ports):
    m = load("ex03_port_checker")
    with pytest.raises(m.ScopeError):
        m.validate_ports(ports)


def test_ex03_ports_deduplicated_in_order():
    assert load("ex03_port_checker").validate_ports([443, 80, 443, 22]) == [443, 80, 22]


def test_ex03_refusal_happens_before_any_socket(monkeypatch):
    m = load("ex03_port_checker")
    monkeypatch.setattr(m.socket, "create_connection", no_sockets)
    with pytest.raises(m.ScopeError):
        m.check_ports("192.0.2.10", [22])
    with pytest.raises(m.ScopeError):
        m.check_ports("localhost", list(range(1000, 1020)))


def test_ex03_open_and_closed_on_own_listener():
    m = load("ex03_port_checker")
    srv = Listener()
    try:
        shut = closed_port()
        result = m.check_ports("localhost", [srv.port, shut], timeout=0.3, delay=0)
    finally:
        srv.close()
    assert result == {srv.port: "open", shut: "closed"}


def test_ex03_resolve_only_localhost():
    m = load("ex03_port_checker")
    addrs = m.resolve_lab_name("localhost")
    assert addrs and set(addrs) <= {"127.0.0.1", "::1"}
    with pytest.raises(m.ScopeError):
        m.resolve_lab_name("example.com")


def test_ex03_resolve_refuses_a_name_that_points_elsewhere(monkeypatch):
    m = load("ex03_port_checker")
    fake = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", 0))]
    monkeypatch.setattr(m.socket, "getaddrinfo", lambda *a, **k: fake)
    with pytest.raises(m.ScopeError):
        m.resolve_lab_name("localhost")


# ------------------------------------------------------------------ ex04 flow log
def test_ex04_parse_good_and_bad_lines():
    m = load("ex04_flow_log_by_subnet")
    rec = m.parse_flow_line("2026-12-01T10:00:00Z ACCEPT TCP 10.0.1.10:50000 -> 203.0.113.80:443 bytes=1500")
    assert rec["src"] == "10.0.1.10" and rec["dport"] == 443 and rec["bytes"] == 1500
    assert rec["ts"].utcoffset().total_seconds() == 0
    for junk in ("", "# comment", "garbage", "2026-12-01T10:00:00Z ACCEPT TCP 999.1.1.1:1 -> 10.0.0.1:2 bytes=3"):
        assert m.parse_flow_line(junk) is None


def test_ex04_reader_is_a_lazy_generator():
    m = load("ex04_flow_log_by_subnet")
    gen = m.read_flow_log(FLOW_LOG)
    assert iter(gen) is gen                  # a generator, not a list
    assert next(gen).startswith("# FAKE")
    gen.close()


def test_ex04_aggregate_by_source_subnet():
    m = load("ex04_flow_log_by_subnet")
    records = [m.parse_flow_line(line) for line in m.read_flow_log(FLOW_LOG)]
    assert sum(r is not None for r in records) == 27
    agg = m.aggregate_by_subnet(records)
    assert set(agg) == {"10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24", "192.0.2.0/24"}
    assert agg["10.0.1.0/24"] == {"flows": 9, "bytes": 14920, "rejected": 0, "dst_ports": [53, 443]}
    assert agg["10.0.2.0/24"]["bytes"] == 564000
    assert agg["10.0.3.0/24"]["rejected"] == 10 and len(agg["10.0.3.0/24"]["dst_ports"]) == 11
    with pytest.raises(ValueError):
        m.aggregate_by_subnet(records, side="both")


def test_ex04_top_subnets_and_dst_side():
    m = load("ex04_flow_log_by_subnet")
    records = [m.parse_flow_line(line) for line in m.read_flow_log(FLOW_LOG)]
    agg = m.aggregate_by_subnet(records)
    assert m.top_subnets(agg, 2) == [("10.0.2.0/24", 564000), ("10.0.1.0/24", 14920)]
    assert m.top_subnets(agg, 1, key="rejected") == [("10.0.3.0/24", 10)]
    by_dst = m.aggregate_by_subnet(records, prefix=16, side="dst")
    assert by_dst["10.0.0.0/16"]["rejected"] == 12


# ------------------------------------------------------------------ ex05 mini-project
def test_ex05_inventory_of_three_lab_services():
    m = load("ex05_service_inventory")
    servers = m.start_lab_services()
    try:
        shut = closed_port()
        targets = [("127.0.0.1", s.port) for s in servers] + [("127.0.0.1", shut)]
        records = m.discover(targets, timeout=1.0)
    finally:
        for s in servers:
            s.close()
    by_port = {r.port: r for r in records}
    assert [by_port[s.port].service for s in servers] == ["ssh", "smtp", "http"]
    assert by_port[servers[0].port].banner.startswith("SSH-2.0-FakeSSH")
    assert by_port[servers[2].port].banner == "Server: FakeHTTP/0.1"
    assert by_port[shut].state == "closed" and by_port[shut].service == "-"
    report = m.render_report(records)
    assert "3 open, 1 closed, 4 checked" in report and "FakeMail" in report


@pytest.mark.parametrize("target", [("192.0.2.10", 22), ("198.51.100.5", 80), ("localhost", 22), ("example.com", 80)])
def test_ex05_out_of_scope_refused_without_connecting(monkeypatch, target):
    m = load("ex05_service_inventory")
    monkeypatch.setattr(m.socket, "create_connection", no_sockets)
    with pytest.raises(m.ScopeError):
        m.discover([("127.0.0.1", 1234), target])     # one bad target stops the whole run


def test_ex05_allowlist_must_be_loopback():
    m = load("ex05_service_inventory")
    for bad in (["10.0.0.0/8"], ["0.0.0.0/0"], ["126.0.0.0/7"], ["127.0.0.5/8"], []):
        with pytest.raises(m.ScopeError):
            m.validate_allowlist(bad)
    assert len(m.validate_allowlist(["127.0.0.0/8", "::1/128"])) == 2
    with pytest.raises(m.ScopeError):
        m.check_scope("127.0.0.9", ["127.0.0.1/32"])


@pytest.mark.parametrize("banner,service", [
    ("SSH-2.0-OpenSSH_9.6", "ssh"), ("220 mail.example.com ESMTP", "smtp"), ("220 (vsFTPd 3.0.5) FTP", "ftp"),
    ("Server: nginx", "http"), ("HTTP/1.1 200 OK", "http"), ("TNSLSNR for Linux", "oracle-listener"), ("", "unknown"),
])
def test_ex05_guess_service(banner, service):
    assert load("ex05_service_inventory").guess_service(banner) == service
