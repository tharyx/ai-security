"""Chapter 12 demo: runs the solutions. Every socket goes to 127.0.0.1 only.

Run:  python python-for-security-course/ch12-networking-and-sockets/demo.py
"""

import importlib.util
import socket
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_demo12_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    cidr = load("ex01_cidr_helpers")
    print("== 1. CIDR helpers")
    print("  10.0.1.15 in 10.0.0.0/16 ?", cidr.contains("10.0.0.0/16", "10.0.1.15"))
    print("  10.0.0.0/16 overlaps 10.0.128.0/17 ?", cidr.overlaps("10.0.0.0/16", "10.0.128.0/17"))
    print("  usable hosts in /26:", cidr.count_hosts("192.0.2.0/26"))
    for ip in ("127.0.0.1", "10.1.2.3", "172.31.255.254", "172.32.0.1", "192.0.2.5", "100.64.1.1"):
        print(f"  {ip:<16} {cidr.classify(ip)}")

    echo = load("ex02_echo_server")
    print("== 2. Echo server on loopback")
    with echo.EchoServer() as srv:
        print("  reply:", echo.echo_client(srv.host, srv.port, "hello"))

    pc = load("ex03_port_checker")
    print("== 3. Scoped port checker")
    print("  localhost resolves to:", pc.resolve_lab_name("localhost"))
    with echo.EchoServer() as srv:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            shut = s.getsockname()[1]
        result = pc.check_ports("localhost", [srv.port, shut], timeout=0.3, delay=0)
        print("  states:", ["open" if v == "open" else "closed" for v in result.values()])
    for target in ("192.0.2.10", "127.1", "example.com"):
        try:
            pc.check_ports(target, [22])
        except pc.ScopeError as err:
            print("  ScopeError:", err)

    flows = load("ex04_flow_log_by_subnet")
    print("== 4. Flow log by source /24")
    records = [flows.parse_flow_line(line) for line in flows.read_flow_log(HERE / "data" / "flow_log.txt")]
    agg = flows.aggregate_by_subnet(records)
    for net, row in sorted(agg.items()):
        print(f"  {net:<14} flows={row['flows']:>2} bytes={row['bytes']:>6} rejected={row['rejected']:>2} "
              f"distinct_ports={len(row['dst_ports'])}")
    print("  top by rejected:", flows.top_subnets(agg, 1, key="rejected"))

    inv = load("ex05_service_inventory")
    print("== 5. Mini-project: service inventory (ports vary per run)")
    servers = inv.start_lab_services()
    try:
        targets = [("127.0.0.1", s.port) for s in servers] + [("127.0.0.1", inv.free_closed_port())]
        for line in inv.render_report(inv.discover(targets)).splitlines():
            print("  " + line)
    finally:
        for s in servers:
            s.close()
    try:
        inv.discover([("203.0.113.7", 443)])
    except inv.ScopeError as err:
        print("  ScopeError:", err)


if __name__ == "__main__":
    main()
