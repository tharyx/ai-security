# Chapter 12: Networking and Sockets

> **Chapter 12** · ~5 hours · Prerequisites: [ch06](../ch06-exceptions-validation-and-safe-sql/README.md), [ch09](../ch09-classes-and-dataclasses/README.md), [ch11](../ch11-web-requests-and-apis/README.md)

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Data** | [`data/flow_log.txt`](data/flow_log.txt) (FAKE) |
| **Tests** | [`test_pysec_ch12.py`](test_pysec_ch12.py), 28 test functions (72 cases with parameters) |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch12-networking-and-sockets -k ex01` |
| **Demo** | `python python-for-security-course/ch12-networking-and-sockets/demo.py` |

> **Only test systems you own or have written permission to test.** Every socket in this chapter goes to `127.0.0.1`, to a server your own code started a second earlier. The tools refuse anything else, and the tests prove that they refuse.

---

## In one minute

- `ipaddress` does subnet maths for you: `ip_address("10.0.1.15") in ip_network("10.0.0.0/16")` is `True`. It knows private, loopback, link-local and multicast ranges, so you never hand-write `startswith("10.")` again.
- A **socket** is one end of a network connection. A TCP **server** does `bind` → `listen` → `accept`; a **client** does `connect` (in Python: `socket.create_connection`). Then both `sendall` and `recv` **bytes**.
- `recv(1024)` returns **up to** 1024 bytes, not "one message". You loop until you have a full line, and you put a **limit** on how much you will read.
- Always set a **timeout**. A socket without one can hang your script forever.
- Bind lab servers to `127.0.0.1` port `0`: the operating system picks a free port and nothing outside your machine can reach it.
- A **scope guard** runs before the first packet: exact allowlist of targets, short list of ports, refuse everything else. This is the code version of a signed rules-of-engagement document.

---

## Why a security engineer cares

Nearly every security tool is a network tool underneath: a SIEM collector listens on a socket, a vulnerability scanner connects to thousands of ports, an EDR agent talks to its cloud console, and an attacker's command-and-control channel is "just" a socket with a strange pattern. When you can write a small client and server yourself, firewall logs, flow logs and port-scan detections stop being magic.

Three habits from this chapter are the same habits a professional tester and a SOC analyst need:

1. **Scope first.** Before any connection, check the target against the written scope. The [pentest lab's `ScopeGuard`](../../cybersecurity-track/09-pentesting-fundamentals/lab/scope_and_scan.py) and the [red-team agent's rules of engagement](../../cybersecurity-track/16-ai-assisted-security-testing/lab/rt_agent_roe.py) are the same idea at bigger size.
2. **Bounded reads and timeouts.** A server that reads "everything the client sends" is a memory-exhaustion bug. A client with no timeout is a hung job at 03:00.
3. **Think in subnets.** Detections, firewall rules and cloud security groups are all written in CIDR. The [subnetting lesson](../../cybersecurity-track/02-networking/02-ip-addressing-and-subnetting.md) teaches the maths; this chapter makes Python do it.

---

## 1. The idea, compared with what you know

| Shell / Oracle you know | Python | Note |
|---|---|---|
| `ipcalc 10.0.1.15/24` | `ipaddress.ip_network("10.0.1.15/24", strict=False)` | `strict=True` (the default) raises `ValueError` when host bits are set |
| "is this IP in that subnet?" by eye | `ip_address(ip) in ip_network(cidr)` | Works for IPv4 and IPv6 |
| `nc -l 9000` | `socket.bind(("127.0.0.1", 0)); listen(); accept()` | Port 0 = "any free port" |
| `nc host 9000` | `socket.create_connection((host, port), timeout=2)` | Always give a timeout |
| `nc -z -w1 host 22` | `check_port(ip, 22, timeout=1)` | Exercise 3 |
| `nslookup` / `getent hosts` | `socket.getaddrinfo(name, None)` | Returns a list: one name can have many addresses |
| `tnsping ORCL` / listener on 1521 | a TCP connect to port 1521 | `tnsping` does more (it talks the TNS protocol) |
| `sqlnet.ora` `TCP.INVITED_NODES` | an allowlist of IPs / CIDRs | Same idea as the scope guard |
| Reading `lsnrctl status` output | Parsing a banner string | Exercise 5 |

---

## 2. Code to type and run

### 2.1 `ipaddress`: CIDR maths

```python
import ipaddress

net = ipaddress.ip_network("192.0.2.0/26")
net.num_addresses            # 64
net.netmask                  # IPv4Address('255.255.255.192')
net.broadcast_address        # IPv4Address('192.0.2.63')
ipaddress.ip_address("192.0.2.40") in net          # True
list(net.subnets(new_prefix=28))[:2]                # [IPv4Network('192.0.2.0/28'), IPv4Network('192.0.2.16/28')]

ipaddress.ip_network("10.0.0.0/16").overlaps(ipaddress.ip_network("10.0.128.0/17"))   # True

ipaddress.ip_address("127.0.0.1").is_loopback       # True
ipaddress.ip_address("169.254.10.2").is_link_local  # True (the cloud metadata range!)
ipaddress.ip_network("10.0.1.15/24")                # ValueError: has host bits set
ipaddress.ip_network("10.0.1.15/24", strict=False)  # IPv4Network('10.0.1.0/24')
```

`is_private` and `is_global` are useful but their exact lists were adjusted between Python versions (verify with the docs for your version). Exercise 1 uses explicit RFC 1918 / documentation / CGNAT lists so your answers never change under you.

### 2.2 A TCP server and client on loopback

```python
import socket, threading

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))           # loopback only, any free port
srv.listen()
port = srv.getsockname()[1]

def serve_one():
    conn, addr = srv.accept()
    with conn:
        conn.settimeout(2)
        data = conn.recv(1024)       # read the request FIRST (matters on Windows)
        conn.sendall(b"ECHO " + data)

threading.Thread(target=serve_one, daemon=True).start()

with socket.create_connection(("127.0.0.1", port), timeout=2) as c:
    c.sendall(b"hello\n")
    print(c.recv(1024))              # b'ECHO hello\n'
srv.close()
```

Why "read the request first"? If a server closes a socket while unread data is still waiting, Windows sends a reset (RST) and the client may lose the reply. Reading the whole request before answering avoids flaky tests.

### 2.3 `recv` is a stream, not a message

TCP delivers a **stream of bytes**. One `sendall(b"hello\n")` may arrive as `b"hel"` then `b"lo\n"`. So you loop:

```python
def recv_line(sock, max_bytes=4096):
    buf = bytearray()
    while b"\n" not in buf:
        chunk = sock.recv(1024)
        if not chunk:                # b"" means the other side closed
            break
        buf += chunk
        if len(buf) > max_bytes:     # the security line: a limit
            raise ValueError("line too long")
    return bytes(buf)
```

### 2.4 Timeouts and errors

```python
try:
    socket.create_connection(("127.0.0.1", 1), timeout=0.5)
except ConnectionRefusedError:
    print("closed (refused)")
except TimeoutError:                 # socket.timeout is the same class since Python 3.10
    print("filtered or slow (timed out)")
except OSError as e:                 # parent of both: unreachable network, etc.
    print("other error:", e)
```

On Windows a connect to a closed local port can take a couple of seconds to be refused, so a short timeout keeps a checker fast. Both cases count as "closed" in exercise 3.

### 2.5 DNS with `getaddrinfo` (localhost only here)

```python
socket.getaddrinfo("localhost", None, type=socket.SOCK_STREAM)
# [(AddressFamily.AF_INET6, ..., ('::1', 0, 0, 0)), (AddressFamily.AF_INET, ..., ('127.0.0.1', 0))]
```

One name, several answers (IPv4 and IPv6). The `resolve_lab_name` function in exercise 3 resolves only allowlisted names and then **checks every answer**. This guards against a name that "used to be local" but now points elsewhere: a changed hosts file, a poisoned resolver or DNS rebinding.

---

## 3. Ethics and the law (read this before the exercises)

- **Written permission, always.** Port scanning, banner grabbing and probing someone else's systems without permission can break computer-misuse laws in many countries (for example the UK Computer Misuse Act, the US CFAA and India's IT Act), as well as contracts and cloud provider terms. Check the law where you are and where the target is; this is not legal advice.
- **Scope is a document, not a feeling.** It lists IP ranges, host names, time windows, what is out of scope (third parties, production databases) and who to call if something breaks. If it is not in the scope document, you do not touch it.
- **Cloud is not a free-for-all.** Each provider has its own penetration-testing policy. Read it for your provider before any test, even of your own account.
- **Be polite even in scope.** Few ports, a delay between connections, timeouts, stop on errors. Your test should not become the outage.
- **Your home lab is the right place to learn.** Virtual machines on a host-only network, containers, or `127.0.0.1`.

---

## 4. Scenario: the "quick check" that became an incident

A DBA is asked: "Which of our Oracle hosts still listen on 1521 to the whole network?" A colleague offers a script that takes a CIDR from the command line and loops over every port from 1 to 65535. Someone types `10.0.0.0/8` instead of `10.20.0.0/16`. The script hits a partner's VPN range, their IDS opens a ticket against your company, and a fragile old database listener in your own estate falls over under the connection storm.

What the code in this chapter would have changed:

| Control | Where you build it |
|---|---|
| Exact allowlist of targets, refuse everything else | `validate_target` (exercise 3), `check_scope` (exercise 5) |
| Allowlist itself must be inside an approved range | `validate_allowlist` (exercise 5): only loopback in this lab; in real life the approved scope |
| Short port list, not "all ports" | `validate_ports`, `MAX_PORTS` |
| All checks done **before** the first connection | `discover` validates every target first; the tests patch `create_connection` to prove it |
| Delay and timeout | `check_ports(..., delay=0.1, timeout=0.5)` |

And from the defender's side: the [firewall analyzer lab](../../cybersecurity-track/02-networking/lab/firewall_analyzer.py) shows what that script looks like in logs (many destination ports from one source in a short window). Exercise 4 finds the same pattern in a flow log: `10.0.3.0/24` has 10 rejected flows to 10 different ports.

---

## 5. Exercises

Open each file in [`exercises/`](exercises/), fill in the TODOs, and run the tests with `$env:PYSEC_ANSWERS = "exercises"` (PowerShell) or `PYSEC_ANSWERS=exercises` (bash).

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_cidr_helpers.py`](exercises/ex01_cidr_helpers.py): `contains`, `overlaps`, `count_hosts`, `network_of`, `classify`, `is_public` | `ipaddress`, IPv4 vs IPv6, `strict=False` | `/31` has 2 usable hosts and `/32` has 1; IPv6 has no broadcast |
| [`ex02_echo_server.py`](exercises/ex02_echo_server.py): `recv_line`, `handle_client`, `echo_client` | sockets, bounded reads, timeouts, threads | The server class is given; read it first. Test with `socket.socketpair()` |
| [`ex03_port_checker.py`](exercises/ex03_port_checker.py): `validate_target`, `validate_ports`, `check_port`, `check_ports`, `resolve_lab_name` | a scope guard that runs before any socket | `isinstance(True, int)` is `True`; `"127.1"` must be refused |
| [`ex04_flow_log_by_subnet.py`](exercises/ex04_flow_log_by_subnet.py): `read_flow_log`, `parse_flow_line`, `aggregate_by_subnet`, `top_subnets` | generators, regex, `ipaddress` for grouping | `ip_network(f"{ip}/24", strict=False)` gives the subnet key |
| **Mini-project** [`ex05_service_inventory.py`](exercises/ex05_service_inventory.py) | putting it together: start 3 FAKE services, scope-check, banner-grab, report | Silent service? Send the given `HTTP_PROBE`. Validate ALL targets before connecting to ANY |

### The mini-project: a localhost-only service inventory

`start_lab_services()` (given) starts three FAKE services on `127.0.0.1`: one that greets like SSH, one like SMTP, and one HTTP server that waits for a request. You write:

1. `validate_allowlist`: every allowlist entry must be inside `127.0.0.0/8` or `::1`. `10.0.0.0/8` is refused: this is a lab tool.
2. `check_scope`: IP addresses only (names are refused), and only inside the allowlist.
3. `grab_banner`: read first; if the service is silent for `passive_wait` seconds, send a harmless `HEAD /` and return the `Server:` header.
4. `guess_service`, `discover`, `render_report`.

The refusal test patches `socket.create_connection` so that any connection attempt fails the test, then asks for `192.0.2.10`. Your tool must raise `ScopeError` without ever trying.

---

## 6. Demo output (real)

`python python-for-security-course/ch12-networking-and-sockets/demo.py` (port numbers change on every run):

```text
== 1. CIDR helpers
  10.0.1.15 in 10.0.0.0/16 ? True
  10.0.0.0/16 overlaps 10.0.128.0/17 ? True
  usable hosts in /26: 62
  127.0.0.1        loopback
  10.1.2.3         private
  172.31.255.254   private
  172.32.0.1       public
  192.0.2.5        documentation
  100.64.1.1       cgnat
== 2. Echo server on loopback
  reply: ECHO hello
== 3. Scoped port checker
  localhost resolves to: ['127.0.0.1', '::1']
  states: ['open', 'closed']
  ScopeError: refused: '192.0.2.10' is not an allowed lab target (only 127.0.0.1 / localhost)
  ScopeError: refused: '127.1' is not an allowed lab target (only 127.0.0.1 / localhost)
  ScopeError: refused: 'example.com' is not an allowed lab target (only 127.0.0.1 / localhost)
== 4. Flow log by source /24
  10.0.1.0/24    flows= 9 bytes= 14920 rejected= 0 distinct_ports=2
  10.0.2.0/24    flows= 3 bytes=564000 rejected= 0 distinct_ports=2
  10.0.3.0/24    flows=12 bytes=  2000 rejected=10 distinct_ports=11
  192.0.2.0/24   flows= 3 bytes=   300 rejected= 2 distinct_ports=3
  top by rejected: [('10.0.3.0/24', 10)]
== 5. Mini-project: service inventory (ports vary per run)
  HOST        PORT  STATE  SERVICE  BANNER
  127.0.0.1  57124  open   ssh      SSH-2.0-FakeSSH_1.0 lab
  127.0.0.1  57125  open   smtp     220 mail.example.com ESMTP FakeMail ready
  127.0.0.1  57126  open   http     Server: FakeHTTP/0.1
  127.0.0.1  57127  closed -        
  3 open, 1 closed, 4 checked
  ScopeError: refused 203.0.113.7: outside the allowlist ['127.0.0.0/8']
```

(Your machine may list `::1` and `127.0.0.1` in a different set, depending on its hosts file.)

---

## 7. Run the real tool: nmap and scapy

> Hedged: flags and APIs change between versions. Verify with the docs for your version. **Never** point these at systems you do not own or have written permission to test.

Your scripts teach the idea; real engagements use real tools.

```bash
# nmap: service/version detection on your OWN machine, a few ports only
nmap -sV -p 22,80,443,1521 127.0.0.1

# a host-only lab VM you own, polite timing
nmap -sT -T2 --top-ports 20 192.168.56.10
```

```python
# scapy (pip install scapy; raw packets usually need admin/root rights)
from scapy.all import IP, TCP, sr1
reply = sr1(IP(dst="127.0.0.1")/TCP(dport=22, flags="S"), timeout=1, verbose=0)
```

What the real tools add: SYN ("half-open") scans, UDP, OS fingerprinting, service probes for hundreds of protocols, rate control and output formats (`-oX`) that you can parse with Python ([chapter 5](../ch05-files-json-and-csv/README.md) skills). Wireshark and tshark show you the packets your sockets send: see [packet analysis](../../cybersecurity-track/02-networking/09-packet-analysis-wireshark-tshark.md).

---

## 8. Now go read and modify these labs

| Lab | What to look for | Try this change |
|---|---|---|
| [Subnet trainer](../../cybersecurity-track/02-networking/lab/subnet_trainer.py) | `ipaddress` as the source of truth for quiz answers | Add a question kind "do these two subnets overlap?" using your `overlaps` |
| [Firewall analyzer](../../cybersecurity-track/02-networking/lab/firewall_analyzer.py) and [DNS analyzer](../../cybersecurity-track/02-networking/lab/dns_analyzer.py) | Regex parsing, port-scan windows, DNS tunnelling signals | Aggregate its events by source /24 with your exercise 4 code |
| [Pentest scope and scan](../../cybersecurity-track/09-pentesting-fundamentals/lab/scope_and_scan.py) | `ScopeGuard` with in-scope, out-of-scope and a test window | Make your exercise 5 `discover` call a `ScopeGuard`-style time-window check too |
| [Red-team agent rules of engagement](../../cybersecurity-track/16-ai-assisted-security-testing/lab/rt_agent_roe.py) | Scope, rate limit, kill switch for an AI agent | Compare its decision order with your `discover` |

Theory to go with it: [ports and protocols](../../cybersecurity-track/02-networking/03-ports-and-protocols.md), [DNS, DHCP, HTTP, TLS](../../cybersecurity-track/02-networking/04-dns-dhcp-http-tls.md), [firewalls, NAT, VPN, proxies](../../cybersecurity-track/02-networking/06-firewalls-nat-vpn-proxies-ids-ips.md), [cloud networking](../../cybersecurity-track/02-networking/08-cloud-networking.md).

---

## 9. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| No timeout on a socket | The script hangs forever on one silent host | `create_connection(..., timeout=...)`, `settimeout(...)` |
| Treating one `recv()` as one message | Half a line today, two lines tomorrow, flaky parser | Loop until the delimiter (`recv_line`) |
| Reading without a size limit | One client sends 2 GB and your tool dies | `max_bytes`, refuse longer input |
| Binding a lab server to `0.0.0.0` | Anyone on the café Wi-Fi can reach it | `127.0.0.1` only |
| Mixing `str` and `bytes` | `TypeError: a bytes-like object is required` | `.encode("utf-8")` to send, `.decode(...)` after receive |
| "Cleaning" a target into scope (`127.1` → `127.0.0.1`) | Parsers disagree; a filter is bypassed | Compare exact strings against an allowlist, then normalise |
| Checking scope inside the loop, after the first connection | Half the run happens before the refusal | Validate **all** targets first, then connect |
| Trusting a name because it was local yesterday | DNS or the hosts file changed | Resolve, then check every answer (`resolve_lab_name`) |
| `ip_network("10.0.1.15/24")` | `ValueError: has host bits set` | `strict=False` when you mean "the network this IP is in" |
| Replying "ERR" and closing while the client's input is still unread | On Windows the close sends a reset and the client never sees `ERR` (a flaky test) | `shutdown(SHUT_WR)`, then a bounded `drain()` before closing (given in exercise 2) |

---

## 10. Interview questions

<details><summary><b>Q1. What is the difference between TCP and UDP, and how does it affect a port check?</b></summary>

TCP is connection-oriented: a three-way handshake (SYN, SYN-ACK, ACK) means a completed `connect` proves something is listening. UDP has no handshake, so "no answer" may mean open, filtered or closed; you need an application-level probe or an ICMP "port unreachable" reply to decide. That is why UDP scans are slower and less certain.
</details>

<details><summary><b>Q2. Open, closed, filtered: what does each look like from a client?</b></summary>

Open: the connection completes. Closed: the host replies with a reset, so you get "connection refused" quickly. Filtered: a firewall drops the packets, so you see a timeout. Some firewalls send resets or ICMP errors instead of dropping, which makes "filtered" look like "closed". A short timeout plus a clear label ("closed or filtered") is honest.
</details>

<details><summary><b>Q3. Why must a TCP reader loop on `recv`?</b></summary>

TCP is a byte stream with no message boundaries. One send can arrive in several pieces and several sends can arrive in one. The application protocol must define framing (a newline, a length prefix, a blank line in HTTP), and the reader loops until it has a full frame, with a size limit so a peer cannot exhaust memory.
</details>

<details><summary><b>Q4. How would you build a scanner that cannot be pointed at the wrong network?</b></summary>

Put the scope check in code, before any packet: an explicit allowlist of CIDRs from the signed scope, an explicit denylist for out-of-scope ranges that wins over the allowlist, exact parsing (refuse ambiguous forms like `127.1` or names that resolve elsewhere), limits on ports and rate, a time window, logging of every decision, and tests that prove the refusal happens with no connection attempted.
</details>

<details><summary><b>Q5. A SOC alert says "one internal host connected to 40 ports on the DB server in 30 seconds". How do you investigate?</b></summary>

Confirm it in the firewall or flow logs (source, destination, ports, accept/reject). Check whether the source is a known scanner (vulnerability management, a monitoring tool) with an approved change or schedule. If not: who is logged on to the host, what process opened the connections (EDR), and is anything else happening (new admin accounts, unusual DNS). Contain the host if it looks like lateral-movement reconnaissance. Then tune: allowlist the approved scanner by IP **and** schedule, not by IP alone.
</details>

<details><summary><b>Q6. What is DNS rebinding and why does it matter for a "localhost only" tool?</b></summary>

An attacker controls a name and makes it resolve first to their own address and later to an internal one (or the reverse), so a check done on the name at one moment does not hold at the next. Defend by resolving once, checking every returned address against the allowed ranges, connecting to that checked IP (not the name again), and refusing names entirely where you can.
</details>

<details><summary><b>Q7. Why is 169.254.169.254 interesting to a cloud security engineer?</b></summary>

It is a link-local address that many clouds use for the instance metadata service, which can hand out temporary credentials. Server-side request forgery (SSRF) bugs often target it. Your `classify` labels it "link-local"; an outbound-request guard in an application or an AI agent tool should block it unless it is the platform agent itself. Use the provider's hardened metadata options (for example session tokens) and verify the details in your provider's docs.
</details>

---

## 11. Checklist

- [ ] All ch12 tests pass against my own `exercises/` files.
- [ ] I can compute network, broadcast and host count for a /26 in my head and confirm it with `ipaddress`.
- [ ] I can explain why `recv` needs a loop and a limit.
- [ ] My port checker refuses `192.0.2.10`, `127.1`, `example.com` and 11 ports, before opening any socket.
- [ ] I ran `demo.py` and read every line of the mini-project output.
- [ ] I can say the sentence: "Only test systems you own or have written permission to test", and I know where my scope document is.

## References

- Python docs, `ipaddress` and its HOWTO: https://docs.python.org/3/library/ipaddress.html · https://docs.python.org/3/howto/ipaddress.html
- Python docs, `socket` and the Socket Programming HOWTO: https://docs.python.org/3/library/socket.html · https://docs.python.org/3/howto/sockets.html
- RFC 1918 (private IPv4), RFC 5737 (IPv4 documentation ranges), RFC 3021 (/31 links), RFC 6598 (100.64.0.0/10)
- Nmap reference guide (verify for your version): https://nmap.org/book/man.html
- Scapy docs (verify for your version): https://scapy.readthedocs.io/
- OWASP Web Security Testing Guide, information gathering: https://owasp.org/www-project-web-security-testing-guide/

---

← [Chapter 11: Web requests and APIs](../ch11-web-requests-and-apis/README.md) · [Course home](../README.md) · [Chapter 13: OS automation and subprocess](../ch13-os-automation-and-subprocess/README.md) →
