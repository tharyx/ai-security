"""Chapter 16, exercise 3: find security-group rules that expose sensitive ports.

Input: security groups in the boto3 describe_security_groups shape:
    {"GroupId": "sg-...", "GroupName": "...", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}
IpProtocol "-1" means ALL protocols and ALL ports (FromPort/ToPort are absent).
A port RANGE such as 3380-3390 contains 3389: check ranges, not just FromPort.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex03
"""

import ipaddress
from dataclasses import dataclass

SENSITIVE_PORTS = {
    22: "SSH", 3389: "RDP", 23: "Telnet", 445: "SMB", 5985: "WinRM", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB",
    8888: "Jupyter", 6443: "Kubernetes API",
}
# RFC 1918 and IPv6 unique-local ranges. Do NOT use ipaddress' .is_private here: it is also True
# for documentation ranges such as 203.0.113.0/24, which are public addresses in our fake data.
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


@dataclass
class SgFinding:
    group_id: str
    group_name: str
    port: str        # "22" or "all"
    service: str     # "SSH", or "all ports"
    source: str      # the CIDR
    exposure: str    # internet | broad
    severity: str


def classify_cidr(cidr: str) -> str:
    """'internet' for /0, 'private' inside PRIVATE_NETS, 'broad' for a public v4 range bigger
    than /16 (prefix < 16) or v6 bigger than /48, else 'narrow'.
    Hint: ipaddress.ip_network(cidr, strict=False) has .prefixlen, .version and .subnet_of(other)
    (subnet_of needs both networks to be the same IP version)."""
    raise NotImplementedError("TODO ex03: classify_cidr")


def rule_ports(perm: dict) -> tuple[int, int]:
    """(from, to) inclusive. IpProtocol "-1" (or a missing FromPort) means (0, 65535)."""
    raise NotImplementedError("TODO ex03: rule_ports")


def sources(perm: dict) -> list[str]:
    """All v4 CIDRs (IpRanges[].CidrIp) then v6 CIDRs (Ipv6Ranges[].CidrIpv6). Missing lists are empty."""
    raise NotImplementedError("TODO ex03: sources")


def exposed_rules(group: dict, sensitive_ports: dict = SENSITIVE_PORTS) -> list[SgFinding]:
    """Findings for one group.

    - All ports (0-65535) open to an internet/broad source: ONE finding, port "all", service "all ports".
    - Otherwise one finding per sensitive port inside the range (in port order), per internet/broad source.
    - Severity: internet -> critical, broad -> high. Private/narrow sources are not reported.
    """
    raise NotImplementedError("TODO ex03: exposed_rules")


def scan_groups(groups: list[dict]) -> list[SgFinding]:
    """exposed_rules for every group, critical first, then by group id and port."""
    raise NotImplementedError("TODO ex03: scan_groups")


if __name__ == "__main__":
    demo = [{"GroupId": "sg-0fake", "GroupName": "rdp-range", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 3380, "ToPort": 3390, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]
    for f in scan_groups(demo):
        print(f)
