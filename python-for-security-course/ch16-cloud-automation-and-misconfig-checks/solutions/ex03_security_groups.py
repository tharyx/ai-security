"""Chapter 16, exercise 3 (SOLUTION): find security-group rules that expose sensitive ports.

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
    service: str
    source: str      # the CIDR
    exposure: str    # internet | broad
    severity: str


def classify_cidr(cidr: str) -> str:
    """'internet' for /0, 'private' inside PRIVATE_NETS, 'broad' for a public v4 range bigger
    than /16 (or v6 bigger than /48), else 'narrow'."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.prefixlen == 0:
        return "internet"
    if any(net.version == p.version and net.subnet_of(p) for p in PRIVATE_NETS):
        return "private"
    limit = 16 if net.version == 4 else 48
    return "broad" if net.prefixlen < limit else "narrow"


def rule_ports(perm: dict) -> tuple[int, int]:
    """(from, to) inclusive. IpProtocol "-1" (or a missing port) means (0, 65535)."""
    if str(perm.get("IpProtocol")) == "-1" or "FromPort" not in perm:
        return (0, 65535)
    return (int(perm["FromPort"]), int(perm["ToPort"]))


def sources(perm: dict) -> list[str]:
    """All v4 and v6 CIDRs in a permission, in order."""
    return ([r["CidrIp"] for r in perm.get("IpRanges", [])]
            + [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])])


def exposed_rules(group: dict, sensitive_ports: dict = SENSITIVE_PORTS) -> list[SgFinding]:
    """Findings for one group.

    - All ports (0-65535) open to an internet/broad source: ONE finding, port "all".
    - Otherwise one finding per sensitive port inside the range, per internet/broad source.
    - Severity: internet -> critical, broad -> high. Private/narrow sources are not reported.
    """
    out = []
    gid, name = group["GroupId"], group.get("GroupName", "")
    for perm in group.get("IpPermissions", []):
        low, high = rule_ports(perm)
        for cidr in sources(perm):
            exposure = classify_cidr(cidr)
            if exposure not in ("internet", "broad"):
                continue
            severity = "critical" if exposure == "internet" else "high"
            if (low, high) == (0, 65535):
                out.append(SgFinding(gid, name, "all", "all ports", cidr, exposure, severity))
                continue
            for port in sorted(sensitive_ports):
                if low <= port <= high:
                    out.append(SgFinding(gid, name, str(port), sensitive_ports[port], cidr, exposure, severity))
    return out


def scan_groups(groups: list[dict]) -> list[SgFinding]:
    """exposed_rules for every group, critical first, then by group id and port."""
    found = [f for g in groups for f in exposed_rules(g)]
    rank = {"critical": 0, "high": 1}
    return sorted(found, key=lambda f: (rank[f.severity], f.group_id, f.port))


if __name__ == "__main__":
    demo = [{"GroupId": "sg-0fake", "GroupName": "rdp-range", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 3380, "ToPort": 3390, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]
    for f in scan_groups(demo):
        print(f)
