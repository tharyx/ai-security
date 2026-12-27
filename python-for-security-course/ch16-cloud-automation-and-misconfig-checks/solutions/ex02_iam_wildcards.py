"""Chapter 16, exercise 2 (SOLUTION): parse IAM policy JSON and find dangerous wildcards.

IAM policy quirks you must handle:
  - "Statement" can be ONE dict or a LIST of dicts.
  - "Action", "NotAction", "Resource" can be a string or a list.
  - Actions are case-insensitive ("S3:GetObject" == "s3:getobject"); ARNs are case-sensitive.
  - Wildcards are * (any characters) and ? (one character). Nothing else is special.
  - An explicit Deny always wins over an Allow.

The full version with privilege-escalation rules lives in the cloud-security lab:
cybersecurity-track/10-cloud-security/lab/iam_analyzer.py

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex02
"""

import json
import re
from dataclasses import dataclass

READ_PREFIXES = ("get", "list", "describe", "head")


@dataclass
class PolicyFinding:
    policy: str
    sid: str
    code: str       # ADMIN_EQUIVALENT | WILDCARD_ACTION | WILDCARD_RESOURCE | NOT_ACTION_ALLOW | PUBLIC_PRINCIPAL
    severity: str
    detail: str


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statements(policy) -> list[dict]:
    """Return the statements as a list of dicts with Action/NotAction/Resource as lists.

    Accepts a dict or a JSON string (S3 get_bucket_policy returns a string).
    """
    if isinstance(policy, str):
        policy = json.loads(policy)
    out = []
    for i, st in enumerate(_as_list(policy.get("Statement"))):
        norm = dict(st)
        norm.setdefault("Sid", f"#{i}")
        for key in ("Action", "NotAction", "Resource", "NotResource"):
            if key in norm:
                norm[key] = _as_list(norm[key])
        out.append(norm)
    return out


def wildcard_match(pattern: str, value: str, case_sensitive: bool = True) -> bool:
    """IAM-style match: * is any run of characters, ? is one character, everything else literal."""
    regex = "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return re.match(regex, value, 0 if case_sensitive else re.IGNORECASE) is not None


def action_matches(pattern: str, action: str) -> bool:
    return wildcard_match(pattern, action, case_sensitive=False)


def _is_public_principal(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return "*" in _as_list(principal.get("AWS"))
    return False


def _is_write(action: str) -> bool:
    verb = action.split(":", 1)[-1].lower()
    return not verb.startswith(READ_PREFIXES)


def analyse_policy(policy, name: str = "policy") -> list[PolicyFinding]:
    """Findings for Allow statements only (Deny statements reduce risk)."""
    findings = []
    for st in statements(policy):
        if st.get("Effect") != "Allow":
            continue
        sid = st["Sid"]
        actions = st.get("Action", [])
        resources = st.get("Resource", [])
        if "NotAction" in st:
            findings.append(PolicyFinding(name, sid, "NOT_ACTION_ALLOW", "high",
                                          f"Allow with NotAction {st['NotAction']}: allows everything else"))
        if "*" in actions and "*" in resources:
            findings.append(PolicyFinding(name, sid, "ADMIN_EQUIVALENT", "critical", 'Allow "*" on "*": full admin'))
        else:
            wild = [a for a in actions if a == "*" or a.endswith(":*")]
            if wild:
                findings.append(PolicyFinding(name, sid, "WILDCARD_ACTION", "high", f"service-wide actions {wild}"))
            writes = [a for a in actions if _is_write(a)]
            if "*" in resources and writes:
                findings.append(PolicyFinding(name, sid, "WILDCARD_RESOURCE", "high",
                                              f'write-capable actions {writes} on Resource "*"'))
        if "Principal" in st and _is_public_principal(st["Principal"]) and not st.get("Condition"):
            findings.append(PolicyFinding(name, sid, "PUBLIC_PRINCIPAL", "critical",
                                          'Principal "*" with no Condition: anyone can use this'))
    return findings


def is_allowed(policy, action: str, resource: str) -> bool:
    """Simplified evaluation of ONE policy: explicit Deny wins, then any Allow, else implicit deny.

    Conditions are ignored (a statement with a Condition is treated as matching), so this
    over-reports access: fine for a risk scanner, wrong for an authorisation decision.
    """
    def matches(st) -> bool:
        if "Action" in st:
            ok_action = any(action_matches(p, action) for p in st["Action"])
        else:
            ok_action = not any(action_matches(p, action) for p in st.get("NotAction", []))
        if "Resource" in st:
            ok_res = any(wildcard_match(p, resource) for p in st["Resource"])
        else:
            ok_res = not any(wildcard_match(p, resource) for p in st.get("NotResource", []))
        return ok_action and ok_res

    sts = statements(policy)
    if any(st.get("Effect") == "Deny" and matches(st) for st in sts):
        return False
    return any(st.get("Effect") == "Allow" and matches(st) for st in sts)


if __name__ == "__main__":
    ci = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": ["s3:*", "iam:PassRole"], "Resource": "*"}}
    for f in analyse_policy(ci, "FakeCiDeploy"):
        print(f)
    print("delete any bucket?", is_allowed(ci, "s3:DeleteBucket", "arn:aws:s3:::fake-prod-app-logs"))
