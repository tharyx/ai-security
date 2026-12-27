"""Chapter 16, exercise 2: parse IAM policy JSON and find dangerous wildcards.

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
    """GIVEN: None -> [], a list stays a list, anything else -> [value]."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statements(policy) -> list[dict]:
    """Return the statements as a list of NEW dicts with Action/NotAction/Resource/NotResource as lists.

    Accepts a dict or a JSON string (S3 get_bucket_policy returns a string).
    A statement with no Sid gets Sid "#<index>".
    """
    raise NotImplementedError("TODO ex02: statements")


def wildcard_match(pattern: str, value: str, case_sensitive: bool = True) -> bool:
    """IAM-style match: * is any run of characters, ? is one character, everything else literal."""
    # TODO: regex = "^" + re.escape(pattern) with \* -> .* and \? -> . + "$"   (re.IGNORECASE if not case_sensitive)
    raise NotImplementedError("TODO ex02: wildcard_match")


def action_matches(pattern: str, action: str) -> bool:
    """GIVEN: actions are case-insensitive."""
    return wildcard_match(pattern, action, case_sensitive=False)


def analyse_policy(policy, name: str = "policy") -> list[PolicyFinding]:
    """Findings for Allow statements only, in this order per statement:

    NOT_ACTION_ALLOW   (high)      the statement uses NotAction
    ADMIN_EQUIVALENT   (critical)  Action "*" and Resource "*"  (then skip the next two checks)
    WILDCARD_ACTION    (high)      an action that is "*" or ends with ":*"
    WILDCARD_RESOURCE  (high)      Resource "*" with at least one write-capable action
                                   (write = the verb after ":" does not start with READ_PREFIXES)
    PUBLIC_PRINCIPAL   (critical)  Principal "*" or {"AWS": "*"} (or a list containing "*") with no Condition
    """
    raise NotImplementedError("TODO ex02: analyse_policy")


def is_allowed(policy, action: str, resource: str) -> bool:
    """Simplified evaluation of ONE policy: explicit Deny wins, then any Allow, else implicit deny.

    A statement matches when its Action (or NOT its NotAction) matches the action AND its
    Resource (or NOT its NotResource) matches the resource. Ignore Conditions.
    """
    raise NotImplementedError("TODO ex02: is_allowed")


if __name__ == "__main__":
    ci = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": ["s3:*", "iam:PassRole"], "Resource": "*"}}
    for f in analyse_policy(ci, "FakeCiDeploy"):
        print(f)
    print("delete any bucket?", is_allowed(ci, "s3:DeleteBucket", "arn:aws:s3:::fake-prod-app-logs"))
