"""GIVEN helper for chapter 16: small FAKE clients that mimic a few boto3 methods.

They return the same response SHAPES as boto3 (dicts with the same keys, datetimes for
dates, errors with .response["Error"]["Code"]) so code you test here works the same way
against the real SDK. They never touch the network. Data comes from data/inventory.json.

    import fake_cloud
    sessions = fake_cloud.sessions_from_inventory(fake_cloud.load_inventory())
    s3 = sessions["111122223333"].client("s3")
    s3.list_buckets()["Buckets"]

Shapes follow the boto3 docs at the time of writing; verify with the docs for your version.
Only the methods and fields the chapter needs are implemented.
"""

import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
INVENTORY = HERE / "data" / "inventory.json"


class FakeClientError(Exception):
    """Mimics botocore.exceptions.ClientError: read err.response["Error"]["Code"]."""

    def __init__(self, code: str, operation: str, message: str = ""):
        self.response = {"Error": {"Code": code, "Message": message or code}}
        self.operation_name = operation
        super().__init__(f"An error occurred ({code}) when calling the {operation} operation: {message or code}")


def _dt(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


class FakePaginator:
    """Mimics a boto3 paginator: paginate(**kwargs) yields one response dict per page."""

    def __init__(self, method, request_token: str, response_token: str):
        self._method, self._req, self._resp = method, request_token, response_token

    def paginate(self, **kwargs):
        token = None
        while True:
            call_kwargs = dict(kwargs)
            if token:
                call_kwargs[self._req] = token
            page = self._method(**call_kwargs)
            yield page
            token = page.get(self._resp)
            if not token or page.get("IsTruncated") is False:
                return


class _FakeClient:
    """Shared plumbing: call log, paging and paginators."""

    PAGINATORS: dict = {}   # operation name -> (request token, response token)

    def __init__(self, page_size: int = 2):
        self.page_size = page_size
        self.calls: list[tuple[str, dict]] = []   # every call, so tests can prove "no writes"

    def _log(self, op: str, **kwargs):
        self.calls.append((op, kwargs))

    def _page(self, items: list, token: str | None, size: int | None):
        start = int(token) if token else 0
        size = size or self.page_size
        chunk = items[start:start + size]
        nxt = str(start + size) if start + size < len(items) else None
        return chunk, nxt

    def get_paginator(self, operation_name: str) -> FakePaginator:
        if operation_name not in self.PAGINATORS:
            raise ValueError(f"no paginator for {operation_name}")
        req, resp = self.PAGINATORS[operation_name]
        return FakePaginator(getattr(self, operation_name), req, resp)


class FakeS3Client(_FakeClient):
    PAGINATORS = {"list_objects_v2": ("ContinuationToken", "NextContinuationToken")}

    def __init__(self, buckets: list[dict], page_size: int = 2):
        super().__init__(page_size)
        self._buckets = {b["Name"]: b for b in buckets}

    def _bucket(self, op: str, name: str) -> dict:
        self._log(op, Bucket=name)
        if name not in self._buckets:
            raise FakeClientError("NoSuchBucket", op)
        b = self._buckets[name]
        if op in b.get("Denied", []):
            raise FakeClientError("AccessDenied", op, "Access Denied")
        return b

    def list_buckets(self, **_):
        self._log("list_buckets")
        return {"Buckets": [{"Name": n, "CreationDate": _dt(b["CreationDate"])} for n, b in self._buckets.items()],
                "Owner": {"ID": "fake-owner-id"}}

    def list_objects_v2(self, Bucket: str, MaxKeys: int | None = None, ContinuationToken: str | None = None, **_):
        b = self._bucket("list_objects_v2", Bucket)
        keys, nxt = self._page(b.get("Objects", []), ContinuationToken, MaxKeys)
        page = {"Name": Bucket, "KeyCount": len(keys), "IsTruncated": nxt is not None,
                "Contents": [{"Key": k, "Size": 100} for k in keys]}
        if nxt:
            page["NextContinuationToken"] = nxt
        return page

    def get_bucket_acl(self, Bucket: str):
        b = self._bucket("get_bucket_acl", Bucket)
        return {"Owner": {"ID": "fake-owner-id"}, "Grants": copy.deepcopy(b.get("Grants", []))}

    def get_bucket_policy(self, Bucket: str):
        b = self._bucket("get_bucket_policy", Bucket)
        if not b.get("Policy"):
            raise FakeClientError("NoSuchBucketPolicy", "GetBucketPolicy", "The bucket policy does not exist")
        return {"Policy": json.dumps(b["Policy"])}   # boto3 returns the policy as a JSON STRING

    def get_public_access_block(self, Bucket: str):
        b = self._bucket("get_public_access_block", Bucket)
        if b.get("PublicAccessBlock") is None:
            raise FakeClientError("NoSuchPublicAccessBlockConfiguration", "GetPublicAccessBlock")
        return {"PublicAccessBlockConfiguration": dict(b["PublicAccessBlock"])}

    def get_bucket_encryption(self, Bucket: str):
        b = self._bucket("get_bucket_encryption", Bucket)
        if not b.get("SSEAlgorithm"):
            raise FakeClientError("ServerSideEncryptionConfigurationNotFoundError", "GetBucketEncryption")
        return {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": b["SSEAlgorithm"]}}]}}

    def get_bucket_logging(self, Bucket: str):
        b = self._bucket("get_bucket_logging", Bucket)
        if b.get("LoggingTarget"):
            return {"LoggingEnabled": {"TargetBucket": b["LoggingTarget"], "TargetPrefix": Bucket + "/"}}
        return {}

    def get_bucket_tagging(self, Bucket: str):
        b = self._bucket("get_bucket_tagging", Bucket)
        if not b.get("Tags"):
            raise FakeClientError("NoSuchTagSet", "GetBucketTagging")
        return {"TagSet": [{"Key": k, "Value": v} for k, v in b["Tags"].items()]}


class FakeEC2Client(_FakeClient):
    PAGINATORS = {"describe_security_groups": ("NextToken", "NextToken")}

    def __init__(self, groups: list[dict], page_size: int = 2):
        super().__init__(page_size)
        self._groups = groups

    def describe_security_groups(self, NextToken: str | None = None, MaxResults: int | None = None, **_):
        self._log("describe_security_groups", NextToken=NextToken)
        chunk, nxt = self._page(self._groups, NextToken, MaxResults)
        page = {"SecurityGroups": copy.deepcopy(chunk)}
        if nxt:
            page["NextToken"] = nxt
        return page


class FakeIAMClient(_FakeClient):
    PAGINATORS = {"list_users": ("Marker", "Marker"), "list_policies": ("Marker", "Marker")}

    def __init__(self, iam: dict, account_id: str, page_size: int = 2):
        super().__init__(page_size)
        self._iam, self._account = iam, account_id

    @staticmethod
    def fake_key_id(user: str, n: int) -> str:
        """A FAKE access key ID, built at runtime (never stored as a literal)."""
        return "AKIA" + "FAKE" + hashlib.sha256(f"{user}:{n}".encode()).hexdigest()[:12].upper()

    def get_account_summary(self):
        self._log("get_account_summary")
        return {"SummaryMap": dict(self._iam.get("AccountSummary", {}))}

    def list_users(self, Marker: str | None = None, MaxItems: int | None = None, **_):
        self._log("list_users", Marker=Marker)
        chunk, nxt = self._page(self._iam.get("Users", []), Marker, MaxItems)
        page = {"Users": [{"UserName": u["UserName"], "CreateDate": _dt(u["CreateDate"]),
                           "Arn": f"arn:aws:iam::{self._account}:user/{u['UserName']}"} for u in chunk],
                "IsTruncated": nxt is not None}
        if nxt:
            page["Marker"] = nxt
        return page

    def _user(self, op: str, name: str) -> dict:
        self._log(op, UserName=name)
        for u in self._iam.get("Users", []):
            if u["UserName"] == name:
                return u
        raise FakeClientError("NoSuchEntity", op)

    def list_access_keys(self, UserName: str):
        u = self._user("list_access_keys", UserName)
        return {"AccessKeyMetadata": [
            {"UserName": UserName, "AccessKeyId": self.fake_key_id(UserName, i), "Status": k["Status"],
             "CreateDate": _dt(k["CreateDate"])} for i, k in enumerate(u.get("AccessKeys", []))]}

    def list_mfa_devices(self, UserName: str):
        u = self._user("list_mfa_devices", UserName)
        return {"MFADevices": [{"UserName": UserName, "SerialNumber": f"arn:aws:iam::{self._account}:mfa/{UserName}"}]
                if u.get("MFA") else []}

    def get_login_profile(self, UserName: str):
        u = self._user("get_login_profile", UserName)
        if not u.get("ConsoleAccess"):
            raise FakeClientError("NoSuchEntity", "GetLoginProfile", "Login Profile cannot be found")
        return {"LoginProfile": {"UserName": UserName, "CreateDate": _dt(u["CreateDate"])}}

    def list_policies(self, Scope: str = "All", Marker: str | None = None, MaxItems: int | None = None, **_):
        self._log("list_policies", Scope=Scope, Marker=Marker)
        names = sorted(self._iam.get("Policies", {}))
        chunk, nxt = self._page(names, Marker, MaxItems)
        page = {"Policies": [{"PolicyName": n, "Arn": f"arn:aws:iam::{self._account}:policy/{n}",
                              "DefaultVersionId": "v1"} for n in chunk], "IsTruncated": nxt is not None}
        if nxt:
            page["Marker"] = nxt
        return page

    def get_policy_version(self, PolicyArn: str, VersionId: str):
        self._log("get_policy_version", PolicyArn=PolicyArn, VersionId=VersionId)
        name = PolicyArn.rsplit("/", 1)[-1]
        if name not in self._iam.get("Policies", {}):
            raise FakeClientError("NoSuchEntity", "GetPolicyVersion")
        # boto3 returns Document already decoded into a dict
        return {"PolicyVersion": {"Document": copy.deepcopy(self._iam["Policies"][name]), "VersionId": VersionId,
                                  "IsDefaultVersion": True}}


class FakeCloudTrailClient(_FakeClient):
    def __init__(self, trails: list[dict], account_id: str):
        super().__init__()
        self._trails, self._account = trails, account_id

    def describe_trails(self, **_):
        self._log("describe_trails")
        return {"trailList": [{"Name": t["Name"], "IsMultiRegionTrail": t.get("IsMultiRegionTrail", False),
                               "TrailARN": f"arn:aws:cloudtrail:eu-west-1:{self._account}:trail/{t['Name']}"}
                              for t in self._trails]}

    def get_trail_status(self, Name: str):
        self._log("get_trail_status", Name=Name)
        for t in self._trails:
            if Name in (t["Name"], f"arn:aws:cloudtrail:eu-west-1:{self._account}:trail/{t['Name']}"):
                return {"IsLogging": bool(t.get("IsLogging"))}
        raise FakeClientError("TrailNotFoundException", "GetTrailStatus")


class FakeSession:
    """Mimics boto3.Session for ONE account: session.client("s3") etc. Clients are cached."""

    def __init__(self, account: dict, page_size: int = 2):
        self.account_id = account["account_id"]
        self.account_name = account["name"]
        self.environment = account["environment"]
        self._account, self._page_size, self._clients = account, page_size, {}

    def client(self, service: str, region_name: str | None = None):
        if service not in self._clients:
            a, ps = self._account, self._page_size
            factories = {
                "s3": lambda: FakeS3Client(a.get("s3", []), ps),
                "ec2": lambda: FakeEC2Client(a.get("security_groups", []), ps),
                "iam": lambda: FakeIAMClient(a.get("iam", {}), self.account_id, ps),
                "cloudtrail": lambda: FakeCloudTrailClient(a.get("cloudtrail", []), self.account_id),
            }
            if service not in factories:
                raise ValueError(f"fake service not implemented: {service}")
            self._clients[service] = factories[service]()
        return self._clients[service]

    def all_calls(self) -> list[tuple[str, str, dict]]:
        return [(svc, op, kw) for svc, c in self._clients.items() for op, kw in c.calls]


def flaky(fn, failures: int, code: str = "ThrottlingException"):
    """Wrap fn so the first `failures` calls raise FakeClientError(code). Has a .attempts counter."""
    def wrapper(*args, **kwargs):
        wrapper.attempts += 1
        if wrapper.attempts <= failures:
            raise FakeClientError(code, getattr(fn, "__name__", "Call"), "Rate exceeded")
        return fn(*args, **kwargs)
    wrapper.attempts = 0
    return wrapper


def load_inventory(path: str | Path = INVENTORY) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sessions_from_inventory(inventory: dict, page_size: int = 2) -> dict[str, FakeSession]:
    return {a["account_id"]: FakeSession(a, page_size) for a in inventory["accounts"]}
