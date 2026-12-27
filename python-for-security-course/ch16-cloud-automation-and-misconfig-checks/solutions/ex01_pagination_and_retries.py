"""Chapter 16, exercise 1 (SOLUTION): pagination and retries, the two things every cloud script needs.

Cloud APIs return results in PAGES. If you read only the first page, your "complete"
inventory silently misses resources, and an attacker's resource can hide on page 2.
APIs also THROTTLE: under load they answer "slow down", and a good script waits and retries.

The functions take any client with boto3-shaped responses (the fakes in fake_cloud.py,
or real boto3 clients). Errors are read duck-typed: err.response["Error"]["Code"].

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex01
"""

import time

THROTTLE_CODES = {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException",
                  "SlowDown", "RequestThrottled"}


def error_code(err: Exception) -> str | None:
    """GIVEN: the AWS error code of a ClientError-like exception, or None."""
    response = getattr(err, "response", None)
    if isinstance(response, dict):
        return response.get("Error", {}).get("Code")
    return None


def iterate_pages(call, request_token: str, response_token: str, **kwargs):
    """Yield every page from call(**kwargs), passing the token back until there is none.

    Works for EC2 style (NextToken / NextToken), IAM style (Marker / Marker + IsTruncated)
    and S3 list_objects_v2 (ContinuationToken / NextContinuationToken).
    Stops when the page has no token or says IsTruncated: False. Guards against a
    token that never changes (a buggy API must not loop forever).
    """
    token = None
    seen = set()
    while True:
        args = dict(kwargs)
        if token:
            args[request_token] = token
        page = call(**args)
        yield page
        token = page.get(response_token)
        if not token or page.get("IsTruncated") is False:
            return
        if token in seen:
            raise RuntimeError(f"pagination token repeated: {token!r}")
        seen.add(token)


def all_items(call, result_key: str, request_token: str, response_token: str, **kwargs) -> list:
    """Collect page[result_key] from every page into one list."""
    out = []
    for page in iterate_pages(call, request_token, response_token, **kwargs):
        out.extend(page.get(result_key, []))
    return out


def list_all_users(iam) -> list[str]:
    """Every IAM user name, using the client's own paginator (iam.get_paginator("list_users"))."""
    names = []
    for page in iam.get_paginator("list_users").paginate():
        names.extend(u["UserName"] for u in page["Users"])
    return names


def list_all_keys(s3, bucket: str) -> list[str]:
    """Every object key in a bucket, via the list_objects_v2 paginator."""
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(obj["Key"] for obj in page.get("Contents", []))
    return keys


def backoff_delays(max_attempts: int, base_delay: float, max_delay: float) -> list[float]:
    """Delays between attempts: base * 2**n, capped at max_delay. 5 attempts -> 4 delays."""
    return [min(max_delay, base_delay * (2 ** n)) for n in range(max_attempts - 1)]


def call_with_retries(fn, *args, max_attempts: int = 5, base_delay: float = 0.5, max_delay: float = 8.0,
                      sleep=time.sleep, jitter=None, retry_codes=THROTTLE_CODES, **kwargs):
    """Call fn(*args, **kwargs); on a throttling error wait and retry.

    - Non-throttling errors (AccessDenied, NoSuchBucket...) are raised at once: retrying will not help.
    - After max_attempts the last error is raised.
    - jitter: optional function delay -> delay (for example lambda d: random.uniform(0, d), "full jitter").
      Tests pass none so the delays are predictable; sleep is injectable for the same reason.
    """
    delays = backoff_delays(max_attempts, base_delay, max_delay)
    for attempt in range(max_attempts):
        try:
            return fn(*args, **kwargs)
        except Exception as err:
            if error_code(err) not in retry_codes or attempt == max_attempts - 1:
                raise
            delay = delays[attempt]
            sleep(jitter(delay) if jitter else delay)
    raise AssertionError("unreachable")


if __name__ == "__main__":
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("fake_cloud", Path(__file__).resolve().parent.parent / "fake_cloud.py")
    fc = importlib.util.module_from_spec(spec); spec.loader.exec_module(fc)
    prod = fc.sessions_from_inventory(fc.load_inventory())["111122223333"]
    ec2 = prod.client("ec2")
    first = ec2.describe_security_groups()
    print("first page only:", len(first["SecurityGroups"]), "groups  <- the bug")
    print("all pages:      ", len(all_items(ec2.describe_security_groups, "SecurityGroups", "NextToken", "NextToken")))
    print("IAM users:", list_all_users(prod.client("iam")))
    print("objects:", list_all_keys(prod.client("s3"), "fake-prod-customer-exports"))
    flaky = fc.flaky(lambda: "ok", failures=2)
    waits = []
    print(call_with_retries(flaky, sleep=waits.append), "after waits", waits)
