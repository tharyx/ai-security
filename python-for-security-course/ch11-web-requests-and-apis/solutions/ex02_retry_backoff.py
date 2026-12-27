"""Chapter 11, exercise 02: retries with exponential backoff that respect Retry-After.

Retry only what can succeed later:
    429 Too Many Requests, 500, 502, 503, 504, timeouts and connection errors.
Never retry what will fail again the same way:
    400 (your request is wrong), 401/403 (your credentials are wrong: retrying a bad
    password looks like brute force and can lock the account), 404.

Wait longer each time (0.5s, 1s, 2s, 4s ... capped). If the server sends Retry-After,
wait exactly that long. If it asks for longer than we are willing to wait, stop.
`sleep` is a parameter so tests can record the waits instead of really sleeping.
"""

import json
import random
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

RETRY_STATUSES = {429, 500, 502, 503, 504}
USER_AGENT = "pysec-course/1.0"


class ApiError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class RetryError(ApiError):
    """Gave up: attempts used up, or the server asked us to wait too long."""


def parse_retry_after(value: str | None, *, now: datetime | None = None) -> float | None:
    """'5' -> 5.0 ; an HTTP date -> seconds from now (never negative) ; junk/None -> None."""
    if value is None:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    now = now or datetime.now(timezone.utc)
    return max(0.0, (when - now).total_seconds())


def compute_delay(attempt: int, *, base_delay: float = 0.5, max_delay: float = 8.0,
                  retry_after: float | None = None, jitter: bool = False) -> float:
    """Delay before retry number `attempt` (1 = first retry)."""
    if retry_after is not None:
        return min(retry_after, max_delay)
    delay = min(base_delay * (2 ** (attempt - 1)), max_delay)
    # "Full jitter": spread clients out so they do not all retry at the same moment.
    return random.uniform(0, delay) if jitter else delay


def _open(url: str, timeout: float, headers: dict | None):
    """Return (status, headers, body). HTTP errors are returned, not raised."""
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": USER_AGENT, **(headers or {})})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read(1_000_001)
    except urllib.error.HTTPError as exc:
        body = exc.read()
        exc.close()
        return exc.code, exc.headers, body


def fetch_with_retry(url: str, *, max_attempts: int = 4, base_delay: float = 0.5,
                     max_delay: float = 8.0, timeout: float = 5.0, headers: dict | None = None,
                     sleep=time.sleep, jitter: bool = False):
    """GET JSON with retries. Returns parsed JSON. Raises ApiError / RetryError."""
    last = "no attempt made"
    for attempt in range(1, max_attempts + 1):
        retry_after = None
        try:
            status, resp_headers, body = _open(url, timeout, headers)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last = f"network error: {getattr(exc, 'reason', exc)}"
            status = None
        else:
            if 200 <= status < 300:
                return json.loads(body.decode("utf-8"))
            if status not in RETRY_STATUSES:
                raise ApiError(f"HTTP {status} (not retryable)", status=status)
            last = f"HTTP {status}"
            retry_after = parse_retry_after(resp_headers.get("Retry-After"))
            if retry_after is not None and retry_after > max_delay:
                raise RetryError(f"server asked to wait {retry_after:.0f}s (> {max_delay}s); giving up",
                                 status=status)
        if attempt == max_attempts:
            break
        sleep(compute_delay(attempt, base_delay=base_delay, max_delay=max_delay,
                            retry_after=retry_after, jitter=jitter))
    raise RetryError(f"gave up after {max_attempts} attempts: {last}",
                     status=status if isinstance(status, int) else None)


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from local_api import LocalAPI
    waits = []
    with LocalAPI() as api:
        print(fetch_with_retry(api.base_url + "/flaky/demo?fail=2", sleep=waits.append))
        print("waited:", waits)
