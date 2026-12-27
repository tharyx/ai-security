"""Chapter 11, exercise 01: GET a JSON API safely with the standard library.

"Safely" means:
- only http/https URLs (urllib also opens file://, ftp:// and data: URLs!);
- a timeout on every call (the default is to wait forever);
- TLS certificates and hostnames verified (the default context does this: keep it);
- a size cap on the response (a hostile or broken server can send gigabytes);
- one exception type, ApiError, for every failure, with the HTTP status when there is one.
"""

import json
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

USER_AGENT = "pysec-course/1.0"
MAX_BYTES = 1_000_000


class ApiError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def tls_context(ca_file: str | None = None) -> ssl.SSLContext:
    """Verified TLS. ca_file adds a private CA (for example a company proxy's CA).

    Never use ssl._create_unverified_context() or set verify_mode = CERT_NONE:
    that lets anyone on the network path read and change the traffic.
    """
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def build_opener(ca_file: str | None = None) -> urllib.request.OpenerDirector:
    # ProxyHandler({}) ignores proxy environment variables: this course only talks to
    # 127.0.0.1. At work you may NEED your company's proxy; then drop that handler.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=tls_context(ca_file)),
    )


def get_json(url: str, *, timeout: float = 5.0, headers: dict | None = None,
             max_bytes: int = MAX_BYTES, opener=None):
    """GET url and return the parsed JSON (a dict or a list). Raise ApiError on any failure."""
    scheme = urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"refusing non-HTTP URL scheme: {scheme or '(none)'}")
    req = urllib.request.Request(url, method="GET", headers={
        "Accept": "application/json", "User-Agent": USER_AGENT, **(headers or {})})
    opener = opener or build_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(max_bytes + 1)
            content_type = resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:          # 4xx / 5xx (subclass of URLError: catch first)
        exc.read()
        exc.close()
        raise ApiError(f"HTTP {exc.code} from {url}", status=exc.code) from None
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        reason = getattr(exc, "reason", exc)
        raise ApiError(f"network error calling {url}: {reason}") from None

    if len(body) > max_bytes:
        raise ApiError(f"response larger than {max_bytes} bytes")
    if "json" not in content_type.lower():
        raise ApiError(f"expected JSON, got {content_type or 'no Content-Type'}")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApiError(f"invalid JSON: {exc}") from None


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from local_api import LocalAPI
    with LocalAPI() as api:
        print(get_json(api.base_url + "/json"))
        for path in ("/status/404", "/notjson"):
            try:
                get_json(api.base_url + path)
            except ApiError as exc:
                print("ApiError:", exc, "status:", exc.status)
