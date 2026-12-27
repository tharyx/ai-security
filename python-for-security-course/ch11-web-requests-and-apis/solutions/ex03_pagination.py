"""Chapter 11, exercise 03: follow cursor pagination, safely.

Most APIs return big lists one page at a time:

    {"items": [...], "next": "/alerts?cursor=p1"}     ... until "next" is null

Three things go wrong in real life, and the code below guards against each:
- an endless loop (a buggy API returns the same "next" again);
- a runaway job (a million pages): stop at max_pages;
- a "next" link to ANOTHER host. Following it would send your request, and often your
  Authorization header, to whoever controls that link. Stay on the starting origin.
"""

import json
import urllib.request
from urllib.parse import urljoin, urlsplit

USER_AGENT = "pysec-course/1.0"


class PaginationError(Exception):
    pass


def _origin(url: str) -> tuple[str, str, int | None]:
    p = urlsplit(url)
    default = {"http": 80, "https": 443}.get(p.scheme)
    return (p.scheme, (p.hostname or "").lower(), p.port or default)


def _get_json(url: str, timeout: float = 5.0):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read(1_000_001).decode("utf-8"))


def iter_items(start_url: str, *, max_pages: int = 50, get_json=None):
    """Yield items one by one, fetching the next page only when needed (a generator)."""
    get_json = get_json or _get_json
    origin = _origin(start_url)
    url, seen, pages = start_url, set(), 0
    while url:
        if url in seen:
            raise PaginationError(f"pagination loop: {url} requested twice")
        if pages >= max_pages:
            raise PaginationError(f"stopped after max_pages={max_pages}")
        seen.add(url)
        pages += 1
        page = get_json(url)
        items = page.get("items") if isinstance(page, dict) else None
        if not isinstance(items, list):
            raise PaginationError(f"page {pages} has no 'items' list")
        yield from items
        nxt = page.get("next")
        if not nxt:
            return
        next_url = urljoin(url, nxt)
        if _origin(next_url) != origin:
            raise PaginationError(f"refusing to follow 'next' to another origin: {next_url}")
        url = next_url


def fetch_all(start_url: str, *, max_pages: int = 50, get_json=None) -> list:
    return list(iter_items(start_url, max_pages=max_pages, get_json=get_json))


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from local_api import LocalAPI
    with LocalAPI() as api:
        print([a["id"] for a in fetch_all(api.base_url + "/alerts")])
        try:
            fetch_all(api.base_url + "/evil-next")
        except PaginationError as exc:
            print("PaginationError:", exc)
