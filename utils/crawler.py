"""Same-host crawler + parameter discovery."""

import re
import urllib.parse
from collections import deque

_LINK_RE = re.compile(
    r"""(?:href|action|src)\s*=\s*["']([^"'#\s>]+)""",
    re.IGNORECASE,
)


def _same_host(a, b):
    return urllib.parse.urlparse(a).netloc == urllib.parse.urlparse(b).netloc


def crawl(session, seed, depth=2, timeout=10, max_pages=100, verbose=0):
    """BFS crawl from `seed`, same-host only.

    Returns a de-duplicated list of URLs that carry query parameters
    (i.e. candidate injection points), seed included if it has params.
    """
    seen_pages = set()
    param_urls = {}   # url-without-query-value -> full url
    queue = deque([(seed, 0)])

    def _record(u):
        parsed = urllib.parse.urlparse(u)
        if parsed.query:
            key = parsed._replace(query=urllib.parse.urlparse(u).query).geturl()
            # de-dup by (path, sorted param names)
            names = tuple(sorted(urllib.parse.parse_qs(parsed.query).keys()))
            dedup_key = (parsed.path, names)
            param_urls.setdefault(dedup_key, u)

    _record(seed)

    while queue and len(seen_pages) < max_pages:
        url, d = queue.popleft()
        if url in seen_pages or d > depth:
            continue
        seen_pages.add(url)
        try:
            r = session.get(url, timeout=timeout, verify=False)
        except Exception:
            continue
        text = getattr(r, "text", "") or ""
        for raw in _LINK_RE.findall(text):
            nxt = urllib.parse.urljoin(url, raw)
            if not nxt.startswith(("http://", "https://")):
                continue
            if not _same_host(seed, nxt):
                continue
            _record(nxt)
            if nxt not in seen_pages and d + 1 <= depth:
                queue.append((nxt, d + 1))
        if verbose >= 1:
            print(f"[crawl] {url} (depth {d}) -> {len(param_urls)} param-URLs so far")

    return list(param_urls.values())
