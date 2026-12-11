"""Same-origin crawler + query-parameter discovery."""

import re
import urllib.parse
from collections import deque

from . import http
from . import scope

_LINK_RE = re.compile(
    r"""(?:href|action|src)\s*=\s*["']([^"'#\s>]+)""",
    re.IGNORECASE,
)


def _same_host(a, b, extra_hosts=None):
    """Compatibility helper, now respecting exact explicit scope hosts."""
    return scope.is_in_scope(a, b, extra_hosts=extra_hosts)


def crawl(session, seed, depth=2, timeout=10, max_pages=100, verbose=0,
          controller=None, verify_tls=True, extra_hosts=None):
    """BFS crawl within the seed origin and explicitly allowed hostnames.

    Returns a de-duplicated list of URLs that carry query parameters, with the seed
    included when applicable. ``max_pages`` limits fetched pages, not discovered links.
    """
    scope.parse_http_url(seed, "seed URL")
    seen_pages = set()
    param_urls = {}
    queue = deque([(seed, 0)])

    def _record(u):
        parsed = urllib.parse.urlparse(u)
        if parsed.query:
            names = tuple(sorted(urllib.parse.parse_qs(
                parsed.query, keep_blank_values=True).keys()))
            dedup_key = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, names)
            param_urls.setdefault(dedup_key, u)

    _record(seed)

    while queue and len(seen_pages) < max_pages:
        url, d = queue.popleft()
        clean_url = urllib.parse.urldefrag(url)[0]
        if clean_url in seen_pages or d > depth:
            continue
        if not scope.is_in_scope(seed, clean_url, extra_hosts=extra_hosts):
            continue
        seen_pages.add(clean_url)
        if controller is not None and controller.exhausted:
            break
        r = http.fetch(session, clean_url, timeout=timeout, controller=controller,
                       verify_tls=verify_tls)
        if r is None:
            continue
        text = getattr(r, "text", "") or ""
        for raw in _LINK_RE.findall(text):
            nxt = urllib.parse.urldefrag(urllib.parse.urljoin(clean_url, raw))[0]
            if not nxt.startswith(("http://", "https://")):
                continue
            if not scope.is_in_scope(seed, nxt, extra_hosts=extra_hosts):
                continue
            _record(nxt)
            if nxt not in seen_pages and d + 1 <= depth:
                queue.append((nxt, d + 1))
        if verbose >= 1:
            print(f"[crawl] {clean_url} (depth {d}) -> {len(param_urls)} param-URLs so far")

    return list(param_urls.values())
