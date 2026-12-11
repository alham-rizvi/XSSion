"""Same-origin crawler with query-string and GET-form parameter discovery."""

import urllib.parse
from collections import deque
from html.parser import HTMLParser

from . import http
from . import scope

_FORM_VALUE = "xssion"
_IGNORED_INPUT_TYPES = {"button", "file", "image", "reset", "submit"}


class _PageParser(HTMLParser):
    """Collect navigable links and simple GET form fields from an HTML document."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        attributes = {key.lower(): value for key, value in attrs if key}
        tag = tag.lower()
        if tag in ("a", "area") and attributes.get("href"):
            self.links.append(attributes["href"])
        elif tag in ("iframe", "frame") and attributes.get("src"):
            self.links.append(attributes["src"])

        if tag == "form":
            if self._form is not None:
                self.forms.append(self._form)
            self._form = {
                "action": attributes.get("action") or "",
                "method": (attributes.get("method") or "get").strip().lower(),
                "fields": [],
            }
            return

        if self._form is None or tag not in ("input", "select", "textarea"):
            return
        name = attributes.get("name")
        input_type = (attributes.get("type") or "text").lower()
        if (name and "disabled" not in attributes
                and input_type not in _IGNORED_INPUT_TYPES):
            self._form["fields"].append(name)

    def handle_endtag(self, tag):
        if tag.lower() == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def finish(self):
        if self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _clean_url(value):
    """Remove fragments so browser-only identifiers do not create duplicate pages."""
    return urllib.parse.urldefrag(value)[0]


def _form_url(page_url, form):
    """Build a harmless candidate URL for a GET form, or None for unsupported forms."""
    if form["method"] != "get" or not form["fields"]:
        return None
    action = urllib.parse.urljoin(page_url, form["action"] or page_url)
    parsed = urllib.parse.urlsplit(action)
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    existing = {name for name, _ in pairs}
    for name in form["fields"]:
        if name not in existing:
            pairs.append((name, _FORM_VALUE))
            existing.add(name)
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(pairs), "")
    )


def crawl(session, seed, depth=2, timeout=10, max_pages=100, verbose=0,
          controller=None, verify_tls=True, extra_hosts=None):
    """BFS crawl within the seed origin and explicitly allowed hostnames.

    Returns a de-duplicated list of URLs carrying query parameters. GET form fields
    are represented as harmless ``xssion`` query values for the scanner to replace.
    POST forms are intentionally skipped; pass their action URL and ``--method POST``
    explicitly when testing a POST endpoint.
    """
    scope.parse_http_url(seed, "seed URL")
    if depth < 0:
        raise ValueError("depth must be zero or greater")
    if max_pages < 1:
        raise ValueError("max_pages must be at least one")

    seen_pages = set()
    pages_fetched = 0
    param_urls = {}
    queue = deque([(_clean_url(seed), 0)])

    def _record(url):
        parsed = urllib.parse.urlsplit(url)
        if parsed.query:
            names = tuple(sorted(urllib.parse.parse_qs(
                parsed.query, keep_blank_values=True).keys()))
            dedup_key = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, names)
            param_urls.setdefault(dedup_key, url)

    _record(seed)

    while queue and len(seen_pages) < max_pages:
        url, current_depth = queue.popleft()
        url = _clean_url(url)
        if url in seen_pages or current_depth > depth:
            continue
        if not scope.is_in_scope(seed, url, extra_hosts=extra_hosts):
            continue
        if controller is not None and controller.halted:
            break
        seen_pages.add(url)
        page_number = len(seen_pages)
        if verbose >= 1:
            print("[crawl] GET %s depth=%d page=%d/%d ..." %
                  (url, current_depth, page_number, max_pages), end="", flush=True)
        request_info = {}
        response = http.fetch(session, url, timeout=timeout, controller=controller,
                              verify_tls=verify_tls, request_info=request_info)
        if response is None:
            if verbose >= 1:
                print(" -> " + http.describe_request(request_info), flush=True)
            continue
        pages_fetched += 1

        parser = _PageParser()
        parse_error = None
        try:
            parser.feed(getattr(response, "text", "") or "")
            parser.close()
            parser.finish()
        except Exception as exc:
            # Malformed HTML should not prevent scanning the other discovered pages.
            parse_error = type(exc).__name__

        candidates = list(parser.links)
        get_forms = 0
        post_forms = 0
        for form in parser.forms:
            if form["method"] == "get":
                candidate = _form_url(url, form)
                if candidate:
                    candidates.append(candidate)
                    get_forms += 1
            else:
                post_forms += 1

        out_of_scope = []
        for raw in candidates:
            candidate = _clean_url(urllib.parse.urljoin(url, raw))
            if not candidate.startswith(("http://", "https://")):
                continue
            if not scope.is_in_scope(seed, candidate, extra_hosts=extra_hosts):
                if verbose >= 2:
                    out_of_scope.append(candidate)
                continue
            _record(candidate)
            if candidate not in seen_pages and current_depth + 1 <= depth:
                queue.append((candidate, current_depth + 1))

        if verbose >= 1:
            details = " -> %s; links=%d, GET forms=%d, parameter URLs=%d" % (
                http.describe_request(request_info), len(parser.links), get_forms,
                len(param_urls),
            )
            if post_forms:
                details += "; skipped POST forms=%d" % post_forms
            if parse_error:
                details += "; HTML parse warning=%s" % parse_error
            print(details, flush=True)
        if verbose >= 2:
            for candidate in out_of_scope:
                print("[crawl] out of scope: " + candidate)

    if verbose >= 1:
        if controller is not None and controller.stop_status is not None:
            reason = "paused after HTTP %d" % controller.stop_status
        elif controller is not None and controller.exhausted and queue:
            reason = "request budget reached"
        elif len(seen_pages) >= max_pages and queue:
            reason = "page cap reached"
        else:
            reason = "queue exhausted"
        print("[crawl] finished: received %d page(s), attempted=%d/%d, "
              "parameterized URLs=%d, pending=%d; %s" %
              (pages_fetched, len(seen_pages), max_pages, len(param_urls),
               len(queue), reason), flush=True)

    return list(param_urls.values())
