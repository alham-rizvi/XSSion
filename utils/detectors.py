"""Detection routines: reflected, stored, DOM-static."""

import re
import html

from . import http
from . import context as ctxmod

# ---------------- DOM XSS SIGNATURES ----------------
DOM_SOURCES = [
    r"location\.hash", r"location\.search", r"location\.href", r"location\b",
    r"document\.URL", r"document\.documentURI", r"document\.baseURI",
    r"document\.referrer", r"window\.name", r"document\.cookie",
    r"localStorage", r"sessionStorage", r"history\.pushState", r"history\.replaceState",
    r"URLSearchParams",
]
DOM_SINKS = [
    r"\.innerHTML\s*=", r"\.outerHTML\s*=", r"document\.write\s*\(",
    r"document\.writeln\s*\(", r"\beval\s*\(", r"\bsetTimeout\s*\(",
    r"\bsetInterval\s*\(", r"\.insertAdjacentHTML\s*\(", r"new\s+Function\s*\(",
    r"\.setAttribute\s*\(", r"\.src\s*=", r"\bexecScript\s*\(",
    r"\$\(.*\)\.html\s*\(", r"jQuery\(.*\)\.html\s*\(", r"\.location\s*=",
]
_SOURCE_RE = re.compile("|".join(DOM_SOURCES), re.IGNORECASE)
_SINK_RE = re.compile("|".join(DOM_SINKS), re.IGNORECASE)
_SCRIPT_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)


def is_real_reflection(payload, text):
    """Payload present un-escaped (filters out HTML-escaped echoes = false positives)."""
    if not text:
        return False
    return payload in text and html.escape(payload) not in text


def reflected(payload, text):
    """Return (hit_bool, contexts_list)."""
    if not is_real_reflection(payload, text):
        return False, []
    return True, ctxmod.reflection_context(payload, text)


def stored(session, url, params, param, check_urls, method="GET", timeout=10,
           controller=None, verify_tls=True):
    """Inject a unique marker, then look for it on each check URL.

    Returns list of dicts: {marker, found_at} for each persistence hit.
    """
    marker = ctxmod.rand_marker("stored")
    payload = f"<svg onload=alert('{marker}')>"
    http.send(session, url, params, param, payload, method=method, timeout=timeout,
              controller=controller, verify_tls=verify_tls)

    hits = []
    for cu in check_urls:
        if controller is not None and controller.exhausted:
            break
        r = http.fetch(session, cu, timeout=timeout, controller=controller,
                       verify_tls=verify_tls)
        if r is None:
            continue
        text = getattr(r, "text", "") or ""
        if marker in text and html.escape(payload) not in text:
            hits.append({"marker": marker, "payload": payload, "found_at": cu})
    return hits


def dom_static(text):
    """Static source->sink analysis over inline <script> blocks.

    Returns dict: {sources, sinks, vulnerable} .
    """
    if not text:
        return {"sources": [], "sinks": [], "vulnerable": False}
    inline = "\n".join(_SCRIPT_RE.findall(text))
    sources = sorted(set(m.group(0) for m in _SOURCE_RE.finditer(inline)))
    sinks = sorted(set(m.group(0) for m in _SINK_RE.finditer(inline)))
    return {"sources": sources, "sinks": sinks,
            "vulnerable": bool(sources and sinks)}
