"""Reflection context detection + charset/encoding probe."""

import re
import random
import string

from . import http


def rand_marker(prefix="xss"):
    return prefix + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def reflection_context(marker, text):
    """Return sorted list of contexts a marker appears in.

    One of: script / comment / attribute / html.
    """
    contexts = set()
    for m in re.finditer(re.escape(marker), text):
        i = m.start()
        before = text[max(0, i - 300):i]
        last_open = before.rfind("<script")
        last_close = before.rfind("</script")
        if last_open > last_close:
            contexts.add("script")
            continue
        if before.rfind("<!--") > before.rfind("-->"):
            contexts.add("comment")
            continue
        last_lt = before.rfind("<")
        last_gt = before.rfind(">")
        if last_lt > last_gt:
            contexts.add("attribute")
            continue
        contexts.add("html")
    return sorted(contexts)


# Encoded forms of "<" that a permissive app might decode back to a literal "<".
_ENCODINGS = {
    "url": lambda c: "%3C" + c + "%3E",              # %3C..%3E
    "double_url": lambda c: "%253C" + c + "%253E",   # double URL-encoded
    "html_entity": lambda c: "&lt;" + c + "&gt;",    # &lt;..&gt;
    "html_dec": lambda c: "&#60;" + c + "&#62;",     # decimal entities
    "unicode": lambda c: "\\u003c" + c + "\\u003e",  # JS unicode escapes
}


def charset_probe(session, url, params, param, timeout=10, controller=None,
                  verify_tls=True):
    """Detect which encodings the app decodes back into literal < > .

    Returns dict: encoding_name -> bool (viable => produced a literal tag).
    """
    viable = {}
    for name, enc in _ENCODINGS.items():
        if controller is not None and controller.exhausted:
            break
        token = rand_marker("enc")
        payload = enc(token)
        r = http.send(session, url, params, param, payload, timeout=timeout,
                      controller=controller, verify_tls=verify_tls)
        if r is None:
            viable[name] = False
            continue
        text = getattr(r, "text", "") or ""
        # viable if the app rendered a literal "<token>" (decoded) rather than the
        # still-encoded form we sent.
        viable[name] = ("<" + token + ">") in text
    return viable
