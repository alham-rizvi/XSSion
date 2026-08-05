"""HTTP layer: pooled session + single-request helper."""

import time
import urllib.parse

import requests
from requests.adapters import HTTPAdapter

requests.packages.urllib3.disable_warnings()

DEFAULT_UA = "XSSion/4.0 (+https://github.com/alhamrizvi-cloud/XSSion)"


def build_session(threads=20, headers=None, cookie=None, user_agent=DEFAULT_UA):
    """Create a requests.Session with connection pooling and retries."""
    session = requests.Session()
    adapter = HTTPAdapter(
        pool_connections=max(threads, 10),
        pool_maxsize=max(threads, 10),
        max_retries=2,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": user_agent})
    if headers:
        session.headers.update(headers)
    if cookie:
        session.headers.update({"Cookie": cookie})
    return session


def parse_headers(header_list, cookie=None):
    """Turn ['Name: Value', ...] into a dict, plus optional cookie."""
    out = {}
    for h in header_list or []:
        if ":" in h:
            k, v = h.split(":", 1)
            out[k.strip()] = v.strip()
    if cookie:
        out["Cookie"] = cookie
    return out


def build_target(url, params, param, value, method):
    """Return (target_url, data_dict) for a request injecting `value` into `param`."""
    parsed = urllib.parse.urlparse(url)
    base = parsed._replace(query="").geturl()
    test_params = {k: (v[:] if isinstance(v, list) else v) for k, v in params.items()}
    test_params[param] = value
    if method == "POST":
        return base, test_params
    query = urllib.parse.urlencode(test_params, doseq=True)
    return parsed._replace(query=query).geturl(), None


def send(session, url, params, param, value, method="GET", timeout=10, delay=0,
         extra_headers=None):
    """Fire one request injecting `value` into `param`. Returns Response or None."""
    target, data = build_target(url, params, param, value, method)
    try:
        if method == "POST":
            r = session.post(target, data=data, timeout=timeout, verify=False,
                             headers=extra_headers)
        else:
            r = session.get(target, timeout=timeout, verify=False,
                            headers=extra_headers)
        if delay:
            time.sleep(delay)
        return r
    except Exception:
        return None


def target_url(url, params, param, value):
    """Build the display/GET URL for a given injection (used for reporting)."""
    t, _ = build_target(url, params, param, value, "GET")
    return t
