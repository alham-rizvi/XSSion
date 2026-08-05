"""Minimal `requests` stub backed by urllib, for offline test runs.

Implements just the surface XSSion uses: Session.get/post, Response.text /
.status_code / .headers, packages.urllib3.disable_warnings(). Returns response
bodies and headers even on HTTP error codes (403/429), matching real requests.
"""
import ssl
import urllib.error
import urllib.parse
import urllib.request


class _U3:
    @staticmethod
    def disable_warnings(*a, **k):
        pass


class _Pkg:
    urllib3 = _U3()


packages = _Pkg()


class Response:
    def __init__(self, text, code, headers=None):
        self.text = text
        self.status_code = code
        self.headers = headers or {}


def _do(method, url, data=None, timeout=10, verify=False, headers=None):
    if data is not None:
        data = urllib.parse.urlencode(data, doseq=True).encode()
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return Response(r.read().decode("utf-8", "ignore"), r.status, dict(r.headers))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "ignore") if hasattr(e, "read") else ""
        return Response(body, e.code, dict(e.headers or {}))


class Session:
    def __init__(self):
        self.headers = {}

    def mount(self, *a, **k):
        pass

    def get(self, url, timeout=10, verify=False, headers=None, **k):
        h = dict(self.headers)
        h.update(headers or {})
        return _do("GET", url, None, timeout, verify, h)

    def post(self, url, data=None, timeout=10, verify=False, headers=None, **k):
        h = dict(self.headers)
        h.update(headers or {})
        return _do("POST", url, data, timeout, verify, h)
